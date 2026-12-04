"""Core SQLite-WAL A2A v1.0.1 Task FSM, Hash-Chained Artifacts, Webhook Guard & Kahn DAG Engine."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .dlp_and_ssrf import (
    audit_https_endpoint_ssrf,
    scrub_artifact_dlp,
    validate_tenant_id,
)

GENESIS_ARTIFACT_HASH = "0" * 64

TASK_STATES: tuple[str, ...] = (
    "TASK_STATE_SUBMITTED",
    "TASK_STATE_WORKING",
    "TASK_STATE_INPUT_REQUIRED",
    "TASK_STATE_AUTH_REQUIRED",
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
    "TASK_STATE_REJECTED",
)
TASK_STATE_SET: frozenset[str] = frozenset(TASK_STATES)

TERMINAL_TASK_STATES: frozenset[str] = frozenset(
    {
        "TASK_STATE_COMPLETED",
        "TASK_STATE_FAILED",
        "TASK_STATE_CANCELED",
        "TASK_STATE_REJECTED",
    }
)

# Official A2A v1.0.1 Task Finite State Machine transition matrix.
# All 4 terminal states map to empty sets: zero transitions out of terminal states (anti-TOCTOU).
ALLOWED_TASK_TRANSITIONS: dict[str, frozenset[str]] = {
    "TASK_STATE_SUBMITTED": frozenset(
        {
            "TASK_STATE_WORKING",
            "TASK_STATE_INPUT_REQUIRED",
            "TASK_STATE_AUTH_REQUIRED",
            "TASK_STATE_COMPLETED",
            "TASK_STATE_FAILED",
            "TASK_STATE_CANCELED",
            "TASK_STATE_REJECTED",
        }
    ),
    "TASK_STATE_WORKING": frozenset(
        {
            "TASK_STATE_INPUT_REQUIRED",
            "TASK_STATE_AUTH_REQUIRED",
            "TASK_STATE_COMPLETED",
            "TASK_STATE_FAILED",
            "TASK_STATE_CANCELED",
        }
    ),
    "TASK_STATE_INPUT_REQUIRED": frozenset(
        {
            "TASK_STATE_WORKING",
            "TASK_STATE_FAILED",
            "TASK_STATE_CANCELED",
        }
    ),
    "TASK_STATE_AUTH_REQUIRED": frozenset(
        {
            "TASK_STATE_WORKING",
            "TASK_STATE_FAILED",
            "TASK_STATE_CANCELED",
            "TASK_STATE_REJECTED",
        }
    ),
    "TASK_STATE_COMPLETED": frozenset(),
    "TASK_STATE_FAILED": frozenset(),
    "TASK_STATE_CANCELED": frozenset(),
    "TASK_STATE_REJECTED": frozenset(),
}

ALLOWED_V1_AGENT_CARD_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "description",
        "supportedInterfaces",
        "provider",
        "version",
        "documentationUrl",
        "capabilities",
        "securitySchemes",
        "securityRequirements",
        "defaultInputModes",
        "defaultOutputModes",
        "skills",
        "signatures",
        "iconUrl",
    }
)
LEGACY_V03_AGENT_CARD_KEYS: frozenset[str] = frozenset(
    {"url", "protocolVersion", "supportsAuthenticatedExtendedCard", "additionalInterfaces"}
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS tasks (
    tenant_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    context_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    state TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    agent_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    status_message TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at_utc TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL,
    PRIMARY KEY (tenant_id, task_id),
    UNIQUE (tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS task_transitions (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    from_state TEXT,
    to_state TEXT NOT NULL,
    from_version INTEGER NOT NULL,
    to_version INTEGER NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    transitioned_at_utc TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_transitions_tenant_task
    ON task_transitions (tenant_id, task_id, seq);

CREATE TABLE IF NOT EXISTS task_artifacts (
    tenant_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    artifact_index INTEGER NOT NULL,
    artifact_id TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    mime_type TEXT NOT NULL DEFAULT 'application/json',
    parts_json TEXT NOT NULL,
    dlp_scrubbed INTEGER NOT NULL DEFAULT 0,
    dlp_redactions_json TEXT NOT NULL DEFAULT '[]',
    prev_artifact_sha256 TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    PRIMARY KEY (tenant_id, task_id, artifact_index)
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    tenant_id TEXT NOT NULL,
    delivery_id TEXT NOT NULL,
    webhook_url TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    recorded_at_utc TEXT NOT NULL,
    PRIMARY KEY (tenant_id, delivery_id)
);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_artifact_entry_sha256(
    *,
    tenant_id: str,
    task_id: str,
    artifact_index: int,
    artifact_id: str,
    name: str,
    mime_type: str,
    parts: list[dict[str, Any]],
    prev_artifact_sha256: str,
) -> str:
    """Compute canonical SHA-256 chain digest for a DLP-scrubbed A2A task artifact."""
    envelope = {
        "artifact_id": artifact_id,
        "artifact_index": artifact_index,
        "mime_type": mime_type,
        "name": name,
        "parts": parts,
        "prev_artifact_sha256": prev_artifact_sha256,
        "task_id": task_id,
        "tenant_id": tenant_id,
    }
    return hashlib.sha256(_canonical_json_bytes(envelope)).hexdigest()


def verify_artifact_chain(
    artifacts: list[dict[str, Any]],
    *,
    tenant_id: str | None = None,
    task_id: str | None = None,
) -> dict[str, Any]:
    """Cryptographically verify `prev_artifact_sha256 -> artifact_sha256` linkage and payload digests."""
    expected_prev = GENESIS_ARTIFACT_HASH
    for idx, art in enumerate(artifacts):
        art_idx = int(art.get("artifact_index", idx))
        if art_idx != idx:
            return {
                "chain_valid": False,
                "verified_count": idx,
                "broken_at_index": idx,
                "reason": f"Artifact sequence gap: expected index {idx}, got {art_idx}.",
            }
        actual_prev = str(art.get("prev_artifact_sha256") or "")
        if actual_prev != expected_prev:
            return {
                "chain_valid": False,
                "verified_count": idx,
                "broken_at_index": idx,
                "reason": f"Broken prev_artifact_sha256 at index {idx}: expected {expected_prev}, got {actual_prev}.",
            }
        eff_tenant = tenant_id if tenant_id is not None else str(art.get("tenant_id") or "")
        eff_task = task_id if task_id is not None else str(art.get("task_id") or "")
        recomputed = compute_artifact_entry_sha256(
            tenant_id=eff_tenant,
            task_id=eff_task,
            artifact_index=art_idx,
            artifact_id=str(art.get("artifact_id") or ""),
            name=str(art.get("name") or ""),
            mime_type=str(art.get("mime_type") or "application/json"),
            parts=list(art.get("parts") or []),
            prev_artifact_sha256=actual_prev,
        )
        stored_hash = str(art.get("artifact_sha256") or "")
        if recomputed != stored_hash:
            return {
                "chain_valid": False,
                "verified_count": idx,
                "broken_at_index": idx,
                "reason": f"Tampered artifact payload at index {idx}: expected {recomputed}, got {stored_hash}.",
            }
        expected_prev = stored_hash

    return {
        "chain_valid": True,
        "verified_count": len(artifacts),
        "broken_at_index": None,
        "head_artifact_sha256": expected_prev,
        "reason": "CHAIN_INTACT",
    }


def resolve_orchestrator_db_path(db_path: str | Path | None = None) -> str:
    """Resolve `A2A_ORCHESTRATOR_DB_PATH` lazily, treating unset/empty/`${user_config.*}` as `:memory:`."""
    raw = str(db_path) if db_path is not None else os.environ.get("A2A_ORCHESTRATOR_DB_PATH", "")
    cleaned = raw.strip().strip('"').strip("'")
    if (
        not cleaned
        or cleaned == ":memory:"
        or cleaned.startswith("${user_config.")
        or "${" in cleaned
    ):
        return ":memory:"
    expanded = os.path.expanduser(cleaned)
    return str(Path(expanded).resolve())


def _normalize_parts(parts: Any) -> list[dict[str, Any]]:
    if isinstance(parts, str):
        return [{"kind": "text", "text": parts}]
    if isinstance(parts, dict):
        return [dict(parts)]
    if isinstance(parts, list) and parts:
        normalized: list[dict[str, Any]] = []
        for item in parts:
            if isinstance(item, dict):
                normalized.append(dict(item))
            elif isinstance(item, str):
                normalized.append({"kind": "text", "text": item})
            else:
                raise ValueError("Each artifact part must be a JSON object or string.")
        return normalized
    raise ValueError("`parts` must be a non-empty list of A2A Part objects or a text string.")


class TaskOrchestratorStore:
    """Thread-safe SQLite-WAL (or shared-cache `:memory:`) store for A2A v1.0.1 Task Orchestration."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.resolved_db_path = resolve_orchestrator_db_path(db_path)
        self.is_memory = self.resolved_db_path == ":memory:"
        self._memory_uri = f"file:a2a_orch_{uuid.uuid4().hex}?mode=memory&cache=shared"
        self._lock = threading.RLock()
        self._local = threading.local()
        self._anchor_conn: sqlite3.Connection | None = None
        self._all_conns: list[sqlite3.Connection] = []
        self._schema_initialized = False

    def _open_new_connection(self) -> sqlite3.Connection:
        if self.is_memory:
            conn = sqlite3.connect(
                self._memory_uri,
                uri=True,
                timeout=15.0,
                isolation_level=None,
                check_same_thread=False,
            )
        else:
            db_file = Path(self.resolved_db_path)
            db_file.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(
                str(db_file),
                timeout=15.0,
                isolation_level=None,
                check_same_thread=False,
            )
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=10000;")
        self._all_conns.append(conn)
        return conn

    def _get_conn(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is None:
            with self._lock:
                if self.is_memory and self._anchor_conn is None:
                    self._anchor_conn = self._open_new_connection()
                conn = self._open_new_connection()
                self._local.conn = conn
        if not self._schema_initialized:
            with self._lock:
                if not self._schema_initialized:
                    conn.executescript(_SCHEMA_SQL)
                    self._schema_initialized = True
        return conn

    def close(self) -> None:
        """Deterministically release all SQLite handles (`Acquire -> Execute -> Restore`)."""
        with self._lock:
            for conn in self._all_conns:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            self._all_conns.clear()
            self._anchor_conn = None
            self._local = threading.local()
            self._schema_initialized = False

    def create_task(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        task_id: str = "",
        context_id: str = "",
        agent_id: str = "",
        title: str = "",
        status_message: str = "Task submitted",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create a tenant-isolated A2A v1.0.1 task in `TASK_STATE_SUBMITTED` with idempotency dedup."""
        tenant = validate_tenant_id(tenant_id)
        idem = (idempotency_key or "").strip()
        if not idem or len(idem) > 256:
            raise ValueError("`idempotency_key` must be a non-empty string (`<= 256` chars).")

        eff_task_id = (task_id or "").strip() or f"task_{uuid.uuid4().hex[:16]}"
        eff_context_id = (context_id or "").strip() or f"ctx_{uuid.uuid4().hex[:16]}"
        eff_agent_id = (agent_id or "").strip()

        scrubbed_title, title_red = scrub_artifact_dlp(str(title or ""))
        scrubbed_msg, msg_red = scrub_artifact_dlp(str(status_message or "Task submitted"))
        scrubbed_meta, meta_red = scrub_artifact_dlp(metadata if isinstance(metadata, dict) else {})
        dlp_redactions = sorted(set(title_red) | set(msg_red) | set(meta_red))

        with self._lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT * FROM tasks WHERE tenant_id = ? AND idempotency_key = ?",
                    (tenant, idem),
                ).fetchone()
                if existing is not None:
                    conn.execute("COMMIT")
                    return {
                        "created": False,
                        "dedup_status": "DEDUPED_EXISTING",
                        "tenant_id": existing["tenant_id"],
                        "task_id": existing["task_id"],
                        "context_id": existing["context_id"],
                        "idempotency_key": existing["idempotency_key"],
                        "state": existing["state"],
                        "version": int(existing["version"]),
                        "agent_id": existing["agent_id"],
                        "title": existing["title"],
                        "status_message": existing["status_message"],
                        "metadata": json.loads(existing["metadata_json"]),
                        "created_at_utc": existing["created_at_utc"],
                        "updated_at_utc": existing["updated_at_utc"],
                        "storage_backend": "memory" if self.is_memory else "sqlite_wal",
                    }

                collision = conn.execute(
                    "SELECT idempotency_key FROM tasks WHERE tenant_id = ? AND task_id = ?",
                    (tenant, eff_task_id),
                ).fetchone()
                if collision is not None:
                    conn.execute("ROLLBACK")
                    raise ValueError(
                        f"Task `{eff_task_id}` already exists for tenant `{tenant}` with a different `idempotency_key`."
                    )

                now_utc = _utc_now_iso()
                meta_json = json.dumps(scrubbed_meta, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                conn.execute(
                    """
                    INSERT INTO tasks (
                        tenant_id, task_id, context_id, idempotency_key, state, version,
                        agent_id, title, status_message, metadata_json, created_at_utc, updated_at_utc
                    ) VALUES (?, ?, ?, ?, 'TASK_STATE_SUBMITTED', 1, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant,
                        eff_task_id,
                        eff_context_id,
                        idem,
                        eff_agent_id,
                        scrubbed_title,
                        scrubbed_msg,
                        meta_json,
                        now_utc,
                        now_utc,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO task_transitions (
                        tenant_id, task_id, from_state, to_state, from_version, to_version,
                        actor, reason, transitioned_at_utc
                    ) VALUES (?, ?, NULL, 'TASK_STATE_SUBMITTED', 0, 1, ?, ?, ?)
                    """,
                    (tenant, eff_task_id, eff_agent_id or "orchestrator", scrubbed_msg, now_utc),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

        return {
            "created": True,
            "dedup_status": "CLAIMED_NEW",
            "tenant_id": tenant,
            "task_id": eff_task_id,
            "context_id": eff_context_id,
            "idempotency_key": idem,
            "state": "TASK_STATE_SUBMITTED",
            "version": 1,
            "agent_id": eff_agent_id,
            "title": scrubbed_title,
            "status_message": scrubbed_msg,
            "metadata": scrubbed_meta,
            "dlp_redactions": dlp_redactions,
            "created_at_utc": now_utc,
            "updated_at_utc": now_utc,
            "storage_backend": "memory" if self.is_memory else "sqlite_wal",
        }

    def transition_task(
        self,
        *,
        tenant_id: str,
        task_id: str,
        target_state: str,
        expected_version: int,
        actor: str = "orchestrator",
        reason: str = "",
    ) -> dict[str, Any]:
        """Execute an atomic optimistic CAS state transition enforcing the A2A v1.0.1 Task FSM."""
        tenant = validate_tenant_id(tenant_id)
        tid = (task_id or "").strip()
        if not tid:
            raise ValueError("`task_id` cannot be empty.")
        target = (target_state or "").strip()
        if target not in TASK_STATE_SET:
            raise ValueError(f"Unknown A2A v1.0.1 `target_state` {target!r}. Expected one of {list(TASK_STATES)}.")
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            raise ValueError("`expected_version` must be an integer `>= 1`.")

        eff_actor = (actor or "orchestrator").strip()[:128]
        scrubbed_reason, _ = scrub_artifact_dlp(str(reason or ""))

        with self._lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT state, version, context_id FROM tasks WHERE tenant_id = ? AND task_id = ?",
                    (tenant, tid),
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    return {
                        "transitioned": False,
                        "status": "TASK_NOT_FOUND",
                        "conflict": False,
                        "tenant_id": tenant,
                        "task_id": tid,
                        "target_state": target,
                        "expected_version": expected_version,
                    }

                current_state = str(row["state"])
                current_version = int(row["version"])
                context_id = str(row["context_id"])

                # 1. Terminal immutability lock (`0` TOCTOU resurrection)
                if current_state in TERMINAL_TASK_STATES:
                    conn.execute("ROLLBACK")
                    return {
                        "transitioned": False,
                        "status": "TERMINAL_STATE_IMMUTABLE",
                        "conflict": False,
                        "tenant_id": tenant,
                        "task_id": tid,
                        "context_id": context_id,
                        "current_state": current_state,
                        "target_state": target,
                        "current_version": current_version,
                        "expected_version": expected_version,
                        "detail": (
                            f"Task `{tid}` is in terminal state `{current_state}`; transitions out of terminal "
                            "states are deterministically rejected to prevent TOCTOU resurrection."
                        ),
                    }

                # 2. Optimistic CAS version check (stale snapshot lost concurrent race)
                if current_version != expected_version:
                    conn.execute("ROLLBACK")
                    return {
                        "transitioned": False,
                        "status": "CAS_CONFLICT",
                        "conflict": True,
                        "tenant_id": tenant,
                        "task_id": tid,
                        "context_id": context_id,
                        "current_state": current_state,
                        "target_state": target,
                        "expected_version": expected_version,
                        "current_version": current_version,
                    }

                # 3. Official A2A v1.0.1 FSM transition legality
                allowed = ALLOWED_TASK_TRANSITIONS[current_state]
                if target not in allowed:
                    conn.execute("ROLLBACK")
                    return {
                        "transitioned": False,
                        "status": "ILLEGAL_FSM_TRANSITION",
                        "conflict": False,
                        "tenant_id": tenant,
                        "task_id": tid,
                        "context_id": context_id,
                        "current_state": current_state,
                        "target_state": target,
                        "allowed_targets": sorted(allowed),
                        "current_version": current_version,
                        "expected_version": expected_version,
                    }

                now_utc = _utc_now_iso()
                status_msg = scrubbed_reason or f"Transitioned to {target}"
                cur = conn.execute(
                    """
                    UPDATE tasks
                       SET state = ?,
                           version = version + 1,
                           status_message = ?,
                           updated_at_utc = ?
                     WHERE tenant_id = ?
                       AND task_id = ?
                       AND version = ?
                       AND state NOT IN (
                           'TASK_STATE_COMPLETED',
                           'TASK_STATE_FAILED',
                           'TASK_STATE_CANCELED',
                           'TASK_STATE_REJECTED'
                       )
                    """,
                    (target, status_msg, now_utc, tenant, tid, expected_version),
                )
                if cur.rowcount != 1:  # pragma: no cover - defensive double-CAS guard
                    conn.execute("ROLLBACK")
                    return {
                        "transitioned": False,
                        "status": "CAS_CONFLICT",
                        "conflict": True,
                        "tenant_id": tenant,
                        "task_id": tid,
                        "context_id": context_id,
                        "current_state": current_state,
                        "target_state": target,
                        "expected_version": expected_version,
                        "current_version": current_version,
                    }

                new_version = expected_version + 1
                conn.execute(
                    """
                    INSERT INTO task_transitions (
                        tenant_id, task_id, from_state, to_state, from_version, to_version,
                        actor, reason, transitioned_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant,
                        tid,
                        current_state,
                        target,
                        expected_version,
                        new_version,
                        eff_actor,
                        scrubbed_reason,
                        now_utc,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

        return {
            "transitioned": True,
            "status": "TRANSITIONED",
            "conflict": False,
            "tenant_id": tenant,
            "task_id": tid,
            "context_id": context_id,
            "previous_state": current_state,
            "state": target,
            "previous_version": expected_version,
            "version": new_version,
            "is_terminal": target in TERMINAL_TASK_STATES,
            "actor": eff_actor,
            "reason": scrubbed_reason,
            "updated_at_utc": now_utc,
        }

    def append_artifact(
        self,
        *,
        tenant_id: str,
        task_id: str,
        parts: Any,
        artifact_id: str = "",
        name: str = "",
        mime_type: str = "application/json",
    ) -> dict[str, Any]:
        """Append a DLP-scrubbed (`SPEC_CLASS_14`) SHA-256 hash-chained A2A `Artifact` to a task."""
        tenant = validate_tenant_id(tenant_id)
        tid = (task_id or "").strip()
        if not tid:
            raise ValueError("`task_id` cannot be empty.")

        norm_parts = _normalize_parts(parts)
        scrubbed_parts, part_red = scrub_artifact_dlp(norm_parts)
        scrubbed_name, name_red = scrub_artifact_dlp(str(name or ""))
        eff_mime = (mime_type or "application/json").strip()
        eff_art_id = (artifact_id or "").strip() or f"art_{uuid.uuid4().hex[:12]}"
        dlp_redactions = sorted(set(part_red) | set(name_red))
        dlp_scrubbed = len(dlp_redactions) > 0

        with self._lock:
            conn = self._get_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                task_row = conn.execute(
                    "SELECT state, version FROM tasks WHERE tenant_id = ? AND task_id = ?",
                    (tenant, tid),
                ).fetchone()
                if task_row is None:
                    conn.execute("ROLLBACK")
                    raise LookupError(f"Task `{tid}` not found in tenant `{tenant}`.")

                prev_row = conn.execute(
                    """
                    SELECT artifact_index, artifact_sha256
                      FROM task_artifacts
                     WHERE tenant_id = ? AND task_id = ?
                     ORDER BY artifact_index DESC
                     LIMIT 1
                    """,
                    (tenant, tid),
                ).fetchone()
                if prev_row is None:
                    next_index = 0
                    prev_sha = GENESIS_ARTIFACT_HASH
                else:
                    next_index = int(prev_row["artifact_index"]) + 1
                    prev_sha = str(prev_row["artifact_sha256"])

                art_sha = compute_artifact_entry_sha256(
                    tenant_id=tenant,
                    task_id=tid,
                    artifact_index=next_index,
                    artifact_id=eff_art_id,
                    name=scrubbed_name,
                    mime_type=eff_mime,
                    parts=scrubbed_parts,
                    prev_artifact_sha256=prev_sha,
                )
                now_utc = _utc_now_iso()
                conn.execute(
                    """
                    INSERT INTO task_artifacts (
                        tenant_id, task_id, artifact_index, artifact_id, name, mime_type,
                        parts_json, dlp_scrubbed, dlp_redactions_json, prev_artifact_sha256,
                        artifact_sha256, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant,
                        tid,
                        next_index,
                        eff_art_id,
                        scrubbed_name,
                        eff_mime,
                        json.dumps(scrubbed_parts, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
                        1 if dlp_scrubbed else 0,
                        json.dumps(dlp_redactions, separators=(",", ":")),
                        prev_sha,
                        art_sha,
                        now_utc,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

        return {
            "appended": True,
            "tenant_id": tenant,
            "task_id": tid,
            "artifact_index": next_index,
            "artifact_id": eff_art_id,
            "name": scrubbed_name,
            "mime_type": eff_mime,
            "parts": scrubbed_parts,
            "dlp_scrubbed": dlp_scrubbed,
            "dlp_redactions": dlp_redactions,
            "prev_artifact_sha256": prev_sha,
            "artifact_sha256": art_sha,
            "created_at_utc": now_utc,
        }

    def inspect_task_lineage(self, *, tenant_id: str, task_id: str) -> dict[str, Any]:
        """Fetch tenant-isolated (`WHERE tenant_id = ?`) task state, transition audit log, & artifact chain status."""
        tenant = validate_tenant_id(tenant_id)
        tid = (task_id or "").strip()
        if not tid:
            raise ValueError("`task_id` cannot be empty.")

        with self._lock:
            conn = self._get_conn()
            task_row = conn.execute(
                "SELECT * FROM tasks WHERE tenant_id = ? AND task_id = ?",
                (tenant, tid),
            ).fetchone()
            if task_row is None:
                return {
                    "found": False,
                    "tenant_id": tenant,
                    "task_id": tid,
                    "task": None,
                    "transitions": [],
                    "artifacts": [],
                    "artifact_chain": {
                        "chain_valid": True,
                        "verified_count": 0,
                        "broken_at_index": None,
                        "head_artifact_sha256": GENESIS_ARTIFACT_HASH,
                        "reason": "NO_ARTIFACTS",
                    },
                }

            trans_rows = conn.execute(
                """
                SELECT seq, from_state, to_state, from_version, to_version, actor, reason, transitioned_at_utc
                  FROM task_transitions
                 WHERE tenant_id = ? AND task_id = ?
                 ORDER BY seq ASC
                """,
                (tenant, tid),
            ).fetchall()

            art_rows = conn.execute(
                """
                SELECT artifact_index, artifact_id, name, mime_type, parts_json,
                       dlp_scrubbed, dlp_redactions_json, prev_artifact_sha256, artifact_sha256, created_at_utc
                  FROM task_artifacts
                 WHERE tenant_id = ? AND task_id = ?
                 ORDER BY artifact_index ASC
                """,
                (tenant, tid),
            ).fetchall()

        transitions = [
            {
                "step": idx + 1,
                "from_state": r["from_state"],
                "to_state": r["to_state"],
                "from_version": int(r["from_version"]),
                "to_version": int(r["to_version"]),
                "actor": r["actor"],
                "reason": r["reason"],
                "transitioned_at_utc": r["transitioned_at_utc"],
            }
            for idx, r in enumerate(trans_rows)
        ]

        artifacts = [
            {
                "artifact_index": int(r["artifact_index"]),
                "artifact_id": r["artifact_id"],
                "name": r["name"],
                "mime_type": r["mime_type"],
                "parts": json.loads(r["parts_json"]),
                "dlp_scrubbed": bool(r["dlp_scrubbed"]),
                "dlp_redactions": json.loads(r["dlp_redactions_json"]),
                "prev_artifact_sha256": r["prev_artifact_sha256"],
                "artifact_sha256": r["artifact_sha256"],
                "created_at_utc": r["created_at_utc"],
            }
            for r in art_rows
        ]

        chain_report = verify_artifact_chain(artifacts, tenant_id=tenant, task_id=tid)
        task_dict = {
            "tenant_id": task_row["tenant_id"],
            "task_id": task_row["task_id"],
            "context_id": task_row["context_id"],
            "idempotency_key": task_row["idempotency_key"],
            "state": task_row["state"],
            "is_terminal": str(task_row["state"]) in TERMINAL_TASK_STATES,
            "version": int(task_row["version"]),
            "agent_id": task_row["agent_id"],
            "title": task_row["title"],
            "status_message": task_row["status_message"],
            "metadata": json.loads(task_row["metadata_json"]),
            "created_at_utc": task_row["created_at_utc"],
            "updated_at_utc": task_row["updated_at_utc"],
        }

        return {
            "found": True,
            "tenant_id": tenant,
            "task_id": tid,
            "task": task_dict,
            "transition_count": len(transitions),
            "transitions": transitions,
            "artifact_count": len(artifacts),
            "artifacts": artifacts,
            "artifact_chain": chain_report,
        }

    def validate_push_webhook(
        self,
        *,
        tenant_id: str,
        webhook_url: str,
        payload: dict[str, Any] | str | None = None,
        hmac_secret: str = "",
        signature_header: str = "",
        delivery_id: str = "",
        record_delivery: bool = True,
        resolve_dns: bool = False,
    ) -> dict[str, Any]:
        """Audit `pushNotificationConfig` webhook URL/payload for SSRF, constant-time HMAC-SHA256 & replay lock."""
        tenant = validate_tenant_id(tenant_id)
        ssrf_audit = audit_https_endpoint_ssrf(webhook_url, resolve_dns=resolve_dns)
        ssrf_safe = bool(ssrf_audit["safe"])

        if payload is None:
            canonical_bytes = b"{}"
        elif isinstance(payload, str):
            canonical_bytes = payload.encode("utf-8")
        elif isinstance(payload, dict):
            scrubbed_payload, _ = scrub_artifact_dlp(payload)
            canonical_bytes = _canonical_json_bytes(scrubbed_payload)
        else:
            raise ValueError("`payload` must be a JSON object or string.")

        payload_sha256 = hashlib.sha256(canonical_bytes).hexdigest()

        # Constant-time HMAC-SHA256 `X-A2A-Notification-Signature` verification / minting
        secret = hmac_secret or ""
        provided_sig = (signature_header or "").strip()
        minted_sig_header = ""
        if secret and provided_sig:
            expected_hex = hmac.new(secret.encode("utf-8"), canonical_bytes, hashlib.sha256).hexdigest()
            expected_hdr = f"sha256={expected_hex}"
            candidate_hdr = provided_sig if provided_sig.startswith("sha256=") else f"sha256={provided_sig}"
            if hmac.compare_digest(expected_hdr.lower(), candidate_hdr.lower()):
                signature_status = "VERIFIED_HMAC_SHA256"
                signature_valid = True
            else:
                signature_status = "INVALID_SIGNATURE"
                signature_valid = False
        elif secret and not provided_sig:
            expected_hex = hmac.new(secret.encode("utf-8"), canonical_bytes, hashlib.sha256).hexdigest()
            minted_sig_header = f"sha256={expected_hex}"
            signature_status = "MINTED_HMAC_SHA256"
            signature_valid = True
        elif not secret and provided_sig:
            signature_status = "UNVERIFIED_MISSING_SECRET"
            signature_valid = False
        else:
            signature_status = "NOT_PROVIDED"
            signature_valid = True

        # Replay-lock deduplication keyed by `(tenant_id, delivery_id)`
        clean_delivery_id = (delivery_id or "").strip()
        replay_detected = False
        delivery_status = "STATELESS_NO_DELIVERY_ID"

        if clean_delivery_id:
            if len(clean_delivery_id) > 256:
                raise ValueError("`delivery_id` must be `<= 256` characters.")
            with self._lock:
                conn = self._get_conn()
                conn.execute("BEGIN IMMEDIATE")
                try:
                    seen = conn.execute(
                        "SELECT recorded_at_utc, payload_sha256 FROM webhook_deliveries WHERE tenant_id = ? AND delivery_id = ?",
                        (tenant, clean_delivery_id),
                    ).fetchone()
                    if seen is not None:
                        replay_detected = True
                        delivery_status = "REPLAY_BLOCKED"
                        conn.execute("COMMIT")
                    elif record_delivery and ssrf_safe and signature_valid:
                        now_utc = _utc_now_iso()
                        conn.execute(
                            """
                            INSERT INTO webhook_deliveries (
                                tenant_id, delivery_id, webhook_url, payload_sha256, recorded_at_utc
                            ) VALUES (?, ?, ?, ?, ?)
                            """,
                            (
                                tenant,
                                clean_delivery_id,
                                ssrf_audit["sanitized_url"],
                                payload_sha256,
                                now_utc,
                            ),
                        )
                        delivery_status = "RECORDED_NEW"
                        conn.execute("COMMIT")
                    else:
                        delivery_status = "CHECKED_NOT_RECORDED"
                        conn.execute("COMMIT")
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise

        violations = list(ssrf_audit["violations"])
        if signature_status in {"INVALID_SIGNATURE", "UNVERIFIED_MISSING_SECRET"}:
            violations.append(
                {
                    "code": signature_status,
                    "detail": "X-A2A-Notification-Signature HMAC-SHA256 check failed.",
                }
            )
        if replay_detected:
            violations.append(
                {
                    "code": "WEBHOOK_REPLAY_DETECTED",
                    "detail": f"Duplicate `(tenant_id={tenant!r}, delivery_id={clean_delivery_id!r})` blocked.",
                }
            )

        out: dict[str, Any] = {
            "safe": ssrf_safe and signature_valid and not replay_detected,
            "tenant_id": tenant,
            "sanitized_url": ssrf_audit["sanitized_url"],
            "ssrf_safe": ssrf_safe,
            "payload_sha256": payload_sha256,
            "signature_header_name": "X-A2A-Notification-Signature",
            "signature_status": signature_status,
            "signature_valid": signature_valid,
            "delivery_id": clean_delivery_id or None,
            "replay_detected": replay_detected,
            "delivery_status": delivery_status,
            "violations": violations,
        }
        if minted_sig_header:
            out["minted_signature_header"] = minted_sig_header
            out["outbound_headers"] = {"X-A2A-Notification-Signature": minted_sig_header}
        return out


# Lazy global store cache (NEVER instantiated at import/initialize/tools-list time!)
_STORE_CACHE_LOCK = threading.Lock()
_STORE_CACHE: dict[str, TaskOrchestratorStore] = {}


def get_default_store(db_path: str | Path | None = None) -> TaskOrchestratorStore:
    """Lazily obtain or create the `TaskOrchestratorStore` for the resolved DB target."""
    resolved = resolve_orchestrator_db_path(db_path)
    with _STORE_CACHE_LOCK:
        store = _STORE_CACHE.get(resolved)
        if store is None:
            store = TaskOrchestratorStore(resolved)
            _STORE_CACHE[resolved] = store
        return store


def reset_default_stores() -> None:
    """Close and clear cached default stores (used by tests for clean teardown)."""
    with _STORE_CACHE_LOCK:
        for store in _STORE_CACHE.values():
            store.close()
        _STORE_CACHE.clear()


def _is_scope_covered(child_scope: str, parent_scopes: set[str]) -> bool:
    """Return True if `child_scope` is authorized within `parent_scopes` (exact or `prefix:*` attenuation)."""
    if "*" in parent_scopes or child_scope in parent_scopes:
        return True
    for p in parent_scopes:
        if p.endswith(":*") and child_scope.startswith(p[:-1]):
            return True
    return False


def validate_agent_dag(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]] | None = None,
    *,
    max_budget_ms: int = 60000,
) -> dict[str, Any]:
    """Validate a multi-agent A2A execution DAG via Kahn's sort, SLA critical path, S4-REJECT-005 & scope guard."""
    if not isinstance(nodes, list) or not nodes:
        raise ValueError("`nodes` must be a non-empty list of agent DAG node definitions.")
    if isinstance(max_budget_ms, bool) or not isinstance(max_budget_ms, int) or max_budget_ms <= 0:
        raise ValueError("`max_budget_ms` must be a positive integer.")

    edge_list = edges if isinstance(edges, list) else []
    violations: list[dict[str, Any]] = []
    card_findings: list[dict[str, Any]] = []
    scope_escalations: list[dict[str, Any]] = []

    node_map: dict[str, dict[str, Any]] = {}
    node_timeouts: dict[str, int] = {}
    node_scopes: dict[str, set[str]] = {}

    for idx, raw_node in enumerate(nodes):
        if not isinstance(raw_node, dict):
            raise ValueError(f"Node at index {idx} must be a JSON object.")
        nid = str(raw_node.get("id") or "").strip()
        if not nid:
            raise ValueError(f"Node at index {idx} is missing a non-empty `id`.")
        if nid in node_map:
            violations.append(
                {
                    "code": "DUPLICATE_NODE_ID",
                    "node": nid,
                    "detail": f"Duplicate DAG node ID `{nid}`.",
                }
            )
            continue

        node_map[nid] = raw_node
        raw_timeout = raw_node.get("timeout_ms", 5000)
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, int) or raw_timeout <= 0:
            violations.append(
                {
                    "code": "INVALID_TIMEOUT_MS",
                    "node": nid,
                    "detail": f"Node `{nid}` has invalid `timeout_ms` ({raw_timeout!r}); must be > 0.",
                }
            )
            node_timeouts[nid] = 0
        else:
            node_timeouts[nid] = raw_timeout

        raw_scopes = raw_node.get("scopes") or []
        if not isinstance(raw_scopes, list):
            raise ValueError(f"Node `{nid}` `scopes` must be a list of strings.")
        node_scopes[nid] = {str(s).strip() for s in raw_scopes if str(s).strip()}

        # Audit `agent_card_url` & optional inline `agent_card` (`S4-REJECT-005` + HTTPS SSRF guard)
        card_url = str(raw_node.get("agent_card_url") or "").strip()
        url_audit = audit_https_endpoint_ssrf(card_url)
        parsed_url = urllib.parse.urlsplit(card_url)
        path_lower = (parsed_url.path or "").lower()

        node_card_issues: list[str] = []
        if not url_audit["safe"]:
            for v in url_audit["violations"]:
                node_card_issues.append(v["code"])
                if v["code"] == "NON_HTTPS_SCHEME":
                    violations.append(
                        {
                            "code": "NON_HTTPS_AGENT_CARD_URL",
                            "rule": "S4-REJECT-005",
                            "node": nid,
                            "detail": f"Node `{nid}` agent-card URL `{card_url}` must use `https://` (S4-REJECT-005).",
                        }
                    )
                else:
                    violations.append(
                        {
                            "code": v["code"],
                            "node": nid,
                            "detail": f"Node `{nid}` agent-card URL `{card_url}`: {v['detail']}",
                        }
                    )

        if path_lower.endswith("/.well-known/agent.json"):
            node_card_issues.append("S4-REJECT-005")
            violations.append(
                {
                    "code": "S4-REJECT-005",
                    "node": nid,
                    "detail": (
                        f"Node `{nid}` references legacy v0.3 `/.well-known/agent.json`; "
                        "A2A v1.0.1 requires `/.well-known/agent-card.json`."
                    ),
                }
            )

        inline_card = raw_node.get("agent_card")
        if isinstance(inline_card, dict):
            extra_keys = sorted(set(inline_card.keys()) - ALLOWED_V1_AGENT_CARD_KEYS)
            if extra_keys:
                node_card_issues.append("S4-REJECT-005")
                legacy_hit = sorted(set(extra_keys) & LEGACY_V03_AGENT_CARD_KEYS)
                violations.append(
                    {
                        "code": "S4-REJECT-005",
                        "node": nid,
                        "unmodeled_keys": extra_keys,
                        "legacy_v03_keys": legacy_hit,
                        "detail": (
                            f"Node `{nid}` inline `agent_card` contains unmodeled top-level keys {extra_keys} "
                            "that break strict ProtoJSON/JCS verification (`S4-REJECT-005`)."
                        ),
                    }
                )

        card_findings.append(
            {
                "node": nid,
                "agent_card_url": url_audit["sanitized_url"] or card_url,
                "compliant": len(node_card_issues) == 0,
                "issues": sorted(set(node_card_issues)),
            }
        )

    adj: dict[str, list[str]] = {nid: [] for nid in node_map}
    parents: dict[str, list[str]] = {nid: [] for nid in node_map}
    in_degree: dict[str, int] = {nid: 0 for nid in node_map}
    seen_edges: set[tuple[str, str]] = set()
    self_loop_nodes: set[str] = set()

    for idx, raw_edge in enumerate(edge_list):
        if not isinstance(raw_edge, dict):
            raise ValueError(f"Edge at index {idx} must be a JSON object with `from` and `to`.")
        u = str(raw_edge.get("from") or "").strip()
        v = str(raw_edge.get("to") or "").strip()
        if not u or not v:
            raise ValueError(f"Edge at index {idx} must specify non-empty `from` and `to` node IDs.")
        if u not in node_map or v not in node_map:
            missing = [x for x in (u, v) if x not in node_map]
            violations.append(
                {
                    "code": "DANGLING_EDGE_NODE",
                    "edge": f"{u}->{v}",
                    "missing_nodes": missing,
                    "detail": f"Edge `{u} -> {v}` references undefined node(s): {missing}.",
                }
            )
            continue

        if u == v:
            self_loop_nodes.add(u)
            violations.append(
                {
                    "code": "DAG_CYCLE_DETECTED",
                    "cycle_nodes": [u],
                    "detail": f"Self-loop edge `{u} -> {u}` creates an immediate cycle.",
                }
            )
            continue

        if (u, v) in seen_edges:
            continue
        seen_edges.add((u, v))
        adj[u].append(v)
        parents[v].append(u)
        in_degree[v] += 1

        # Confused-deputy scope widening check (`child_scopes - parent_scopes`)
        p_scopes = node_scopes[u]
        c_scopes = node_scopes[v]
        widened = sorted(s for s in c_scopes if not _is_scope_covered(s, p_scopes))
        if widened:
            esc = {
                "from": u,
                "to": v,
                "parent_scopes": sorted(p_scopes),
                "child_scopes": sorted(c_scopes),
                "widened_scopes": widened,
            }
            scope_escalations.append(esc)
            violations.append(
                {
                    "code": "CONFUSED_DEPUTY_SCOPE_WIDENING",
                    "edge": f"{u}->{v}",
                    "node": v,
                    "widened_scopes": widened,
                    "detail": (
                        f"Child agent `{v}` requests unattenuated scope(s) {widened} not held by parent `{u}`."
                    ),
                }
            )

    # Kahn's topological sort + wave layering
    work_in_deg = dict(in_degree)
    ready = sorted(nid for nid, deg in work_in_deg.items() if deg == 0 and nid not in self_loop_nodes)
    topological_order: list[str] = []
    execution_waves: list[list[str]] = []

    while ready:
        wave = list(ready)
        execution_waves.append(wave)
        next_ready: list[str] = []
        for u in wave:
            topological_order.append(u)
            for v in sorted(adj[u]):
                work_in_deg[v] -= 1
                if work_in_deg[v] == 0 and v not in self_loop_nodes:
                    next_ready.append(v)
        ready = sorted(next_ready)

    has_cycle = len(topological_order) < len(node_map) or bool(self_loop_nodes)
    cycle_nodes: list[str] = []
    if len(topological_order) < len(node_map):
        visited = set(topological_order)
        cycle_nodes = sorted(nid for nid in node_map if nid not in visited)
        if not self_loop_nodes:
            violations.append(
                {
                    "code": "DAG_CYCLE_DETECTED",
                    "cycle_nodes": cycle_nodes,
                    "detail": f"Kahn's topological sort detected a dependency cycle involving nodes: {cycle_nodes}.",
                }
            )
    elif self_loop_nodes:
        cycle_nodes = sorted(self_loop_nodes)

    # Critical-path latency budget DP (only well-defined on acyclic DAGs)
    critical_path_ms: int | None = None
    critical_path_nodes: list[str] = []
    within_sla_budget = not has_cycle

    if not has_cycle and topological_order:
        dp_ms: dict[str, int] = {}
        dp_prev: dict[str, str | None] = {}
        for u in topological_order:
            best_parent: str | None = None
            best_ms = 0
            for p in parents[u]:
                if dp_ms[p] > best_ms or (dp_ms[p] == best_ms and best_parent is None):
                    best_ms = dp_ms[p]
                    best_parent = p
            dp_ms[u] = best_ms + node_timeouts[u]
            dp_prev[u] = best_parent

        sink = max(topological_order, key=lambda n: dp_ms[n])
        critical_path_ms = dp_ms[sink]
        cur_node: str | None = sink
        while cur_node is not None:
            critical_path_nodes.append(cur_node)
            cur_node = dp_prev[cur_node]
        critical_path_nodes.reverse()

        within_sla_budget = critical_path_ms <= max_budget_ms
        if not within_sla_budget:
            violations.append(
                {
                    "code": "CRITICAL_PATH_BUDGET_EXCEEDED",
                    "critical_path_ms": critical_path_ms,
                    "max_budget_ms": max_budget_ms,
                    "critical_path_nodes": critical_path_nodes,
                    "detail": (
                        f"Critical-path latency {critical_path_ms}ms across {critical_path_nodes} "
                        f"exceeds `max_budget_ms` ({max_budget_ms}ms)."
                    ),
                }
            )

    return {
        "valid": len(violations) == 0,
        "node_count": len(node_map),
        "edge_count": len(seen_edges),
        "has_cycle": has_cycle,
        "cycle_nodes": cycle_nodes,
        "topological_order": topological_order if not has_cycle else [],
        "execution_waves": execution_waves if not has_cycle else [],
        "critical_path_ms": critical_path_ms,
        "critical_path_nodes": critical_path_nodes,
        "max_budget_ms": max_budget_ms,
        "within_sla_budget": within_sla_budget,
        "scope_escalations": scope_escalations,
        "card_findings": card_findings,
        "violations": violations,
    }


_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9_]")


def _mermaid_safe_id(raw: str, prefix: str = "n") -> str:
    cleaned = _SAFE_ID_RE.sub("_", raw).strip("_")
    if not cleaned or cleaned[0].isdigit():
        return f"{prefix}_{cleaned or 'node'}"
    return f"{prefix}_{cleaned}"


def _mermaid_safe_label(raw: str) -> str:
    text = str(raw or "").replace('"', "'").replace("\n", " ").replace("\r", " ")
    text = text.replace("<", "(").replace(">", ")").strip()
    return text[:96]


def render_mermaid_trace(
    *,
    mode: str = "",
    tenant_id: str = "",
    task_id: str = "",
    nodes: list[dict[str, Any]] | None = None,
    edges: list[dict[str, Any]] | None = None,
    max_budget_ms: int = 60000,
    store: TaskOrchestratorStore | None = None,
) -> dict[str, Any]:
    """Render a GitHub-compatible Mermaid `stateDiagram-v2` (task FSM) or `flowchart LR` (multi-agent DAG)."""
    eff_mode = (mode or "").strip().lower()
    if not eff_mode:
        eff_mode = "agent_dag" if nodes else "task_fsm"

    if eff_mode == "agent_dag":
        if not nodes:
            raise ValueError("`nodes` is required when rendering `mode='agent_dag'`.")
        dag_report = validate_agent_dag(nodes, edges or [], max_budget_ms=max_budget_ms)
        crit_set = set(dag_report["critical_path_nodes"])
        esc_edges = {(e["from"], e["to"]): e["widened_scopes"] for e in dag_report["scope_escalations"]}

        lines = ["flowchart LR"]
        id_lookup: dict[str, str] = {}
        for idx, n in enumerate(nodes):
            nid = str(n.get("id") or f"node_{idx}").strip()
            mid = _mermaid_safe_id(nid, f"ag{idx}")
            id_lookup[nid] = mid
            timeout_val = n.get("timeout_ms", 5000)
            label = _mermaid_safe_label(f"{nid} ({timeout_val}ms)")
            lines.append(f'    {mid}["{label}"]')

        for raw_edge in edges or []:
            u = str(raw_edge.get("from") or "").strip()
            v = str(raw_edge.get("to") or "").strip()
            if u in id_lookup and v in id_lookup:
                if (u, v) in esc_edges:
                    esc_txt = _mermaid_safe_label("SCOPE_WIDENING: " + ",".join(esc_edges[(u, v)]))
                    lines.append(f'    {id_lookup[u]} -. "{esc_txt}" .-> {id_lookup[v]}')
                else:
                    lines.append(f"    {id_lookup[u]} --> {id_lookup[v]}")

        if crit_set:
            lines.append("    classDef critical stroke:#22d3ee,stroke-width:3px;")
            for c_nid in dag_report["critical_path_nodes"]:
                if c_nid in id_lookup:
                    lines.append(f"    class {id_lookup[c_nid]} critical;")

        mermaid_src = "\n".join(lines)
        return {
            "mode": "agent_dag",
            "diagram_type": "flowchart LR",
            "dag_valid": dag_report["valid"],
            "critical_path_ms": dag_report["critical_path_ms"],
            "mermaid": mermaid_src,
            "fenced_markdown": f"```mermaid\n{mermaid_src}\n```",
        }

    if eff_mode == "task_fsm":
        if task_id:
            eff_store = store if store is not None else get_default_store()
            lineage = eff_store.inspect_task_lineage(tenant_id=tenant_id, task_id=task_id)
            if not lineage["found"]:
                raise LookupError(f"Task `{task_id}` not found in tenant `{tenant_id}`.")
            lines = ["stateDiagram-v2"]
            for tr in lineage["transitions"]:
                src = "[*]" if tr["from_state"] is None else str(tr["from_state"])
                dst = str(tr["to_state"])
                lbl = _mermaid_safe_label(
                    f"#{tr['step']} {tr['actor']} (v{tr['from_version']}->v{tr['to_version']})"
                )
                lines.append(f"    {src} --> {dst}: {lbl}")
            if lineage["task"]["is_terminal"]:
                lines.append(f"    {lineage['task']['state']} --> [*]")
            mermaid_src = "\n".join(lines)
            return {
                "mode": "task_fsm",
                "diagram_type": "stateDiagram-v2",
                "tenant_id": lineage["tenant_id"],
                "task_id": lineage["task_id"],
                "current_state": lineage["task"]["state"],
                "version": lineage["task"]["version"],
                "artifact_chain_valid": lineage["artifact_chain"]["chain_valid"],
                "mermaid": mermaid_src,
                "fenced_markdown": f"```mermaid\n{mermaid_src}\n```",
            }

        # Canonical A2A v1.0.1 FSM reference diagram when no specific `task_id` is supplied
        lines = [
            "stateDiagram-v2",
            "    [*] --> TASK_STATE_SUBMITTED",
            "    TASK_STATE_SUBMITTED --> TASK_STATE_WORKING",
            "    TASK_STATE_SUBMITTED --> TASK_STATE_INPUT_REQUIRED",
            "    TASK_STATE_SUBMITTED --> TASK_STATE_AUTH_REQUIRED",
            "    TASK_STATE_SUBMITTED --> TASK_STATE_REJECTED",
            "    TASK_STATE_WORKING --> TASK_STATE_INPUT_REQUIRED",
            "    TASK_STATE_WORKING --> TASK_STATE_AUTH_REQUIRED",
            "    TASK_STATE_WORKING --> TASK_STATE_COMPLETED",
            "    TASK_STATE_WORKING --> TASK_STATE_FAILED",
            "    TASK_STATE_WORKING --> TASK_STATE_CANCELED",
            "    TASK_STATE_INPUT_REQUIRED --> TASK_STATE_WORKING",
            "    TASK_STATE_INPUT_REQUIRED --> TASK_STATE_CANCELED",
            "    TASK_STATE_AUTH_REQUIRED --> TASK_STATE_WORKING",
            "    TASK_STATE_AUTH_REQUIRED --> TASK_STATE_REJECTED",
            "    TASK_STATE_COMPLETED --> [*]",
            "    TASK_STATE_FAILED --> [*]",
            "    TASK_STATE_CANCELED --> [*]",
            "    TASK_STATE_REJECTED --> [*]",
        ]
        mermaid_src = "\n".join(lines)
        return {
            "mode": "task_fsm",
            "diagram_type": "stateDiagram-v2",
            "canonical_spec": "A2A v1.0.1",
            "mermaid": mermaid_src,
            "fenced_markdown": f"```mermaid\n{mermaid_src}\n```",
        }

    raise ValueError(f"Unsupported `mode` {mode!r}; expected `'task_fsm'` or `'agent_dag'`.")
