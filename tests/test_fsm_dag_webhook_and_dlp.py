"""Comprehensive Unit & Concurrency Tests for SQLite-WAL A2A v1.0.1 Task FSM, DLP, SSRF & DAG Engine."""

from __future__ import annotations

import concurrent.futures
import json
import sqlite3
import threading
from pathlib import Path

import pytest

from a2a_task_orchestrator_mcp.dlp_and_ssrf import (
    TenantIsolationError,
    audit_https_endpoint_ssrf,
    scrub_artifact_dlp,
    validate_tenant_id,
)
from a2a_task_orchestrator_mcp.orchestrator_core import (
    TERMINAL_TASK_STATES,
    TaskOrchestratorStore,
    render_mermaid_trace,
    resolve_orchestrator_db_path,
    validate_agent_dag,
)


@pytest.mark.parametrize(
    "bad_tenant",
    [
        "",
        "   ",
        "*",
        "tenant_*",
        "tenant_%_all",
        "tenant_?",
        "all",
        "ANY",
        "wildcard",
        "../escape",
        "tenant/slash",
        "x",
    ],
)
def test_spec_class_13_rejects_empty_wildcard_and_malformed_tenants(bad_tenant: str) -> None:
    with pytest.raises(TenantIsolationError, match="SPEC_CLASS_13"):
        validate_tenant_id(bad_tenant)


def test_idempotent_task_creation_and_cross_tenant_isolation() -> None:
    store = TaskOrchestratorStore(":memory:")
    try:
        t1 = store.create_task(
            tenant_id="tenant_alpha",
            idempotency_key="req-001",
            task_id="task_shared_name",
            context_id="ctx_alpha_1",
            title="Alpha audit",
        )
        assert t1["created"] is True
        assert t1["dedup_status"] == "CLAIMED_NEW"
        assert t1["state"] == "TASK_STATE_SUBMITTED"
        assert t1["version"] == 1

        # Exact retry returns DEDUPED_EXISTING without bumping version
        t1_dup = store.create_task(
            tenant_id="tenant_alpha",
            idempotency_key="req-001",
            title="Ignored retry title",
        )
        assert t1_dup["created"] is False
        assert t1_dup["dedup_status"] == "DEDUPED_EXISTING"
        assert t1_dup["task_id"] == "task_shared_name"
        assert t1_dup["version"] == 1
        assert t1_dup["title"] == "Alpha audit"

        # Different idempotency_key colliding on same explicit task_id in same tenant raises ValueError
        with pytest.raises(ValueError, match="already exists"):
            store.create_task(
                tenant_id="tenant_alpha",
                idempotency_key="req-002",
                task_id="task_shared_name",
            )

        # Separate tenant can independently use same idempotency_key and task_id (`SPEC_CLASS_13`)
        t2 = store.create_task(
            tenant_id="tenant_bravo",
            idempotency_key="req-001",
            task_id="task_shared_name",
            title="Bravo isolated task",
        )
        assert t2["created"] is True
        assert t2["dedup_status"] == "CLAIMED_NEW"

        # Cross-tenant lineage lookup cannot see another tenant's exclusive task
        store.create_task(tenant_id="tenant_alpha", idempotency_key="req-secret", task_id="task_alpha_only")
        leak_probe = store.inspect_task_lineage(tenant_id="tenant_bravo", task_id="task_alpha_only")
        assert leak_probe["found"] is False

        # Cross-tenant transition cannot mutate another tenant's exclusive task
        tr_probe = store.transition_task(
            tenant_id="tenant_bravo",
            task_id="task_alpha_only",
            target_state="TASK_STATE_CANCELED",
            expected_version=1,
        )
        assert tr_probe["status"] == "TASK_NOT_FOUND"
    finally:
        store.close()


def test_full_a2a_v1_fsm_lifecycle_and_illegal_transitions() -> None:
    store = TaskOrchestratorStore(":memory:")
    try:
        store.create_task(tenant_id="tenant_fsm", idempotency_key="k1", task_id="t_lifecycle")

        # SUBMITTED (v1) -> WORKING (v2) -> INPUT_REQUIRED (v3) -> WORKING (v4) -> AUTH_REQUIRED (v5) -> WORKING (v6) -> COMPLETED (v7)
        steps = [
            ("TASK_STATE_WORKING", 1, 2),
            ("TASK_STATE_INPUT_REQUIRED", 2, 3),
            ("TASK_STATE_WORKING", 3, 4),
            ("TASK_STATE_AUTH_REQUIRED", 4, 5),
            ("TASK_STATE_WORKING", 5, 6),
            ("TASK_STATE_COMPLETED", 6, 7),
        ]
        for next_state, exp_v, new_v in steps:
            res = store.transition_task(
                tenant_id="tenant_fsm",
                task_id="t_lifecycle",
                target_state=next_state,
                expected_version=exp_v,
                actor="worker_1",
            )
            assert res["transitioned"] is True
            assert res["status"] == "TRANSITIONED"
            assert res["version"] == new_v

        # Test illegal FSM jump: INPUT_REQUIRED -> COMPLETED directly is forbidden (must resume WORKING first)
        store.create_task(tenant_id="tenant_fsm", idempotency_key="k2", task_id="t_illegal")
        store.transition_task(
            tenant_id="tenant_fsm",
            task_id="t_illegal",
            target_state="TASK_STATE_INPUT_REQUIRED",
            expected_version=1,
        )
        illegal = store.transition_task(
            tenant_id="tenant_fsm",
            task_id="t_illegal",
            target_state="TASK_STATE_COMPLETED",
            expected_version=2,
        )
        assert illegal["transitioned"] is False
        assert illegal["status"] == "ILLEGAL_FSM_TRANSITION"
        assert "TASK_STATE_WORKING" in illegal["allowed_targets"]
    finally:
        store.close()


@pytest.mark.parametrize("terminal_state", sorted(TERMINAL_TASK_STATES))
@pytest.mark.parametrize("resurrect_target", ["TASK_STATE_WORKING", "TASK_STATE_SUBMITTED", "TASK_STATE_COMPLETED"])
def test_terminal_states_are_strictly_immutable_against_toctou_resurrection(
    terminal_state: str, resurrect_target: str
) -> None:
    store = TaskOrchestratorStore(":memory:")
    try:
        store.create_task(tenant_id="tenant_term", idempotency_key="idem-term", task_id="task_term")
        first = store.transition_task(
            tenant_id="tenant_term",
            task_id="task_term",
            target_state=terminal_state,
            expected_version=1,
        )
        assert first["transitioned"] is True
        assert first["is_terminal"] is True

        attempt = store.transition_task(
            tenant_id="tenant_term",
            task_id="task_term",
            target_state=resurrect_target,
            expected_version=2,
        )
        assert attempt["transitioned"] is False
        assert attempt["status"] == "TERMINAL_STATE_IMMUTABLE"
        assert attempt["current_state"] == terminal_state
    finally:
        store.close()


@pytest.mark.parametrize("use_wal_file", [False, True])
def test_20_thread_concurrent_cas_transition_race_single_winner(tmp_path: Path, use_wal_file: bool) -> None:
    """20 concurrent threads racing on `expected_version=1` -> exact 1 winner & 19 `CAS_CONFLICT`."""
    db_target: str | Path = (tmp_path / "cas_race_wal.sqlite") if use_wal_file else ":memory:"
    store = TaskOrchestratorStore(db_target)
    try:
        store.create_task(tenant_id="tenant_race", idempotency_key="race-1", task_id="task_race_20")
        barrier = threading.Barrier(20)

        def _worker(idx: int) -> dict[str, object]:
            barrier.wait(timeout=10.0)
            return store.transition_task(
                tenant_id="tenant_race",
                task_id="task_race_20",
                target_state="TASK_STATE_WORKING",
                expected_version=1,
                actor=f"worker_{idx:02d}",
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(_worker, range(20)))

        winners = [r for r in results if r["status"] == "TRANSITIONED"]
        conflicts = [r for r in results if r["status"] == "CAS_CONFLICT"]

        assert len(winners) == 1, f"Expected exactly 1 CAS winner, got {len(winners)}"
        assert len(conflicts) == 19, f"Expected 19 CAS_CONFLICT responses, got {len(conflicts)}"
        assert winners[0]["version"] == 2
        assert all(c["conflict"] is True for c in conflicts)

        lineage = store.inspect_task_lineage(tenant_id="tenant_race", task_id="task_race_20")
        assert lineage["task"]["version"] == 2
        assert lineage["task"]["state"] == "TASK_STATE_WORKING"
        assert lineage["transition_count"] == 2  # initial SUBMITTED + single winning WORKING
    finally:
        store.close()


def test_spec_class_14_dlp_scrubbing_and_tamper_evident_sha256_artifact_chain(tmp_path: Path) -> None:
    db_file = tmp_path / "artifacts_wal.sqlite"
    store = TaskOrchestratorStore(db_file)
    try:
        store.create_task(tenant_id="tenant_dlp", idempotency_key="dlp-1", task_id="task_dlp_chain")

        # Build synthetic secret strings dynamically so repo static DLP scans stay 100% clean
        fake_bearer = "Bearer " + "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        fake_openai = "sk-proj-" + ("A9b8C7d6" * 4)
        fake_gh = "ghp_" + ("Z1x2C3v4B5n6" * 3)
        fake_visa = "4111" + " " + "1111" + " " + "1111" + " " + "1111"
        fake_cvv = "cvv: 987"

        scrubbed_preview, cats = scrub_artifact_dlp(
            {
                "note": f"Auth {fake_bearer}, key {fake_openai}, gh {fake_gh}, card {fake_visa}, {fake_cvv}",
                "api_key": "raw-secret-field-value",
            }
        )
        assert set(cats) >= {"BEARER_TOKEN", "API_KEY", "PAYMENT_CARD", "CVV"}
        assert fake_openai not in json.dumps(scrubbed_preview)
        assert fake_visa not in json.dumps(scrubbed_preview)
        assert "[REDACTED_PAYMENT_CARD]" in json.dumps(scrubbed_preview)

        a0 = store.append_artifact(
            tenant_id="tenant_dlp",
            task_id="task_dlp_chain",
            name="step-0",
            parts=[{"kind": "text", "text": f"Header {fake_bearer} and card {fake_visa}"}],
        )
        a1 = store.append_artifact(
            tenant_id="tenant_dlp",
            task_id="task_dlp_chain",
            name="step-1",
            parts=[{"kind": "data", "data": {"result": "clean summary", "gh": fake_gh}}],
        )
        a2 = store.append_artifact(
            tenant_id="tenant_dlp",
            task_id="task_dlp_chain",
            name="step-2",
            parts="Final plain-text synthesis artifact",
        )

        assert a0["dlp_scrubbed"] is True
        assert a0["prev_artifact_sha256"] == "0" * 64
        assert a1["prev_artifact_sha256"] == a0["artifact_sha256"]
        assert a2["prev_artifact_sha256"] == a1["artifact_sha256"]

        lineage_ok = store.inspect_task_lineage(tenant_id="tenant_dlp", task_id="task_dlp_chain")
        assert lineage_ok["artifact_chain"]["chain_valid"] is True
        assert lineage_ok["artifact_chain"]["verified_count"] == 3

        # Simulate out-of-band SQLite row tampering at index 1 -> verify_artifact_chain catches it!
        raw_conn = sqlite3.connect(str(db_file))
        try:
            raw_conn.execute(
                "UPDATE task_artifacts SET parts_json = ? WHERE tenant_id = ? AND task_id = ? AND artifact_index = 1",
                ('[{"kind":"text","text":"FORGED_PAYLOAD"}]', "tenant_dlp", "task_dlp_chain"),
            )
            raw_conn.commit()
        finally:
            raw_conn.close()

        lineage_tampered = store.inspect_task_lineage(tenant_id="tenant_dlp", task_id="task_dlp_chain")
        assert lineage_tampered["artifact_chain"]["chain_valid"] is False
        assert lineage_tampered["artifact_chain"]["broken_at_index"] == 1
        assert "Tampered artifact payload" in lineage_tampered["artifact_chain"]["reason"]
    finally:
        store.close()


@pytest.mark.parametrize(
    ("bad_url", "expected_code"),
    [
        ("http://hooks.khoaphan.dev/a2a", "NON_HTTPS_SCHEME"),
        ("ftp://hooks.khoaphan.dev/a2a", "NON_HTTPS_SCHEME"),
        ("https://admin:hunter2@hooks.khoaphan.dev/a2a", "EMBEDDED_URL_CREDENTIALS"),
        ("https://localhost/webhook", "INTERNAL_HOSTNAME_BLOCKED"),
        ("https://metadata.google.internal/computeMetadata/v1/", "INTERNAL_HOSTNAME_BLOCKED"),
        ("https://service.corp.internal/hook", "INTERNAL_HOSTNAME_BLOCKED"),
        ("https://127.0.0.1:8443/hook", "SSRF_LOOPBACK_BLOCKED"),
        ("https://0x7f000001/hook", "SSRF_LOOPBACK_BLOCKED"),
        ("https://10.24.0.8/hook", "SSRF_RFC1918_PRIVATE_BLOCKED"),
        ("https://172.16.10.4/hook", "SSRF_RFC1918_PRIVATE_BLOCKED"),
        ("https://172.31.255.250/hook", "SSRF_RFC1918_PRIVATE_BLOCKED"),
        ("https://192.168.1.50/hook", "SSRF_RFC1918_PRIVATE_BLOCKED"),
        ("https://169.254.169.254/latest/meta-data/iam/", "SSRF_LINK_LOCAL_IMDS_BLOCKED"),
        ("https://100.64.12.5/hook", "SSRF_CGNAT_BLOCKED"),
        ("https://[::1]/hook", "SSRF_LOOPBACK_BLOCKED"),
        ("https://[fc00::1]/hook", "SSRF_IPV6_ULA_BLOCKED"),
        ("https://[fd12:3456:789a::1]/hook", "SSRF_IPV6_ULA_BLOCKED"),
        ("https://[fe80::1]/hook", "SSRF_LINK_LOCAL_IMDS_BLOCKED"),
        ("https://[::ffff:169.254.169.254]/latest/", "SSRF_LINK_LOCAL_IMDS_BLOCKED"),
    ],
)
def test_ssrf_guard_blocks_private_loopback_imds_ipv6_and_credential_urls(
    bad_url: str, expected_code: str
) -> None:
    audit = audit_https_endpoint_ssrf(bad_url)
    assert audit["safe"] is False
    codes = {v["code"] for v in audit["violations"]}
    assert expected_code in codes


def test_webhook_hmac_sha256_verification_and_tenant_scoped_replay_lock() -> None:
    store = TaskOrchestratorStore(":memory:")
    try:
        secret = "whsec-ephemeral-unit-test-hmac"
        payload = {"event": "task.completed", "task_id": "t_100"}

        # 1. Mint signature & record delivery `deliv_001` for tenant_a
        first = store.validate_push_webhook(
            tenant_id="tenant_a",
            webhook_url="https://hooks.khoaphan.dev/a2a/callback",
            payload=payload,
            hmac_secret=secret,
            delivery_id="deliv_001",
        )
        assert first["safe"] is True
        assert first["signature_status"] == "MINTED_HMAC_SHA256"
        assert first["delivery_status"] == "RECORDED_NEW"
        minted_sig = first["minted_signature_header"]
        assert minted_sig.startswith("sha256=")

        # 2. Verify valid signature on fresh delivery `deliv_002`
        second = store.validate_push_webhook(
            tenant_id="tenant_a",
            webhook_url="https://hooks.khoaphan.dev/a2a/callback",
            payload=payload,
            hmac_secret=secret,
            signature_header=minted_sig,
            delivery_id="deliv_002",
        )
        assert second["safe"] is True
        assert second["signature_status"] == "VERIFIED_HMAC_SHA256"
        assert second["replay_detected"] is False

        # 3. Replay of `deliv_002` in `tenant_a` is blocked!
        replay = store.validate_push_webhook(
            tenant_id="tenant_a",
            webhook_url="https://hooks.khoaphan.dev/a2a/callback",
            payload=payload,
            hmac_secret=secret,
            signature_header=minted_sig,
            delivery_id="deliv_002",
        )
        assert replay["safe"] is False
        assert replay["replay_detected"] is True
        assert replay["delivery_status"] == "REPLAY_BLOCKED"

        # 4. Separate `tenant_b` is isolated from `tenant_a`'s delivery_id namespace
        other_tenant = store.validate_push_webhook(
            tenant_id="tenant_b",
            webhook_url="https://hooks.khoaphan.dev/a2a/callback",
            payload=payload,
            hmac_secret=secret,
            signature_header=minted_sig,
            delivery_id="deliv_002",
        )
        assert other_tenant["safe"] is True
        assert other_tenant["replay_detected"] is False

        # 5. Tampered signature is rejected in constant time and NOT recorded in replay lock
        forged = store.validate_push_webhook(
            tenant_id="tenant_a",
            webhook_url="https://hooks.khoaphan.dev/a2a/callback",
            payload=payload,
            hmac_secret=secret,
            signature_header="sha256=" + ("0" * 64),
            delivery_id="deliv_forged_not_saved",
        )
        assert forged["safe"] is False
        assert forged["signature_status"] == "INVALID_SIGNATURE"
        assert forged["delivery_status"] == "CHECKED_NOT_RECORDED"
    finally:
        store.close()


def test_agent_dag_kahn_toposort_critical_path_cycles_s4_and_scope_widening() -> None:
    # 1. Valid 4-node diamond DAG with wildcard scope attenuation
    valid_dag = validate_agent_dag(
        nodes=[
            {
                "id": "coordinator",
                "agent_card_url": "https://khoaphan.dev/.well-known/agent-card.json",
                "scopes": ["tasks:*", "artifacts:write"],
                "timeout_ms": 1000,
            },
            {
                "id": "scanner",
                "agent_card_url": "https://scanner.example.com/.well-known/agent-card.json",
                "scopes": ["tasks:read"],
                "timeout_ms": 4000,
            },
            {
                "id": "verifier",
                "agent_card_url": "https://verifier.example.com/.well-known/agent-card.json",
                "scopes": ["tasks:read"],
                "timeout_ms": 2000,
            },
            {
                "id": "reporter",
                "agent_card_url": "https://reporter.example.com/.well-known/agent-card.json",
                "scopes": ["tasks:read"],
                "timeout_ms": 1500,
            },
        ],
        edges=[
            {"from": "coordinator", "to": "scanner"},
            {"from": "coordinator", "to": "verifier"},
            {"from": "scanner", "to": "reporter"},
            {"from": "verifier", "to": "reporter"},
        ],
        max_budget_ms=10000,
    )
    assert valid_dag["valid"] is True
    assert valid_dag["has_cycle"] is False
    assert valid_dag["execution_waves"] == [["coordinator"], ["scanner", "verifier"], ["reporter"]]
    assert valid_dag["critical_path_ms"] == 6500  # 1000 + 4000 + 1500
    assert valid_dag["critical_path_nodes"] == ["coordinator", "scanner", "reporter"]

    # 2. Cycle + Confused-Deputy Scope Widening + S4-REJECT-005 + non-HTTPS agent-card
    bad_dag = validate_agent_dag(
        nodes=[
            {
                "id": "n1",
                "agent_card_url": "http://insecure.example.com/.well-known/agent.json",
                "scopes": ["tasks:read"],
                "timeout_ms": 2000,
                "agent_card": {
                    "name": "Bad Card",
                    "homepage": "https://unmodeled.example.com",
                    "protocolVersion": "0.3.0",
                },
            },
            {
                "id": "n2",
                "agent_card_url": "https://worker.example.com/.well-known/agent-card.json",
                "scopes": ["tasks:read", "billing:refund_admin"],
                "timeout_ms": 3000,
            },
            {
                "id": "n3",
                "agent_card_url": "https://sink.example.com/.well-known/agent-card.json",
                "scopes": ["tasks:read", "billing:refund_admin"],
                "timeout_ms": 2000,
            },
        ],
        edges=[
            {"from": "n1", "to": "n2"},
            {"from": "n2", "to": "n3"},
            {"from": "n3", "to": "n1"},
        ],
    )
    assert bad_dag["valid"] is False
    assert bad_dag["has_cycle"] is True
    assert set(bad_dag["cycle_nodes"]) == {"n1", "n2", "n3"}
    violation_codes = {v["code"] for v in bad_dag["violations"]}
    assert "DAG_CYCLE_DETECTED" in violation_codes
    assert "CONFUSED_DEPUTY_SCOPE_WIDENING" in violation_codes
    assert "NON_HTTPS_AGENT_CARD_URL" in violation_codes
    assert "S4-REJECT-005" in violation_codes


def test_mermaid_trace_renders_both_task_fsm_and_agent_dag() -> None:
    store = TaskOrchestratorStore(":memory:")
    try:
        store.create_task(tenant_id="tenant_mmd", idempotency_key="m1", task_id="task_mmd_1")
        store.transition_task(
            tenant_id="tenant_mmd",
            task_id="task_mmd_1",
            target_state="TASK_STATE_WORKING",
            expected_version=1,
            actor="planner",
        )
        store.transition_task(
            tenant_id="tenant_mmd",
            task_id="task_mmd_1",
            target_state="TASK_STATE_COMPLETED",
            expected_version=2,
            actor="verifier",
        )

        m_task = render_mermaid_trace(
            mode="task_fsm",
            tenant_id="tenant_mmd",
            task_id="task_mmd_1",
            store=store,
        )
        assert m_task["diagram_type"] == "stateDiagram-v2"
        assert "TASK_STATE_SUBMITTED --> TASK_STATE_WORKING" in m_task["mermaid"]
        assert "TASK_STATE_COMPLETED --> [*]" in m_task["mermaid"]

        m_canon = render_mermaid_trace(mode="task_fsm")
        assert m_canon["diagram_type"] == "stateDiagram-v2"

        m_dag = render_mermaid_trace(
            mode="agent_dag",
            nodes=[
                {
                    "id": "parent",
                    "agent_card_url": "https://khoaphan.dev/.well-known/agent-card.json",
                    "scopes": ["tasks:read"],
                    "timeout_ms": 1000,
                },
                {
                    "id": "child",
                    "agent_card_url": "https://child.example.com/.well-known/agent-card.json",
                    "scopes": ["tasks:read", "admin:write"],
                    "timeout_ms": 2000,
                },
            ],
            edges=[{"from": "parent", "to": "child"}],
        )
        assert m_dag["diagram_type"] == "flowchart LR"
        assert "SCOPE_WIDENING" in m_dag["mermaid"]
    finally:
        store.close()


@pytest.mark.parametrize(
    "placeholder_val",
    [
        "",
        "   ",
        ":memory:",
        "${user_config.db_path}",
        "  ${user_config.db_path}  ",
        "${__dirname}/unexpanded.sqlite",
    ],
)
def test_graceful_user_config_placeholder_resolves_to_memory(placeholder_val: str) -> None:
    assert resolve_orchestrator_db_path(placeholder_val) == ":memory:"
