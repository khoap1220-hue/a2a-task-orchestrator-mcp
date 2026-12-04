"""Spec-Compliant Zero-Dependency `stdio` MCP Server (`a2a-task-orchestrator-mcp-server`).

Exposes:
- 7 Tools:
  1. `orchestrator_create_task`
  2. `orchestrator_transition_task`
  3. `orchestrator_append_artifact`
  4. `orchestrator_validate_push_webhook`
  5. `orchestrator_validate_agent_dag`
  6. `orchestrator_inspect_task_lineage`
  7. `orchestrator_render_mermaid_trace`
- 3 Prompts:
  - `design-and-validate-a2a-dag`
  - `audit-push-notification-webhook`
  - `inspect-task-fsm-audit-trail`
- 2 Resources:
  - `a2a-orch://spec/v1.0.1-task-fsm-matrix`
  - `a2a-orch://playbooks/zero-toctou-webhook-wal`

Supports both newline-delimited JSON-RPC 2.0 (`2024-11-05`..`2026-07-28`) and `Content-Length` framed stdio.
"""

from __future__ import annotations

import json
import os
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any, BinaryIO

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

from . import __version__  # noqa: E402

SUPPORTED_PROTOCOLS: frozenset[str] = frozenset(
    {"2024-11-05", "2025-03-26", "2025-06-18", "2026-07-28"}
)
DEFAULT_PROTOCOL = "2025-03-26"

_TASK_STATE_ENUM = [
    "TASK_STATE_SUBMITTED",
    "TASK_STATE_WORKING",
    "TASK_STATE_INPUT_REQUIRED",
    "TASK_STATE_AUTH_REQUIRED",
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
    "TASK_STATE_REJECTED",
]

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "orchestrator_create_task",
        "description": (
            "Create a tenant-isolated (`SPEC_CLASS_13` — rejects empty or wildcard `tenant_id`) A2A `v1.0.1` "
            "task in `TASK_STATE_SUBMITTED` with `context_id`, `(tenant_id, idempotency_key)` deduplication "
            "(`CLAIMED_NEW` vs `DEDUPED_EXISTING`), DLP-scrubbed metadata, and initial optimistic lock `version = 1`."
        ),
        "annotations": {
            "title": "Create Tenant-Isolated A2A v1.0.1 Task",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["tenant_id", "idempotency_key"],
            "properties": {
                "tenant_id": {
                    "type": "string",
                    "description": "Mandatory tenant namespace (`SPEC_CLASS_13`); wildcards (`*`, `%`, `all`) are rejected.",
                },
                "idempotency_key": {
                    "type": "string",
                    "description": "Caller-supplied deduplication key (`<= 256` chars) guaranteeing idempotent task creation.",
                },
                "task_id": {
                    "type": "string",
                    "default": "",
                    "description": "Optional explicit A2A `Task.id` (auto-generated if omitted).",
                },
                "context_id": {
                    "type": "string",
                    "default": "",
                    "description": "Optional A2A `contextId` grouping multi-turn conversations (auto-generated if omitted).",
                },
                "agent_id": {
                    "type": "string",
                    "default": "",
                    "description": "Optional assigned A2A worker agent identifier.",
                },
                "title": {
                    "type": "string",
                    "default": "",
                    "description": "Optional human-readable task summary (DLP-scrubbed).",
                },
                "status_message": {
                    "type": "string",
                    "default": "Task submitted",
                    "description": "Initial status description (DLP-scrubbed).",
                },
                "metadata": {
                    "type": "object",
                    "description": "Optional structured A2A task metadata dictionary (DLP-scrubbed).",
                },
            },
        },
    },
    {
        "name": "orchestrator_transition_task",
        "description": (
            "Enforce the official 8-state A2A `v1.0.1` Task Finite State Machine (`TASK_STATE_SUBMITTED`, "
            "`TASK_STATE_WORKING`, `TASK_STATE_INPUT_REQUIRED`, `TASK_STATE_AUTH_REQUIRED`, `TASK_STATE_COMPLETED`, "
            "`TASK_STATE_FAILED`, `TASK_STATE_CANCELED`, `TASK_STATE_REJECTED`) using atomic optimistic "
            "`expected_version` Compare-And-Swap (`CAS`) locking — deterministically rejecting transitions out of "
            "terminal states to eliminate TOCTOU resurrection bugs."
        ),
        "annotations": {
            "title": "Transition A2A Task State (Optimistic CAS Lock)",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["tenant_id", "task_id", "target_state", "expected_version"],
            "properties": {
                "tenant_id": {
                    "type": "string",
                    "description": "Tenant namespace owning the task (`SPEC_CLASS_13`).",
                },
                "task_id": {
                    "type": "string",
                    "description": "Target A2A `Task.id`.",
                },
                "target_state": {
                    "type": "string",
                    "enum": _TASK_STATE_ENUM,
                    "description": "Next A2A `v1.0.1` `TaskState` enum value.",
                },
                "expected_version": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Current optimistic lock `version` required for Compare-And-Swap (`CAS`) success.",
                },
                "actor": {
                    "type": "string",
                    "default": "orchestrator",
                    "description": "Agent or worker identity recording this transition.",
                },
                "reason": {
                    "type": "string",
                    "default": "",
                    "description": "Audit log reason or A2A status update text (DLP-scrubbed).",
                },
            },
        },
    },
    {
        "name": "orchestrator_append_artifact",
        "description": (
            "Append a DLP-scrubbed (`SPEC_CLASS_14` — redacts raw Bearer tokens, API keys, private keys, Luhn "
            "payment cards, and CVVs) A2A `Artifact` to a task with tamper-evident SHA-256 hash chaining "
            "(`prev_artifact_sha256 -> artifact_sha256`)."
        ),
        "annotations": {
            "title": "Append Hash-Chained DLP-Scrubbed Task Artifact",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["tenant_id", "task_id", "parts"],
            "properties": {
                "tenant_id": {
                    "type": "string",
                    "description": "Tenant namespace owning the task (`SPEC_CLASS_13`).",
                },
                "task_id": {
                    "type": "string",
                    "description": "Target A2A `Task.id`.",
                },
                "parts": {
                    "oneOf": [
                        {"type": "array", "items": {"type": "object"}, "minItems": 1},
                        {"type": "string", "minLength": 1},
                    ],
                    "description": "Non-empty array of A2A `Part` objects (or shorthand text string).",
                },
                "artifact_id": {
                    "type": "string",
                    "default": "",
                    "description": "Optional explicit A2A `artifactId` (auto-generated if omitted).",
                },
                "name": {
                    "type": "string",
                    "default": "",
                    "description": "Optional human-readable artifact name (DLP-scrubbed).",
                },
                "mime_type": {
                    "type": "string",
                    "default": "application/json",
                    "description": "Primary MIME type of the artifact payload.",
                },
            },
        },
    },
    {
        "name": "orchestrator_validate_push_webhook",
        "description": (
            "Audit A2A `pushNotificationConfig` webhook URLs and event payloads — blocking SSRF (`127.0.0.0/8`, "
            "`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` AWS/GCP IMDS, `::1`, `fc00::/7`, "
            "non-HTTPS schemes, and embedded URL credentials) while verifying or minting constant-time `HMAC-SHA256` "
            "`X-A2A-Notification-Signature` headers and `(tenant_id, delivery_id)` replay-lock deduplication."
        ),
        "annotations": {
            "title": "Validate SSRF & HMAC-SHA256 A2A Push Webhook",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["tenant_id", "webhook_url"],
            "properties": {
                "tenant_id": {
                    "type": "string",
                    "description": "Tenant namespace (`SPEC_CLASS_13`) scoping webhook replay locks.",
                },
                "webhook_url": {
                    "type": "string",
                    "description": "Candidate `pushNotificationConfig.url` endpoint (`https://` required).",
                },
                "payload": {
                    "oneOf": [{"type": "object"}, {"type": "string"}],
                    "description": "Optional JSON webhook payload object or raw UTF-8 string.",
                },
                "hmac_secret": {
                    "type": "string",
                    "default": "",
                    "description": "Optional shared webhook secret used only in memory to mint/verify `X-A2A-Notification-Signature`.",
                },
                "signature_header": {
                    "type": "string",
                    "default": "",
                    "description": "Optional inbound `X-A2A-Notification-Signature` (`sha256=<hex>`) to verify in constant time.",
                },
                "delivery_id": {
                    "type": "string",
                    "default": "",
                    "description": "Optional unique webhook delivery ID enforced against `(tenant_id, delivery_id)` replays.",
                },
                "record_delivery": {
                    "type": "boolean",
                    "default": True,
                    "description": "Persist `(tenant_id, delivery_id)` in the replay lock table when validation succeeds.",
                },
                "resolve_dns": {
                    "type": "boolean",
                    "default": False,
                    "description": "Optionally resolve DNS A/AAAA records and verify all resolved IPs against SSRF blocklists.",
                },
            },
        },
    },
    {
        "name": "orchestrator_validate_agent_dag",
        "description": (
            "Static & runtime validator for multi-agent A2A execution DAGs (`nodes[]` with `agent_card_url`, "
            "`scopes[]`, `timeout_ms`; `edges[]` `from -> to`) — runs Kahn's topological sort to catch cycles, "
            "computes critical-path latency budget, flags `S4-REJECT-005` / non-HTTPS `agent-card` URLs, and flags "
            "confused-deputy scope widening (`child_scopes - parent_scopes`)."
        ),
        "annotations": {
            "title": "Validate Multi-Agent A2A Execution DAG & Scopes",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["nodes"],
            "properties": {
                "nodes": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "object"},
                    "description": "List of agent DAG nodes (`{id, agent_card_url, scopes?, timeout_ms?, agent_card?}`).",
                },
                "edges": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Directed dependency edges (`{from, to}`).",
                },
                "max_budget_ms": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 60000,
                    "description": "Maximum allowed critical-path execution latency in milliseconds.",
                },
            },
        },
    },
    {
        "name": "orchestrator_inspect_task_lineage",
        "description": (
            "Execute a strict tenant-scoped query (`WHERE tenant_id = ?`) returning current A2A `v1.0.1` task "
            "state, full optimistic CAS transition audit trail, and cryptographic `verify_artifact_chain` status."
        ),
        "annotations": {
            "title": "Inspect Tenant-Scoped Task Lineage & Hash Chain",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["tenant_id", "task_id"],
            "properties": {
                "tenant_id": {
                    "type": "string",
                    "description": "Tenant namespace (`SPEC_CLASS_13`).",
                },
                "task_id": {
                    "type": "string",
                    "description": "Target A2A `Task.id`.",
                },
            },
        },
    },
    {
        "name": "orchestrator_render_mermaid_trace",
        "description": (
            "Render a clean GitHub-compatible Mermaid `stateDiagram-v2` (task transition audit trail or canonical "
            "A2A `v1.0.1` FSM) or `flowchart LR` visualization (validated multi-agent DAG highlighting critical "
            "path and scope-widening edges)."
        ),
        "annotations": {
            "title": "Render Mermaid Task FSM or Multi-Agent DAG Trace",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["task_fsm", "agent_dag"],
                    "description": "Diagram mode (`task_fsm` -> `stateDiagram-v2`, `agent_dag` -> `flowchart LR`).",
                },
                "tenant_id": {
                    "type": "string",
                    "default": "",
                    "description": "Tenant namespace when rendering a stored `task_id`.",
                },
                "task_id": {
                    "type": "string",
                    "default": "",
                    "description": "Optional stored `task_id` to render step-by-step CAS transitions.",
                },
                "nodes": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Multi-agent DAG nodes when `mode='agent_dag'`.",
                },
                "edges": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Multi-agent DAG edges when `mode='agent_dag'`.",
                },
                "max_budget_ms": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 60000,
                    "description": "Critical-path budget ceiling in milliseconds for `agent_dag` rendering.",
                },
            },
        },
    },
]

MCP_PROMPTS: list[dict[str, Any]] = [
    {
        "name": "design-and-validate-a2a-dag",
        "description": "Design a multi-agent A2A v1.0.1 execution DAG, validate Kahn topological order, S4-REJECT-005 HTTPS agent-card compliance, and scope attenuation, then render a Mermaid flowchart.",
        "arguments": [
            {"name": "workflow_goal", "description": "End-to-end multi-agent orchestration workflow to model.", "required": True},
            {"name": "max_budget_ms", "description": "Optional critical-path SLA latency ceiling in ms (default 30000).", "required": False},
        ],
    },
    {
        "name": "audit-push-notification-webhook",
        "description": "Audit an A2A pushNotificationConfig webhook endpoint for SSRF hazards, constant-time HMAC-SHA256 X-A2A-Notification-Signature integrity, and (tenant_id, delivery_id) replay safety.",
        "arguments": [
            {"name": "tenant_id", "description": "Tenant identifier (`SPEC_CLASS_13`).", "required": True},
            {"name": "webhook_url", "description": "Candidate `pushNotificationConfig.url` endpoint.", "required": True},
        ],
    },
    {
        "name": "inspect-task-fsm-audit-trail",
        "description": "Inspect a tenant-scoped A2A v1.0.1 task's optimistic CAS transition log, verify its SHA-256 artifact chain, and render a Mermaid stateDiagram-v2 trace.",
        "arguments": [
            {"name": "tenant_id", "description": "Tenant identifier (`SPEC_CLASS_13`).", "required": True},
            {"name": "task_id", "description": "A2A `Task.id` to audit.", "required": True},
        ],
    },
]

MCP_RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "a2a-orch://spec/v1.0.1-task-fsm-matrix",
        "name": "A2A v1.0.1 Task Finite State Machine & S4-REJECT-005 Reference Matrix",
        "description": "Authoritative A2A v1.0.1 8-state FSM transition matrix, terminal-state TOCTOU lock invariants, SPEC_CLASS_13 tenant isolation, and S4-REJECT-005 AgentCard rules.",
        "mimeType": "application/json",
    },
    {
        "uri": "a2a-orch://playbooks/zero-toctou-webhook-wal",
        "name": "Zero-TOCTOU SQLite-WAL CAS & SSRF/Replay-Safe Push-Webhook Playbook",
        "description": "Engineering playbook for optimistic CAS state machines, SHA-256 hash-chained DLP artifacts, SSRF-blocked webhooks, and constant-time HMAC-SHA256 signatures.",
        "mimeType": "application/json",
    },
]


def render_prompt_messages(name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """Render one of the 3 built-in Claude Desktop slash prompts."""
    args = arguments or {}
    if name == "design-and-validate-a2a-dag":
        goal = str(args.get("workflow_goal") or "Multi-agent security triage and signed report pipeline").strip()
        budget = int(args.get("max_budget_ms") or 30000)
        text = (
            f"Design a multi-agent A2A v1.0.1 execution DAG for workflow goal {goal!r} (`max_budget_ms={budget}`):\n"
            "1. Define `nodes[]` with `https://.../.well-known/agent-card.json` URLs, least-privilege `scopes[]` "
            "(ensuring every child's scopes are a subset of its parent's scopes), and realistic `timeout_ms` budgets.\n"
            "2. Call `orchestrator_validate_agent_dag` to verify zero cycles, critical-path compliance, "
            "`S4-REJECT-005` HTTPS agent-card conformance, and zero `CONFUSED_DEPUTY_SCOPE_WIDENING` findings.\n"
            "3. Call `orchestrator_render_mermaid_trace(mode='agent_dag', ...)` to present the Mermaid `flowchart LR`."
        )
        return {
            "description": MCP_PROMPTS[0]["description"],
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    if name == "audit-push-notification-webhook":
        tenant = str(args.get("tenant_id") or "tenant_prod_01").strip()
        url = str(args.get("webhook_url") or "https://hooks.example.com/a2a/notify").strip()
        text = (
            f"Audit A2A `pushNotificationConfig` webhook `{url}` under tenant `{tenant}`:\n"
            f"1. Call `orchestrator_validate_push_webhook(tenant_id={tenant!r}, webhook_url={url!r})` to inspect "
            "SSRF posture (`127.0.0.0/8`, RFC 1918, `169.254.0.0/16` IMDS, `::1`, `fc00::/7`, scheme, and userinfo).\n"
            "2. Verify `X-A2A-Notification-Signature` HMAC-SHA256 signing and `(tenant_id, delivery_id)` replay lock.\n"
            "3. Reference `a2a-orch://playbooks/zero-toctou-webhook-wal` (`https://khoaphan.dev/webhooks/`) for remediation."
        )
        return {
            "description": MCP_PROMPTS[1]["description"],
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    if name == "inspect-task-fsm-audit-trail":
        tenant = str(args.get("tenant_id") or "tenant_prod_01").strip()
        tid = str(args.get("task_id") or "task_example_01").strip()
        text = (
            f"Inspect A2A v1.0.1 task `{tid}` in tenant `{tenant}`:\n"
            f"1. Call `orchestrator_inspect_task_lineage(tenant_id={tenant!r}, task_id={tid!r})` and verify "
            "`artifact_chain.chain_valid` is `True`.\n"
            f"2. Call `orchestrator_render_mermaid_trace(mode='task_fsm', tenant_id={tenant!r}, task_id={tid!r})` "
            "to visualize every optimistic CAS version transition in `stateDiagram-v2`."
        )
        return {
            "description": MCP_PROMPTS[2]["description"],
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    raise KeyError(f"Unknown prompt: {name}")


def read_builtin_resource(uri: str) -> dict[str, Any]:
    """Read one of the 2 built-in `a2a-orch://` JSON engineering resources."""
    from .orchestrator_core import (
        ALLOWED_TASK_TRANSITIONS,
        ALLOWED_V1_AGENT_CARD_KEYS,
        TASK_STATES,
        TERMINAL_TASK_STATES,
    )

    if uri == "a2a-orch://spec/v1.0.1-task-fsm-matrix":
        doc = {
            "spec_version": "A2A v1.0.1",
            "task_states": list(TASK_STATES),
            "terminal_states": sorted(TERMINAL_TASK_STATES),
            "allowed_transitions": {k: sorted(v) for k, v in ALLOWED_TASK_TRANSITIONS.items()},
            "invariants": {
                "optimistic_cas": "Every transition requires matching `expected_version` and atomically increments `version = version + 1`.",
                "terminal_immutability": "Transitions out of `COMPLETED`, `FAILED`, `CANCELED`, or `REJECTED` are deterministically rejected (`TERMINAL_STATE_IMMUTABLE`).",
                "tenant_isolation_spec_class_13": "Every SQLite-WAL query and uniqueness constraint is strictly scoped by `tenant_id`; empty and wildcard tenants are rejected.",
                "s4_reject_005_agent_card": {
                    "canonical_well_known_uri": "/.well-known/agent-card.json",
                    "allowed_top_level_keys": sorted(ALLOWED_V1_AGENT_CARD_KEYS),
                },
            },
            "references": {
                "a2a_iq_benchmark": "https://khoaphan.dev/a2a-iq/",
                "webhook_security_architecture": "https://khoaphan.dev/webhooks/",
            },
        }
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(doc, indent=2),
                }
            ]
        }

    if uri == "a2a-orch://playbooks/zero-toctou-webhook-wal":
        doc = {
            "playbook": "Zero-TOCTOU SQLite-WAL Orchestration & Replay-Safe Push Webhooks",
            "sqlite_wal_tuning": {
                "journal_mode": "WAL",
                "synchronous": "NORMAL",
                "busy_timeout_ms": 10000,
                "transaction_mode": "BEGIN IMMEDIATE",
                "lazy_zero_env_fallback": "Unset, empty, or unexpanded `${user_config.db_path}` resolves lazily to `:memory:` with 0 disk writes on boot.",
            },
            "artifact_integrity": {
                "dlp_gate": "SPEC_CLASS_14 redacts raw Bearer tokens, API keys, PEM private keys, Luhn payment cards, and CVVs prior to persistence.",
                "hash_chain": "Each artifact commits to `prev_artifact_sha256` (genesis `0`*64) over canonical sorted JSON.",
            },
            "push_webhook_defense_in_depth": {
                "ssrf_blocked_cidrs": [
                    "127.0.0.0/8",
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "169.254.0.0/16",
                    "100.64.0.0/10",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10",
                ],
                "signature_header": "X-A2A-Notification-Signature: sha256=<hmac_sha256_hex>",
                "verification": "hmac.compare_digest constant-time comparison + `(tenant_id, delivery_id)` unique SQLite-WAL replay lock.",
            },
            "references": {
                "a2a_iq_hub": "https://khoaphan.dev/a2a-iq/",
                "webhooks_guide": "https://khoaphan.dev/webhooks/",
            },
        }
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(doc, indent=2),
                }
            ]
        }

    raise KeyError(f"Unknown resource URI: {uri}")


def dispatch_tool_call(name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """Execute one of the 7 MCP orchestration tools and return an MCP `CallToolResult`."""
    from .dlp_and_ssrf import SSRFBlockedError, TenantIsolationError
    from .orchestrator_core import (
        get_default_store,
        render_mermaid_trace,
        validate_agent_dag,
    )

    args = arguments or {}
    known_names = {t["name"] for t in MCP_TOOLS}
    if name not in known_names:
        raise KeyError(f"Unknown tool: {name}")

    try:
        if name == "orchestrator_create_task":
            for req in ("tenant_id", "idempotency_key"):
                if req not in args:
                    raise ValueError(f"Missing required parameter `{req}`")
            store = get_default_store()
            out = store.create_task(
                tenant_id=args["tenant_id"],
                idempotency_key=str(args["idempotency_key"]),
                task_id=str(args.get("task_id") or ""),
                context_id=str(args.get("context_id") or ""),
                agent_id=str(args.get("agent_id") or ""),
                title=str(args.get("title") or ""),
                status_message=str(args.get("status_message") or "Task submitted"),
                metadata=args.get("metadata") if isinstance(args.get("metadata"), dict) else None,
            )

        elif name == "orchestrator_transition_task":
            for req in ("tenant_id", "task_id", "target_state", "expected_version"):
                if req not in args:
                    raise ValueError(f"Missing required parameter `{req}`")
            store = get_default_store()
            out = store.transition_task(
                tenant_id=args["tenant_id"],
                task_id=str(args["task_id"]),
                target_state=str(args["target_state"]),
                expected_version=args["expected_version"],
                actor=str(args.get("actor") or "orchestrator"),
                reason=str(args.get("reason") or ""),
            )

        elif name == "orchestrator_append_artifact":
            for req in ("tenant_id", "task_id", "parts"):
                if req not in args:
                    raise ValueError(f"Missing required parameter `{req}`")
            store = get_default_store()
            out = store.append_artifact(
                tenant_id=args["tenant_id"],
                task_id=str(args["task_id"]),
                parts=args["parts"],
                artifact_id=str(args.get("artifact_id") or ""),
                name=str(args.get("name") or ""),
                mime_type=str(args.get("mime_type") or "application/json"),
            )

        elif name == "orchestrator_validate_push_webhook":
            for req in ("tenant_id", "webhook_url"):
                if req not in args:
                    raise ValueError(f"Missing required parameter `{req}`")
            store = get_default_store()
            out = store.validate_push_webhook(
                tenant_id=args["tenant_id"],
                webhook_url=str(args["webhook_url"]),
                payload=args.get("payload"),
                hmac_secret=str(args.get("hmac_secret") or ""),
                signature_header=str(args.get("signature_header") or ""),
                delivery_id=str(args.get("delivery_id") or ""),
                record_delivery=bool(args.get("record_delivery", True)),
                resolve_dns=bool(args.get("resolve_dns", False)),
            )

        elif name == "orchestrator_validate_agent_dag":
            if "nodes" not in args:
                raise ValueError("Missing required parameter `nodes`")
            out = validate_agent_dag(
                nodes=args["nodes"],
                edges=args.get("edges"),
                max_budget_ms=int(args.get("max_budget_ms", 60000)),
            )

        elif name == "orchestrator_inspect_task_lineage":
            for req in ("tenant_id", "task_id"):
                if req not in args:
                    raise ValueError(f"Missing required parameter `{req}`")
            store = get_default_store()
            out = store.inspect_task_lineage(
                tenant_id=args["tenant_id"],
                task_id=str(args["task_id"]),
            )

        elif name == "orchestrator_render_mermaid_trace":
            out = render_mermaid_trace(
                mode=str(args.get("mode") or ""),
                tenant_id=str(args.get("tenant_id") or ""),
                task_id=str(args.get("task_id") or ""),
                nodes=args.get("nodes"),
                edges=args.get("edges"),
                max_budget_ms=int(args.get("max_budget_ms", 60000)),
            )
        else:  # pragma: no cover
            raise KeyError(f"Unknown tool: {name}")

        return {
            "content": [{"type": "text", "text": json.dumps(out, indent=2, ensure_ascii=False)}],
            "structuredContent": out,
            "isError": False,
        }
    except TenantIsolationError as exc:
        err_obj = {"error": "TENANT_ISOLATION_VIOLATION", "rule": "SPEC_CLASS_13", "detail": str(exc)}
        return {
            "content": [{"type": "text", "text": json.dumps(err_obj, indent=2)}],
            "isError": True,
        }
    except SSRFBlockedError as exc:
        err_obj = {"error": "SSRF_BLOCKED", "detail": str(exc)}
        return {
            "content": [{"type": "text", "text": json.dumps(err_obj, indent=2)}],
            "isError": True,
        }
    except Exception as exc:
        err_obj = {"error": type(exc).__name__, "detail": str(exc)}
        return {
            "content": [{"type": "text", "text": json.dumps(err_obj, indent=2)}],
            "isError": True,
        }


def handle_jsonrpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request/notification and return response dict (or `None`)."""
    method = msg.get("method")
    has_id = "id" in msg
    req_id = msg.get("id")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if not has_id:
        return None

    if method == "initialize":
        requested_proto = str(params.get("protocolVersion") or DEFAULT_PROTOCOL)
        negotiated = requested_proto if requested_proto in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "prompts": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                },
                "serverInfo": {
                    "name": "a2a-task-orchestrator-mcp",
                    "version": __version__,
                },
                "instructions": (
                    "Zero-dependency SQLite-WAL A2A v1.0.1 Task FSM Orchestrator: create tenant-isolated tasks "
                    "(`SPEC_CLASS_13`), enforce atomic optimistic CAS transitions with zero TOCTOU resurrection, "
                    "append SHA-256 hash-chained DLP-scrubbed artifacts (`SPEC_CLASS_14`), audit push webhooks "
                    "against SSRF/replays, validate multi-agent agent-card DAGs, and render Mermaid traces."
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments")
        if tool_args is not None and not isinstance(tool_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "`arguments` must be a JSON object"},
            }
        try:
            call_res = dispatch_tool_call(tool_name, tool_args)
            return {"jsonrpc": "2.0", "id": req_id, "result": call_res}
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": MCP_PROMPTS}}

    if method == "prompts/get":
        p_name = str(params.get("name") or "")
        p_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            return {"jsonrpc": "2.0", "id": req_id, "result": render_prompt_messages(p_name, p_args)}
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}

    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": MCP_RESOURCES}}

    if method == "resources/templates/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resourceTemplates": []}}

    if method == "resources/read":
        uri = str(params.get("uri") or "")
        try:
            return {"jsonrpc": "2.0", "id": req_id, "result": read_builtin_resource(uri)}
        except KeyError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_next_message(stream: BinaryIO) -> tuple[dict[str, Any] | list[Any] | None, bool]:
    """Read next JSON-RPC message supporting both newline-delimited JSON and `Content-Length` framing."""
    while True:
        first_line = stream.readline()
        if not first_line:
            return None, False
        stripped = first_line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr_line = stream.readline()
                if not hdr_line or hdr_line in (b"\r\n", b"\n"):
                    break
            payload = stream.read(length)
            if not payload:
                return None, True
            return json.loads(payload.decode("utf-8")), True

        return json.loads(stripped.decode("utf-8")), False


def _write_message(stream: BinaryIO, payload: dict[str, Any], framed: bool) -> None:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framed:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    """Run the synchronous zero-dependency MCP `stdio` loop."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer

    while True:
        try:
            msg, framed = _read_next_message(in_stream)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            _write_message(out_stream, err_resp, False)
            continue

        if msg is None:
            return 0

        if isinstance(msg, list):
            responses = [
                r
                for item in msg
                if isinstance(item, dict) and (r := handle_jsonrpc_message(item)) is not None
            ]
            if responses:
                encoded = json.dumps(responses, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                if framed:
                    out_stream.write(f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded)
                else:
                    out_stream.write(encoded + b"\n")
                out_stream.flush()
            continue

        if not isinstance(msg, dict):
            _write_message(
                out_stream,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}},
                framed,
            )
            continue

        resp = handle_jsonrpc_message(msg)
        if resp is not None:
            _write_message(out_stream, resp, framed)


def main(argv: list[str] | None = None) -> int:
    """Entry point for `a2a-task-orchestrator-mcp-server`."""
    args = argv if argv is not None else sys.argv[1:]
    if "--version" in args or "-V" in args:
        print(f"a2a-task-orchestrator-mcp {__version__}")
        return 0
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
