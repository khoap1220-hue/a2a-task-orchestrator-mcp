# Changelog

All notable changes to `a2a-task-orchestrator-mcp` are documented in this file.

## [1.0.0] - 2026-12-04

### Added
- **Zero-Dependency SQLite-WAL A2A `v1.0.1` Task FSM Orchestrator (`dependencies = []`, Python >= 3.10 stdlib):**
  - `orchestrator_create_task`: Tenant-isolated (`SPEC_CLASS_13`) task creation in `TASK_STATE_SUBMITTED` with `context_id` and `(tenant_id, idempotency_key)` deduplication (`CLAIMED_NEW` vs `DEDUPED_EXISTING`).
  - `orchestrator_transition_task`: Full 8-state A2A `v1.0.1` Task Finite State Machine (`TASK_STATE_SUBMITTED`, `TASK_STATE_WORKING`, `TASK_STATE_INPUT_REQUIRED`, `TASK_STATE_AUTH_REQUIRED`, `TASK_STATE_COMPLETED`, `TASK_STATE_FAILED`, `TASK_STATE_CANCELED`, `TASK_STATE_REJECTED`) with atomic optimistic `expected_version` Compare-And-Swap (`CAS`) locking and deterministic rejection of transitions out of terminal states (`0` TOCTOU resurrection).
  - `orchestrator_append_artifact`: DLP-scrubbed (`SPEC_CLASS_14`) A2A `Artifact` storage with tamper-evident SHA-256 hash chaining (`prev_artifact_sha256 -> artifact_sha256`).
  - `orchestrator_validate_push_webhook`: SSRF-safe `pushNotificationConfig` validator blocking loopback, RFC 1918, IPv6 ULA/loopback, CGNAT, and AWS/GCP IMDS `169.254.0.0/16`, plus constant-time `HMAC-SHA256` `X-A2A-Notification-Signature` minting/verification and `(tenant_id, delivery_id)` replay-lock deduplication.
  - `orchestrator_validate_agent_dag`: Static & runtime multi-agent DAG validator with Kahn's topological sort cycle detection, critical-path latency budget DP, `S4-REJECT-005` / non-HTTPS `agent-card` auditing, and confused-deputy scope-widening detection (`child_scopes - parent_scopes`).
  - `orchestrator_inspect_task_lineage`: Tenant-scoped lineage & cryptographic `verify_artifact_chain` inspector.
  - `orchestrator_render_mermaid_trace`: GitHub-compatible Mermaid `stateDiagram-v2` and `flowchart LR` trace generator.
- **3 Claude Desktop Slash Prompts & 2 Built-in Resources:**
  - Prompts: `design-and-validate-a2a-dag`, `audit-push-notification-webhook`, `inspect-task-fsm-audit-trail`.
  - Resources: `a2a-orch://spec/v1.0.1-task-fsm-matrix`, `a2a-orch://playbooks/zero-toctou-webhook-wal`.
- **Self-Contained `.mcpb` v0.3 Desktop Bundle:** Graceful lazy `:memory:` fallback when `A2A_ORCHESTRATOR_DB_PATH` is unset, empty, or literal `"${user_config.db_path}"`, achieving `< 30ms` cold boot with `0` disk writes.
