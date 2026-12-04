"""CLI & Self-Test Runner for `a2a-task-orchestrator-mcp`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

from . import __version__  # noqa: E402
from .mcp_server import MCP_PROMPTS, MCP_RESOURCES, MCP_TOOLS, serve_stdio  # noqa: E402
from .orchestrator_core import (  # noqa: E402
    TaskOrchestratorStore,
    render_mermaid_trace,
    resolve_orchestrator_db_path,
    validate_agent_dag,
)


def run_selftest() -> dict[str, Any]:
    """Run deterministic offline self-tests across FSM CAS, DLP hash chains, SSRF/HMAC, and DAG validation."""
    store = TaskOrchestratorStore(":memory:")
    try:
        created = store.create_task(
            tenant_id="tenant_selftest",
            idempotency_key="idem-selftest-1",
            task_id="task_selftest_1",
            title="Self-test A2A orchestration",
        )
        dedup = store.create_task(
            tenant_id="tenant_selftest",
            idempotency_key="idem-selftest-1",
        )
        tr_work = store.transition_task(
            tenant_id="tenant_selftest",
            task_id="task_selftest_1",
            target_state="TASK_STATE_WORKING",
            expected_version=1,
        )
        art = store.append_artifact(
            tenant_id="tenant_selftest",
            task_id="task_selftest_1",
            parts=[{"kind": "text", "text": "Token Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 scrubbed"}],
            name="audit-log",
        )
        tr_done = store.transition_task(
            tenant_id="tenant_selftest",
            task_id="task_selftest_1",
            target_state="TASK_STATE_COMPLETED",
            expected_version=2,
        )
        tr_resurrect = store.transition_task(
            tenant_id="tenant_selftest",
            task_id="task_selftest_1",
            target_state="TASK_STATE_WORKING",
            expected_version=3,
        )
        lineage = store.inspect_task_lineage(tenant_id="tenant_selftest", task_id="task_selftest_1")
        wh_imds = store.validate_push_webhook(
            tenant_id="tenant_selftest",
            webhook_url="https://169.254.169.254/latest/meta-data/",
        )
        wh_ok = store.validate_push_webhook(
            tenant_id="tenant_selftest",
            webhook_url="https://hooks.khoaphan.dev/a2a/events",
            payload={"task_id": "task_selftest_1", "state": "TASK_STATE_COMPLETED"},
            hmac_secret="ephemeral-selftest-hmac-key",
            delivery_id="deliv-1",
        )
        wh_replay = store.validate_push_webhook(
            tenant_id="tenant_selftest",
            webhook_url="https://hooks.khoaphan.dev/a2a/events",
            payload={"task_id": "task_selftest_1", "state": "TASK_STATE_COMPLETED"},
            hmac_secret="ephemeral-selftest-hmac-key",
            signature_header=wh_ok["minted_signature_header"],
            delivery_id="deliv-1",
        )
        dag = validate_agent_dag(
            nodes=[
                {
                    "id": "planner",
                    "agent_card_url": "https://khoaphan.dev/.well-known/agent-card.json",
                    "scopes": ["tasks:read", "tasks:write"],
                    "timeout_ms": 1500,
                },
                {
                    "id": "auditor",
                    "agent_card_url": "https://auditor.example.com/.well-known/agent-card.json",
                    "scopes": ["tasks:read"],
                    "timeout_ms": 2500,
                },
            ],
            edges=[{"from": "planner", "to": "auditor"}],
            max_budget_ms=10000,
        )
        mermaid = render_mermaid_trace(
            mode="task_fsm",
            tenant_id="tenant_selftest",
            task_id="task_selftest_1",
            store=store,
        )
    finally:
        store.close()

    unexpanded_resolved = resolve_orchestrator_db_path("${user_config.db_path}")
    passed = (
        created["dedup_status"] == "CLAIMED_NEW"
        and dedup["dedup_status"] == "DEDUPED_EXISTING"
        and tr_work["status"] == "TRANSITIONED"
        and art["dlp_scrubbed"] is True
        and tr_done["status"] == "TRANSITIONED"
        and tr_resurrect["status"] == "TERMINAL_STATE_IMMUTABLE"
        and lineage["artifact_chain"]["chain_valid"] is True
        and wh_imds["safe"] is False
        and wh_ok["safe"] is True
        and wh_replay["replay_detected"] is True
        and dag["valid"] is True
        and dag["critical_path_ms"] == 4000
        and mermaid["diagram_type"] == "stateDiagram-v2"
        and unexpanded_resolved == ":memory:"
    )
    return {
        "passed": passed,
        "version": __version__,
        "tools_count": len(MCP_TOOLS),
        "prompts_count": len(MCP_PROMPTS),
        "resources_count": len(MCP_RESOURCES),
        "terminal_immutability_status": tr_resurrect["status"],
        "artifact_chain_valid": lineage["artifact_chain"]["chain_valid"],
        "imds_ssrf_blocked": not wh_imds["safe"],
        "webhook_replay_blocked": wh_replay["replay_detected"],
        "dag_critical_path_ms": dag["critical_path_ms"],
        "unexpanded_user_config_fallback": unexpanded_resolved,
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entry point (`a2a-task-orchestrator-mcp`)."""
    parser = argparse.ArgumentParser(
        prog="a2a-task-orchestrator-mcp",
        description="Zero-Dependency SQLite-WAL A2A v1.0.1 Task FSM Orchestrator, DAG Validator & Webhook Guard.",
    )
    parser.add_argument("--version", "-V", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("serve", help="Run the MCP stdio server (default when no subcommand is given).")

    p_self = sub.add_parser("selftest", help="Run deterministic offline FSM, DLP, SSRF, and DAG self-tests.")
    p_self.add_argument("--json", action="store_true", help="Emit JSON report.")

    p_dag = sub.add_parser("validate-dag", help="Validate a JSON file containing `{nodes, edges}`.")
    p_dag.add_argument("dag_path", type=Path, help="Path to JSON DAG specification file.")
    p_dag.add_argument("--max-budget-ms", type=int, default=60000, help="Critical-path budget ceiling in ms.")

    args = parser.parse_args(argv)
    if args.cmd in (None, "serve"):
        return serve_stdio()

    if args.cmd == "selftest":
        rep = run_selftest()
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(
                f"Selftest: {'PASS' if rep['passed'] else 'FAIL'} "
                f"(v{rep['version']}, tools={rep['tools_count']}, prompts={rep['prompts_count']})"
            )
        return 0 if rep["passed"] else 1

    if args.cmd == "validate-dag":
        payload = json.loads(args.dag_path.read_text(encoding="utf-8"))
        rep = validate_agent_dag(
            nodes=payload.get("nodes") or [],
            edges=payload.get("edges") or [],
            max_budget_ms=args.max_budget_ms,
        )
        print(json.dumps(rep, indent=2))
        return 0 if rep["valid"] else 1

    return 1  # pragma: no cover


if __name__ == "__main__":
    raise SystemExit(main())
