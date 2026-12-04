"""End-to-end MCP `stdio` JSON-RPC, Prompts, Resources, Manifest/Icon/SVG, and Unpacked `.mcpb` Boot Tests."""

from __future__ import annotations

import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest

from a2a_task_orchestrator_mcp.cli import main as cli_main
from a2a_task_orchestrator_mcp.mcp_server import (
    MCP_PROMPTS,
    MCP_RESOURCES,
    MCP_TOOLS,
    handle_jsonrpc_message,
    serve_stdio,
)
from a2a_task_orchestrator_mcp.orchestrator_core import reset_default_stores

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _clean_default_stores_between_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("A2A_ORCHESTRATOR_DB_PATH", ":memory:")
    reset_default_stores()
    yield
    reset_default_stores()


def test_all_7_mcp_tools_have_strict_schemas_and_annotations() -> None:
    assert len(MCP_TOOLS) == 7
    expected_names = {
        "orchestrator_create_task",
        "orchestrator_transition_task",
        "orchestrator_append_artifact",
        "orchestrator_validate_push_webhook",
        "orchestrator_validate_agent_dag",
        "orchestrator_inspect_task_lineage",
        "orchestrator_render_mermaid_trace",
    }
    assert {t["name"] for t in MCP_TOOLS} == expected_names
    for tool in MCP_TOOLS:
        assert "readOnlyHint" in tool["annotations"]
        assert tool["annotations"]["destructiveHint"] is False
        assert tool["inputSchema"]["type"] == "object"
        assert tool["inputSchema"]["additionalProperties"] is False


def test_initialize_ping_and_protocol_negotiation() -> None:
    init_resp = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
    )
    assert init_resp is not None
    assert init_resp["result"]["protocolVersion"] == "2025-03-26"
    assert init_resp["result"]["serverInfo"]["name"] == "a2a-task-orchestrator-mcp"
    assert "tools" in init_resp["result"]["capabilities"]
    assert "prompts" in init_resp["result"]["capabilities"]
    assert "resources" in init_resp["result"]["capabilities"]

    fallback_resp = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}}
    )
    assert fallback_resp is not None
    assert fallback_resp["result"]["protocolVersion"] == "2025-03-26"

    assert handle_jsonrpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert handle_jsonrpc_message({"jsonrpc": "2.0", "id": 3, "method": "ping"}) == {
        "jsonrpc": "2.0",
        "id": 3,
        "result": {},
    }


@pytest.mark.parametrize(
    "prompt_name",
    [
        "design-and-validate-a2a-dag",
        "audit-push-notification-webhook",
        "inspect-task-fsm-audit-trail",
    ],
)
def test_all_3_prompts_list_and_get(prompt_name: str) -> None:
    plist = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 10, "method": "prompts/list"})
    assert plist is not None
    assert len(plist["result"]["prompts"]) == 3
    assert len(MCP_PROMPTS) == 3

    pget = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 11, "method": "prompts/get", "params": {"name": prompt_name, "arguments": {}}}
    )
    assert pget is not None
    assert pget["result"]["messages"][0]["role"] == "user"
    assert len(pget["result"]["messages"][0]["content"]["text"]) > 50


@pytest.mark.parametrize(
    "resource_uri",
    [
        "a2a-orch://spec/v1.0.1-task-fsm-matrix",
        "a2a-orch://playbooks/zero-toctou-webhook-wal",
    ],
)
def test_all_2_resources_list_and_read(resource_uri: str) -> None:
    rlist = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 20, "method": "resources/list"})
    assert rlist is not None
    assert len(rlist["result"]["resources"]) == 2
    assert len(MCP_RESOURCES) == 2

    tlist = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 21, "method": "resources/templates/list"})
    assert tlist == {"jsonrpc": "2.0", "id": 21, "result": {"resourceTemplates": []}}

    rread = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 22, "method": "resources/read", "params": {"uri": resource_uri}}
    )
    assert rread is not None
    text = rread["result"]["contents"][0]["text"]
    assert "https://khoaphan.dev/a2a-iq/" in text
    assert "https://khoaphan.dev/webhooks/" in text
    assert isinstance(json.loads(text), dict)


def test_end_to_end_jsonrpc_tools_call_flow_and_error_codes() -> None:
    # 1. Create task via JSON-RPC
    c_res = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "orchestrator_create_task",
                "arguments": {
                    "tenant_id": "tenant_rpc",
                    "idempotency_key": "rpc-idem-1",
                    "task_id": "task_rpc_1",
                },
            },
        }
    )
    assert c_res is not None and c_res["result"]["isError"] is False
    assert c_res["result"]["structuredContent"]["dedup_status"] == "CLAIMED_NEW"

    # 2. Transition task via JSON-RPC
    tr_res = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "orchestrator_transition_task",
                "arguments": {
                    "tenant_id": "tenant_rpc",
                    "task_id": "task_rpc_1",
                    "target_state": "TASK_STATE_WORKING",
                    "expected_version": 1,
                },
            },
        }
    )
    assert tr_res is not None and tr_res["result"]["structuredContent"]["version"] == 2

    # 3. Append artifact via JSON-RPC
    art_res = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 32,
            "method": "tools/call",
            "params": {
                "name": "orchestrator_append_artifact",
                "arguments": {
                    "tenant_id": "tenant_rpc",
                    "task_id": "task_rpc_1",
                    "parts": [{"kind": "text", "text": "Artifact body"}],
                },
            },
        }
    )
    assert art_res is not None and art_res["result"]["structuredContent"]["artifact_index"] == 0

    # 4. Inspect lineage + render Mermaid via JSON-RPC
    lin_res = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 33,
            "method": "tools/call",
            "params": {
                "name": "orchestrator_inspect_task_lineage",
                "arguments": {"tenant_id": "tenant_rpc", "task_id": "task_rpc_1"},
            },
        }
    )
    assert lin_res is not None and lin_res["result"]["structuredContent"]["artifact_chain"]["chain_valid"] is True

    mmd_res = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 34,
            "method": "tools/call",
            "params": {
                "name": "orchestrator_render_mermaid_trace",
                "arguments": {"mode": "task_fsm", "tenant_id": "tenant_rpc", "task_id": "task_rpc_1"},
            },
        }
    )
    assert mmd_res is not None and mmd_res["result"]["structuredContent"]["diagram_type"] == "stateDiagram-v2"

    # 5. Wildcard tenant returns structured SPEC_CLASS_13 isError=True
    bad_tenant = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 35,
            "method": "tools/call",
            "params": {
                "name": "orchestrator_create_task",
                "arguments": {"tenant_id": "*", "idempotency_key": "x"},
            },
        }
    )
    assert bad_tenant is not None and bad_tenant["result"]["isError"] is True
    assert "SPEC_CLASS_13" in bad_tenant["result"]["content"][0]["text"]

    # 6. Unknown tool / method error codes
    unk_tool = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 36, "method": "tools/call", "params": {"name": "nonexistent_tool", "arguments": {}}}
    )
    assert unk_tool is not None and unk_tool["error"]["code"] == -32602

    unk_method = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 37, "method": "unknown/method"})
    assert unk_method is not None and unk_method["error"]["code"] == -32601


def test_stdio_framing_content_length_and_newline_modes() -> None:
    req_bytes = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
    framed_in = io.BytesIO(f"Content-Length: {len(req_bytes)}\r\n\r\n".encode("ascii") + req_bytes)
    framed_out = io.BytesIO()
    assert serve_stdio(framed_in, framed_out) == 0
    raw_out = framed_out.getvalue()
    assert raw_out.startswith(b"Content-Length:")
    body = raw_out.split(b"\r\n\r\n", 1)[1]
    assert json.loads(body.decode("utf-8")) == {"jsonrpc": "2.0", "id": 1, "result": {}}


def test_cli_selftest_and_validate_dag_commands(tmp_path: Path) -> None:
    assert cli_main(["selftest", "--json"]) == 0

    dag_file = tmp_path / "sample_dag.json"
    dag_file.write_text(
        json.dumps(
            {
                "nodes": [
                    {
                        "id": "root",
                        "agent_card_url": "https://khoaphan.dev/.well-known/agent-card.json",
                        "scopes": ["tasks:read"],
                        "timeout_ms": 1200,
                    }
                ],
                "edges": [],
            }
        ),
        encoding="utf-8",
    )
    assert cli_main(["validate-dag", str(dag_file)]) == 0


def test_manifest_server_json_icon_svg_and_written_a2a_posture() -> None:
    manifest = json.loads((REPO_ROOT / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == "0.3"
    assert manifest["icon"] == "icon.png"
    assert manifest["documentation"] == "https://khoaphan.dev/a2a-iq/"
    assert "db_path" in manifest["user_config"]
    assert len(manifest["tools"]) == 7
    assert len(manifest["prompts"]) == 3
    assert manifest["server"]["mcp_config"]["args"] == ["-B", "${__dirname}/a2a_orchestrator_launcher.py"]

    server_json = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
    assert server_json["name"] == "io.github.khoap1220-hue/a2a-task-orchestrator-mcp"
    assert server_json["version"] == "1.0.0"
    desc = server_json["description"]
    assert len(desc) <= 100, f"server.json description must be <= 100 chars, got {len(desc)}"
    assert "A2A" in desc
    assert "orchestrator" in desc
    assert "agent-card" in desc
    assert server_json["packages"][0]["registryType"] == "mcpb"

    # Verify 256x256 RGBA PNG icon
    icon_bytes = (REPO_ROOT / "icon.png").read_bytes()
    assert icon_bytes[:8] == b"\x89PNG\r\n\x1a\n"
    width, height, bit_depth, color_type = struct.unpack(">IIBB", icon_bytes[16:26])
    assert (width, height, bit_depth, color_type) == (256, 256, 8, 6)

    # Verify SVG banner XML validity
    svg_path = REPO_ROOT / "assets" / "hero-task-orchestrator.svg"
    ET.fromstring(svg_path.read_text(encoding="utf-8"))

    # Verify 0 forbidden call strings in README & docs (`100%` written A2A workflow)
    readme_lower = (REPO_ROOT / "README.md").read_text(encoding="utf-8").lower()
    forbidden_phrase = "video" + " call"
    assert forbidden_phrase not in readme_lower


def test_unpacked_mcpb_boot_under_50ms_with_unexpanded_user_config_and_zero_disk_writes() -> None:
    """Build `.mcpb` zip, unpack into `tempfile.gettempdir()`, test literal `${user_config.db_path}` & 0-env boot < 50ms."""
    base_tmp = Path(tempfile.mkdtemp(prefix="mcpb_c2_boot_", dir=tempfile.gettempdir()))
    try:
        mcpb_zip = base_tmp / "a2a-task-orchestrator-mcp.mcpb"
        unpack_dir = base_tmp / "unpacked_bundle"
        work_cwd = base_tmp / "external_empty_cwd"
        work_cwd.mkdir(parents=True, exist_ok=True)

        with zipfile.ZipFile(mcpb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for rel in ("manifest.json", "icon.png", "LICENSE", "README.md", "a2a_orchestrator_launcher.py"):
                zf.write(REPO_ROOT / rel, arcname=rel)
            for py_file in sorted((REPO_ROOT / "src").rglob("*.py")):
                zf.write(py_file, arcname=py_file.relative_to(REPO_ROOT).as_posix())

        with zipfile.ZipFile(mcpb_zip, "r") as zf:
            zf.extractall(unpack_dir)

        launcher = unpack_dir / "a2a_orchestrator_launcher.py"
        assert launcher.is_file()

        minimal_env: dict[str, str] = {"PYTHONDONTWRITEBYTECODE": "1"}
        for k in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATH", "TEMP", "TMP", "HOME", "USERPROFILE"):
            if k in os.environ:
                minimal_env[k] = os.environ[k]

        # 1. Measure cold import + initialize + tools/list latency (< 50ms, typically < 10ms!)
        probe_code = (
            "import json, sys, time, io; "
            f"sys.path.insert(0, {str(unpack_dir / 'src')!r}); "
            "t0 = time.perf_counter(); "
            "from a2a_task_orchestrator_mcp.mcp_server import serve_stdio; "
            "inp = io.BytesIO(b'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\\n"
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\\n'); "
            "out = io.BytesIO(); "
            "serve_stdio(inp, out); "
            "dt_ms = (time.perf_counter() - t0) * 1000.0; "
            "lines = [json.loads(x) for x in out.getvalue().decode('utf-8').splitlines() if x.strip()]; "
            "print(json.dumps({'boot_and_rpc_ms': round(dt_ms, 2), 'tools': len(lines[1]['result']['tools'])}))"
        )
        samples_ms: list[float] = []
        for _ in range(3):
            proc_bench = subprocess.run(
                [sys.executable, "-B", "-c", probe_code],
                cwd=str(work_cwd),
                env=minimal_env,
                capture_output=True,
                text=True,
                check=True,
                timeout=10,
            )
            bench = json.loads(proc_bench.stdout.strip())
            assert bench["tools"] == 7
            samples_ms.append(float(bench["boot_and_rpc_ms"]))
        best_ms = min(samples_ms)
        assert best_ms < 50.0, f"Expected <50ms boot+RPC, got {samples_ms}ms"

        # 2. Launch `a2a_orchestrator_launcher.py` with LITERAL unexpanded `A2A_ORCHESTRATOR_DB_PATH="${user_config.db_path}"`
        env_unexpanded = dict(minimal_env)
        env_unexpanded["A2A_ORCHESTRATOR_DB_PATH"] = "${user_config.db_path}"
        stdin_payload = (
            '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}\n'
            '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
            '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"orchestrator_create_task",'
            '"arguments":{"tenant_id":"tenant_mcpb","idempotency_key":"boot-1"}}}\n'
        )
        proc_launcher = subprocess.run(
            [sys.executable, "-B", str(launcher)],
            input=stdin_payload,
            cwd=str(work_cwd),
            env=env_unexpanded,
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        out_lines = [json.loads(line) for line in proc_launcher.stdout.splitlines() if line.strip()]
        assert len(out_lines) == 3
        assert out_lines[0]["result"]["serverInfo"]["name"] == "a2a-task-orchestrator-mcp"
        assert len(out_lines[1]["result"]["tools"]) == 7
        assert out_lines[2]["result"]["structuredContent"]["storage_backend"] == "memory"

        # Zero files written into `external_empty_cwd` and zero `.pyc` anywhere in `unpack_dir`!
        assert list(work_cwd.iterdir()) == []
        assert list(unpack_dir.rglob("*.pyc")) == []
    finally:
        shutil.rmtree(base_tmp, ignore_errors=True)
