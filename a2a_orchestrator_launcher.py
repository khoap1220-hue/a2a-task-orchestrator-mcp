#!/usr/bin/env python3
"""Self-contained zero-dependency `.mcpb` offline launcher for `a2a-task-orchestrator-mcp`."""

from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

_BUNDLE_ROOT = Path(__file__).resolve().parent
_SRC_DIR = _BUNDLE_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from a2a_task_orchestrator_mcp.mcp_server import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
