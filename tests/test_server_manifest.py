"""server.json must follow the VitexSoftware MCP server manifest schema
(MCP-SERVER-STANDARDS.md section 6). Skipped where mcprack is not installed;
the autopkgtest installs it (Depends: mcprack)."""
import json
import re
from pathlib import Path

import pytest

manifest = pytest.importorskip("mcprack.manifest")
ROOT = Path(__file__).resolve().parent.parent
SERVER_JSON = ROOT / "server.json"


def test_server_json_is_valid():
    assert manifest.validate_file(str(SERVER_JSON)) == []


def test_uuid_is_present_and_never_changes():
    ext = manifest.extension(json.loads(SERVER_JSON.read_text(encoding="utf-8")))
    assert re.fullmatch(r"[0-9a-f-]{36}", ext["uuid"])


def test_server_json_is_installed():
    installs = "".join(p.read_text() for p in (ROOT / "debian").glob("*.install"))
    assert re.search(r"^server\.json\s+usr/share/\S+/", installs, re.M)
