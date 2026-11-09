"""Automated unit and integration tests for GhidraMCP Binary Reverse Engineering Bridge."""

import json
import os
import sys
import threading
import urllib.request
from http.server import HTTPServer
from pathlib import Path
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from server import GhidraMcpHandler, PROGRAMS_DB, MCP_TOOLS


@pytest.fixture(scope="module")
def live_server():
    server = HTTPServer(("127.0.0.1", 0), GhidraMcpHandler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()
    server.server_close()


def _get_json(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "pytest-ghidra-mcp"})
    with urllib.request.urlopen(req, timeout=10.0) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def _post_json(url: str, payload: dict):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "pytest-ghidra-mcp"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10.0) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def test_health_endpoint(live_server):
    status, data = _get_json(f"{live_server}/health")
    assert status == 200
    assert data["status"] == "healthy"
    assert data["service"] == "ghidra-mcp-bridge"
    assert data["version"] == "3.5.0"
    assert "Zero Paywalls" in data["access"]
    assert "engines" in data
    assert data["engines"]["readelf"] == "READY"
    assert data["engines"]["strings"] == "READY"


def test_api_status_endpoint(live_server):
    status, data = _get_json(f"{live_server}/api/status")
    assert status == 200
    assert data["bridge_status"] == "ONLINE"
    assert data["active_targets"] == len(PROGRAMS_DB)
    assert data["mcp_tools_count"] == len(MCP_TOOLS)
    assert "engines" in data


def test_api_tools_registry(live_server):
    status, data = _get_json(f"{live_server}/api/tools")
    assert status == 200
    tool_names = [t["name"] for t in data["tools"]]
    assert "list_methods" in tool_names
    assert "decompile_function" in tool_names
    assert "disassemble_function" in tool_names
    assert "search_strings" in tool_names
    assert "get_xrefs" in tool_names
    assert "annotate_variable" in tool_names


def test_api_programs_catalog(live_server):
    status, data = _get_json(f"{live_server}/api/programs")
    assert status == 200
    assert isinstance(data, list)
    prog_ids = [p["id"] for p in data]
    assert "zoth-vault-daemon" in prog_ids
    assert "firmware-auth-arm" in prog_ids
    # System binary is also exposed in catalog
    assert any("/bin/" in p["id"] or p["name"] == "ls" for p in data)


def test_decompile_x86_64_argon2id(live_server):
    status, data = _get_json(
        f"{live_server}/api/decompile?program=zoth-vault-daemon&fn=argon2id_kdf_derive"
    )
    assert status == 200
    assert data["program"] == "zoth-vault-daemon.elf"
    assert data["arch"] == "x86_64"
    assert data["function"] == "argon2id_kdf_derive"
    assert data["address"] == "0x00401340"
    assert "argon2_hash" in data["pseudocode"]
    assert len(data["disasm"]) >= 5


def test_decompile_arm_cortex_m4_reset_handler(live_server):
    status, data = _get_json(
        f"{live_server}/api/decompile?program=firmware-auth-arm&fn=Reset_Handler"
    )
    assert status == 200
    assert data["program"] == "firmware_boot.bin"
    assert "ARM Cortex-M4" in data["arch"]
    assert data["function"] == "Reset_Handler"
    assert "verify_flash_signature" in data["pseudocode"]


def test_mcp_jsonrpc_tools_list(live_server):
    status, data = _post_json(
        f"{live_server}/api/mcp",
        {"jsonrpc": "2.0", "id": 101, "method": "tools/list", "params": {}},
    )
    assert status == 200
    assert data["jsonrpc"] == "2.0"
    assert data["id"] == 101
    assert len(data["result"]["tools"]) >= 4
    tool_names = [t["name"] for t in data["result"]["tools"]]
    assert "list_methods" in tool_names
    assert "decompile_function" in tool_names
    assert "search_strings" in tool_names
    assert "get_xrefs" in tool_names


def test_mcp_jsonrpc_call_search_strings(live_server):
    status, data = _post_json(
        f"{live_server}/api/mcp",
        {
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "search_strings",
                "arguments": {"program_id": "zoth-vault-daemon"},
            },
        },
    )
    assert status == 200
    text = data["result"]["content"][0]["text"]
    strings = json.loads(text)
    assert "Zoth Vault Ring-0 Custody Daemon online." in strings


# --- REAL BINARY ANALYSIS TESTS ---

def test_real_binary_inspect(live_server):
    target = "/bin/echo"
    status, data = _get_json(f"{live_server}/api/inspect?program={target}")
    assert status == 200
    assert data["name"] == "echo"
    assert "ELF" in data["format"]
    assert data["size_bytes"] > 0
    assert len(data["sha256"]) == 64
    assert data["is_demo"] is False


def test_real_binary_methods(live_server):
    target = "/bin/echo"
    status, data = _get_json(f"{live_server}/api/methods?program={target}")
    assert status == 200
    assert data["total"] > 0
    method_names = [m["name"] for m in data["methods"]]
    # Should identify exported/internal symbols like main, getenv, free, etc.
    assert "main" in method_names or "getenv" in method_names


def test_real_binary_decompile(live_server):
    target = "/bin/echo"
    status, data = _get_json(f"{live_server}/api/decompile?program={target}&fn=main")
    assert status == 200
    assert data["function"] == "main"
    assert len(data["pseudocode"]) > 50
    assert len(data["disasm"]) > 0


def test_real_binary_disassemble(live_server):
    target = "/bin/echo"
    status, data = _get_json(f"{live_server}/api/disassemble?program={target}&fn=main&syntax=intel")
    assert status == 200
    assert data["function"] == "main"
    assert data["syntax"] == "intel"
    assert len(data["disasm"]) > 0


def test_real_binary_strings(live_server):
    target = "/bin/echo"
    status, data = _get_json(f"{live_server}/api/strings?program={target}&query=POSIX")
    assert status == 200
    assert data["count"] > 0
    values = [s["value"] for s in data["strings"]]
    assert any("POSIX" in v for v in values)
    assert all(s["offset"].startswith("0x") for s in data["strings"])


def test_real_binary_xrefs(live_server):
    target = "/bin/echo"
    status, data = _get_json(f"{live_server}/api/xrefs?program={target}&target=getenv")
    assert status == 200
    assert data["target"] == "getenv"
    assert isinstance(data["xrefs"], list)
    if data["count"] > 0:
        xref = data["xrefs"][0]
        assert "caller_function" in xref
        assert "address" in xref


def test_mcp_real_binary_list_methods(live_server):
    status, data = _post_json(
        f"{live_server}/api/mcp",
        {
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "list_methods",
                "arguments": {"program_id": "/bin/echo"},
            },
        },
    )
    assert status == 200
    text = data["result"]["content"][0]["text"]
    methods = json.loads(text)
    assert isinstance(methods, list)
    assert len(methods) > 0


def test_mcp_real_binary_decompile(live_server):
    status, data = _post_json(
        f"{live_server}/api/mcp",
        {
            "jsonrpc": "2.0",
            "id": 202,
            "method": "tools/call",
            "params": {
                "name": "decompile_function",
                "arguments": {"program_id": "/bin/echo", "function": "main"},
            },
        },
    )
    assert status == 200
    decomp_text = data["result"]["content"][0]["text"]
    assert len(decomp_text) > 50
    assert "{" in decomp_text or "main" in decomp_text


def test_mcp_real_binary_strings(live_server):
    status, data = _post_json(
        f"{live_server}/api/mcp",
        {
            "jsonrpc": "2.0",
            "id": 203,
            "method": "tools/call",
            "params": {
                "name": "search_strings",
                "arguments": {"program_id": "/bin/echo", "query": "POSIX"},
            },
        },
    )
    assert status == 200
    text = data["result"]["content"][0]["text"]
    strings = json.loads(text)
    assert any("POSIX" in s for s in strings)


def test_mcp_real_binary_xrefs(live_server):
    status, data = _post_json(
        f"{live_server}/api/mcp",
        {
            "jsonrpc": "2.0",
            "id": 204,
            "method": "tools/call",
            "params": {
                "name": "get_xrefs",
                "arguments": {"program_id": "/bin/echo", "target": "getenv"},
            },
        },
    )
    assert status == 200
    text = data["result"]["content"][0]["text"]
    xrefs = json.loads(text)
    assert isinstance(xrefs, list)


def test_mcp_annotate_variable(live_server):
    status, data = _post_json(
        f"{live_server}/api/mcp",
        {
            "jsonrpc": "2.0",
            "id": 205,
            "method": "tools/call",
            "params": {
                "name": "annotate_variable",
                "arguments": {
                    "program_id": "/bin/echo",
                    "function": "main",
                    "old_name": "r13",
                    "new_name": "argv_ptr"
                },
            },
        },
    )
    assert status == 200
    text = data["result"]["content"][0]["text"]
    assert "argv_ptr" in text
