<div align="center">
  <img src="assets/hero-banner.svg" alt="GhidraMCP Binary Reverse Engineering Bridge v3.7.0 Banner" width="100%" />
</div>

<h1 align="center">GhidraMCP Binary Reverse Engineering Bridge</h1>

<p align="center">Local Model Context Protocol bridge and pure-Python ELF, PE, and Mach-O binary analyzer for reverse engineering.</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-3.7.0-blue?style=flat-square" alt="version 3.7.0" />
  <img src="https://img.shields.io/badge/MCP-2024--11--05-green?style=flat-square" alt="MCP protocol 2024-11-05" />
  <img src="https://img.shields.io/badge/python-3_stdlib-yellow?style=flat-square" alt="Python 3 stdlib, zero runtime dependencies" />
  <img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="MIT license" />
</p>

| 8 MCP tools (JSON-RPC 2.0) | Loopback `127.0.0.1:8131` | ELF / PE / Mach-O / WASM | `v3.7.0` · MCP `2024-11-05` |
| --- | --- | --- | --- |

## 30-Second Quickstart

```bash
git clone https://github.com/1nc0gn30/ghidra-mcp-bridge.git
cd ghidra-mcp-bridge

# Start the loopback workstation on http://127.0.0.1:8131
python3 server.py

# Health check (in a second terminal)
curl http://127.0.0.1:8131/health

# Or launch via CLI / stdio MCP mode
./bin/ghidra-mcp-bridge mcp
./bin/ghidra-mcp-bridge-tui
```

```mermaid
flowchart LR
    A["Claude / MCP client"] -->|"POST /api/mcp (JSON-RPC 2.0)"| B["server.py :8131"]
    C["CLI: bin/ghidra-mcp-bridge mcp"] -->|"stdio JSON-RPC 2.0"| D["analyzer.py"]
    B --> D["analyzer.py: parse, entropy, disasm"]
    D --> E["Ghidra Headless / r2 / objdump / readelf / nm / strings"]
    D --> F["8 MCP tools + GET /api/*"]
```

## What It Does

- **Pure-Python Multi-Format Binary Parser (`analyzer.py`)**: Inspects ELF32, ELF64, PE32, PE32+, Mach-O 32/64-bit, and WASM headers and section tables using Python `struct`, verifying executable magic bytes and rejecting non-executable inputs.
- **Shannon Entropy Analysis**: Computes whole-file and per-section `0.00–8.00` bits/byte Shannon entropy for packed or encrypted binary triage.
- **External Toolchain Orchestration**: Integrates with NSA Ghidra Headless (`analyzeHeadless`), Radare2 (`r2`), GNU Binutils (`objdump`, `readelf`, `nm`, `strings`), and `agent-capsule-jail`.
- **Dual MCP Transports (`2024-11-05`)**: Exposes 8 reverse-engineering tools over JSON-RPC 2.0 via HTTP `POST /api/mcp` or CLI stdio (`ghidra-mcp-bridge mcp`).
- **Loopback Workstation (`127.0.0.1:8131`)**: Serves `public/index.html` on Python's `ThreadingHTTPServer` with loopback-only `Host` enforcement (`403`), exact-port CORS allowlisting (`403`), `1 MiB` POST cap (`413`), and strict symbol regex validation (`^[A-Za-z0-9_.@:$+-]{1,128}$`).

## CLI & API

| CLI subcommand | HTTP route | Result |
| :--- | :--- | :--- |
| `analyze <target>` | `GET /api/inspect?program=` | Metadata, format, arch, entry point, SHA-256 |
| `sections <target>` / `entropy <target>` | `GET /api/sections`, `/api/entropy` | Section table + per-section Shannon entropy |
| `hex <target>` | `GET /api/hex?program=&offset=&length=` | Bounded 16-byte-per-line hex + ASCII dump (16–4096 bytes) |
| `disasm <target> [func]` | `GET /api/disassemble?program=&fn=` | Native instructions, `--syntax intel\|att` |
| `decompile [target] [func]` | `GET /api/decompile?program=&fn=&engine=` | C pseudocode, `--engine auto\|r2\|ghidra` |
| `methods <target>` | `GET /api/methods?program=&filter=` | Function and symbol list |
| `strings <target>` | `GET /api/strings?program=&query=&min_len=` | String literals with hex offsets |
| `xrefs <target> <symbol>` | `GET /api/xrefs?program=&target=` | Cross-references to a symbol |
| `tools` / `programs` | `GET /api/tools`, `/api/programs` | Tool list / indexed binary targets |
| `serve [--host] [--port]` | `GET /health`, `/api/health`, `/api/status` | Daemon lifecycle and health telemetry |
| `mcp` | `POST /api/mcp` | Stdio JSON-RPC 2.0 transport (initialize, ping, tools/list, tools/call) |

MCP tools over `POST /api/mcp`: `list_methods`, `decompile_function`, `disassemble_function`, `search_strings`, `get_xrefs`, `annotate_variable`, `inspect_sections_and_entropy`, `read_hex_dump`.

## Tech Stack & Structure

- **Languages & Runtimes**: Python 3 stdlib (`ThreadingHTTPServer`, `struct`), Electron (`electron/main.cjs`), vanilla JS (`public/ghidra_share.js`)
- **Static Publish**: `netlify.toml` (`publish = "public"`) with security headers and SPA redirect
- **Tests**: `tests/test_ghidra_mcp_bridge.py` (`python3 -m pytest tests/`) and `tests/test_ghidra_share.mjs` (`node --test tests/test_ghidra_share.mjs`)

<details>
<summary>Repository tree</summary>

| Path | Role |
| :--- | :--- |
| `analyzer.py` | Pure-Python ELF, PE, Mach-O, and WASM parser + Shannon entropy engine |
| `server.py` | Loopback HTTP workstation and `POST /api/mcp` server (`127.0.0.1:8131`) |
| `bin/ghidra-mcp-bridge` | CLI wrapper and stdio MCP entrypoint (`ghidra-mcp-bridge mcp`) |
| `bin/ghidra-mcp-bridge-tui` | Terminal UI launcher |
| `electron/main.cjs` | Electron desktop wrapper |
| `public/` | Web UI (`index.html`, `ghidra_share.js`, `robots.txt`, `sitemap.xml`) |
| `tests/` | Python (`test_ghidra_mcp_bridge.py`) and JS (`test_ghidra_share.mjs`) test suites |
| `prompts/motion_graphics_showreel.md` | Motion graphics showreel specification |

</details>

## License

MIT. Engineered by Neal Frazier Tech ([@1nc0gn30](https://github.com/1nc0gn30)) • [NullAI Platform](https://nullai.tech)
