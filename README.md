<div align="center">
  <img src="assets/hero-banner.svg" alt="GhidraMCP Binary Reverse Engineering Bridge v3.7.0 Banner" width="100%" />
</div>

# GhidraMCP Binary Reverse Engineering Bridge (`ghidra-mcp-bridge`)

Local Model Context Protocol bridge and pure-Python ELF, PE, and Mach-O binary analyzer for reverse engineering.

## What It Does

- **Pure-Python Multi-Format Binary Parser (`analyzer.py`)**: Inspects ELF32, ELF64, PE32, PE32+, Mach-O 32/64-bit, and WASM headers and section tables using Python `struct`, verifying executable magic bytes and rejecting non-executable inputs.
- **Shannon Entropy Analysis**: Computes whole-file and per-section `0.00–8.00` bits/byte Shannon entropy for packed or encrypted binary triage.
- **External Toolchain Orchestration**: Integrates with NSA Ghidra Headless (`analyzeHeadless`), Radare2 (`r2`), GNU Binutils (`objdump`, `readelf`, `nm`, `strings`), and `agent-capsule-jail`.
- **Dual MCP Transports (`2024-11-05`)**: Exposes 8 reverse-engineering tools over JSON-RPC 2.0 via HTTP `POST /api/mcp` or CLI stdio (`ghidra-mcp-bridge mcp`).
- **Hardened Loopback Workstation (`127.0.0.1:8131`)**: Serves `public/index.html` on Python's `ThreadingHTTPServer` with loopback-only `Host` enforcement (`403`), exact-port CORS allowlisting (`403`), `1 MiB` POST cap (`413`), and strict symbol regex validation (`^[A-Za-z0-9_.@:$+-]{1,128}$`).

## Tech Stack & Structure

- **Languages & Runtimes**: Python 3 stdlib (`ThreadingHTTPServer`, `struct`), Electron (`electron/main.cjs`), vanilla JS (`public/ghidra_share.js`)
- **Static Publish**: `netlify.toml` (`publish = "public"`) with security headers and SPA redirect

| Path | Role |
| :--- | :--- |
| `analyzer.py` | Pure-Python ELF, PE, Mach-O, and WASM parser + Shannon entropy engine |
| `server.py` | Hardened loopback HTTP workstation and `POST /api/mcp` server (`127.0.0.1:8131`) |
| `bin/ghidra-mcp-bridge` | CLI wrapper and stdio MCP entrypoint (`ghidra-mcp-bridge mcp`) |
| `bin/ghidra-mcp-bridge-tui` | Terminal UI launcher |
| `electron/main.cjs` | Electron desktop wrapper |
| `public/` | Web UI (`index.html`, `ghidra_share.js`, `robots.txt`, `sitemap.xml`) |
| `tests/` | Python (`test_ghidra_mcp_bridge.py`) and JS (`test_ghidra_share.mjs`) test suites |
| `prompts/motion_graphics_showreel.md` | Motion graphics showreel specification |

## Quickstart

```bash
git clone https://github.com/1nc0gn30/ghidra-mcp-bridge.git
cd ghidra-mcp-bridge

# Start the loopback workstation on http://127.0.0.1:8131
python3 server.py

# Or launch via CLI / stdio MCP mode
./bin/ghidra-mcp-bridge mcp
./bin/ghidra-mcp-bridge-tui
```

---

Engineered by Neal Frazier Tech ([@1nc0gn30](https://github.com/1nc0gn30)) • [NullAI Platform](https://nullai.tech)
