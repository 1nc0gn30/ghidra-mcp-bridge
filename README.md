<div align="center">
  <img src="assets/hero-banner.svg" alt="GhidraMCP Bridge — Sovereign Architecture Banner" width="100%" />
</div>

<br />

<div align="center">
  <a href="https://zoth.nullai.tech/tools/ghidra-mcp-bridge"><img src="https://img.shields.io/badge/Zoth_Studio_v2-Workspace-D4AF37?style=for-the-badge&logo=sparkles&logoColor=black" alt="Zoth Studio Workspace" /></a>
  <a href="http://127.0.0.1:8131"><img src="https://img.shields.io/badge/Daemon-Port_:8131-38BDF8?style=for-the-badge&logo=linux&logoColor=black" alt="Port :8131" /></a>
  <a href="https://nullai.tech"><img src="https://img.shields.io/badge/Protocol-MCP_2024--11--05-10B981?style=for-the-badge&logo=shield&logoColor=black" alt="MCP Protocol" /></a>
  <a href="https://github.com/1nc0gn30/ghidra-mcp-bridge"><img src="https://img.shields.io/badge/Engines-Ghidra_·_r2_·_Binutils-A855F7?style=for-the-badge&logo=gnu&logoColor=white" alt="Analysis Engines" /></a>
</div>

# ⚡ GhidraMCP Binary Reverse Engineering Bridge (`ghidra-mcp-bridge`)

> **LaurieWired Ghidra Model Context Protocol (MCP) bridge for autonomous binary decompilation, AST method analysis, and project variable annotation in the NullAI Platform.**

---

## 🏛️ Architectural Overview

**GhidraMCP Bridge** is an official sovereign reverse engineering tool in the **[Zoth Studio v2](https://zoth.nullai.tech)** (77-Tool Matrix) and **[ZothOS Linux 3.3](https://zothos.nullai.tech)** ecosystem, engineered by **1nc0gn30 • NullAI ([@1nc0gn30](https://github.com/1nc0gn30))**.

| Property | Specification |
| :--- | :--- |
| **Tool ID** | `ghidra-mcp-bridge` |
| **Category** | `Security & Enclave` |
| **Daemon Port** | `http://127.0.0.1:8131` |
| **Workbench Route** | `http://127.0.0.1:3000/tools/ghidra-mcp-bridge` |
| **Upstream Architecture** | [LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP) |
| **Analysis Engines** | NSA Ghidra (`analyzeHeadless`), Radare2 (`r2`), GNU Binutils (`objdump`, `readelf`, `nm`, `strings`), `agent-capsule-jail` |
| **Supported Formats** | Linux ELF (32/64-bit), Windows PE, Apple Mach-O, Raw Flash Firmware |
| **Protocol** | Model Context Protocol (MCP) 2024-11-05 via JSON-RPC 2.0 |
| **Execution Mode** | Local Enclave, CLI Standalone & MCP Daemon |
| **License** | 100% Free & Open Access (Zero Paywalls) |

---

## 💎 Key Capabilities & Real Binary Reverse Engineering Engine

- **Real Binary Dynamic Analysis**: Upgraded from canned mocks to inspecting live compiled binaries on disk (`/bin/ls`, `/bin/echo`, custom executables, firmware blobs).
- **Multi-Engine Decompilation**: High-level C pseudocode reconstruction via Radare2 (`pdc`), NSA Ghidra headless (`analyzeHeadless`), or assembly AST synthesis.
- **Native Disassembly with Dual Syntax**: Generates Intel and AT&T disassembly with instruction offsets, function bounds, and resolved symbol labels via `objdump -d` and `r2 pdf`.
- **String & Offset Extraction**: Scans all binary data and text sections with exact hexadecimal file offsets via `strings -a -t x`.
- **Call-Site & Cross-Reference (XREF) Mapping**: Identifies all callers, jump sites, and data references to specific symbols or addresses.
- **Security Isolation & Quota Management**: Integrates with `agent-capsule-jail` (`bwrap` sandbox, memory ceilings, CPU timeouts) for safe analysis of untrusted files.
- **Dual-Pane Workstation**: Side-by-side native assembly instruction streams and syntax-highlighted C pseudocode in browser.
- **JSON-RPC 2.0 MCP Protocol**: Seamlessly integrated with Claude Code, Cursor, AGY, and Zoth Studio autonomous agents.

---

## 🚀 ZothOS CLI & Subcommands

Interact with the GhidraMCP bridge directly from your terminal:

```bash
# Check installation and live daemon telemetry
ghidra-mcp-bridge --status
# Or deterministic JSON telemetry
ghidra-mcp-bridge --json

# 1. Full binary inspection & symbol analysis
ghidra-mcp-bridge analyze /bin/ls
ghidra-mcp-bridge analyze /bin/ls --methods
ghidra-mcp-bridge analyze /bin/ls --strings POSIX
ghidra-mcp-bridge analyze /bin/ls --xrefs bindtextdomain

# 2. Native disassembly (Intel or AT&T syntax)
ghidra-mcp-bridge disasm /bin/ls main
ghidra-mcp-bridge disasm /bin/echo main --syntax att

# 3. High-level C pseudocode decompilation
ghidra-mcp-bridge decompile /bin/echo main
ghidra-mcp-bridge decompile /bin/ls main --engine auto

# 4. Symbol enumeration & function filtering
ghidra-mcp-bridge methods /bin/echo --filter getenv

# 5. Hexadecimal string search
ghidra-mcp-bridge strings /bin/echo --query POSIX

# 6. Cross-reference analysis
ghidra-mcp-bridge xrefs /bin/echo getenv

# 7. Safe sandboxed execution via Agent Capsule Jail
ghidra-mcp-bridge analyze /tmp/untrusted.elf --jail

# 8. Start local MCP daemon
ghidra-mcp-bridge serve --port 8131
```

---

## 🛰️ Model Context Protocol (MCP) Tools Registry

The bridge exposes the following JSON-RPC 2.0 tools on `POST /api/mcp`:

1. `list_methods`: Enumerates exported, internal, and dynamic symbols in target binary.
2. `decompile_function`: Decompiles specified function to structured C pseudocode AST.
3. `disassemble_function`: Disassembles function instructions using Intel or AT&T syntax.
4. `search_strings`: Searches binary data sections for string literals matching query with file offsets.
5. `get_xrefs`: Traces callers, call instructions, and cross-references to the given symbol or address.
6. `annotate_variable`: Renames stack/register variables in the decompiler AST.

---

## ☕ 100% Free Open Access & Sovereign Architecture

Every tool across the Zoth ecosystem is **100% free, open, and unlocked by default**. Zero paywalls, zero license modals, zero blur locks.

If you appreciate the sovereign reverse engineering tooling of ZothOS, consider supporting continuous development:

* **☕ Buy Us a Coffee (Stripe)**: [buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X](https://buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X)
* **◎ Solana Tip Address**: `GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK` (`solana:GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK`)

---

<div align="center">
  <sub>Engineered by <b>1nc0gn30 • NullAI</b> (<a href="https://github.com/1nc0gn30">@1nc0gn30</a>) &bull; <a href="https://nullai.tech">NullAI Platform</a> &bull; <a href="https://zoth.nullai.tech">Zoth Studio v2</a></sub>
</div>

---

## 🏛️ ZothOS v3.4, Zoth Studio v2 & Obsidian Second Brain Ecosystem

```mermaid
flowchart LR
    subgraph ZothOS["🐧 ZothOS v3.4 CLI & Braille TUI"]
        CLI["ghidra-mcp-bridge --help / --json"]
        TUI["ghidra-mcp-bridge-tui<br/>Unicode U+2800 2x4 Braille"]
    end

    subgraph Workstation["⚡ Sovereign Workstation"]
        WEB["http://127.0.0.1:8131/<br/>REST API & /health"]
    end

    subgraph Studio["🎨 Zoth Studio v2 Matrix"]
        ROUTE["/tools/ghidra-mcp-bridge<br/>Dual-Pane Disasm & C AST"]
    end

    subgraph Engines["🔧 Reverse Engineering Engines"]
        GH["NSA Ghidra Headless<br/>analyzeHeadless"]
        R2["Radare2<br/>afl, pdf, pdc, axt"]
        BIN["GNU Binutils<br/>objdump, readelf, strings"]
        JAIL["Agent Capsule Jail<br/>bwrap Enclave"]
    end

    ZothOS --> Engines
    Workstation --> Engines
    Studio --> WEB
    WEB --> Engines
```

---

## ZothOS CLI Usage

```bash
ghidra-mcp-bridge --help        # exit 0 — subcommand reference
ghidra-mcp-bridge --json        # exit 0 — deterministic JSON status (installed, repo_path, engines)
ghidra-mcp-bridge --status      # check local ZothOS installation & daemon status
ghidra-mcp-bridge analyze /bin/ls
ghidra-mcp-bridge decompile /bin/ls main
ghidra-mcp-bridge serve         # run the MCP bridge daemon on http://127.0.0.1:8131
ghidra-mcp-bridge-tui           # Braille terminal HUD variant
```

Installation check: `ghidra-mcp-bridge --status` reports whether Ghidra headless, Radare2 and GNU
Binutils engines are `READY` on this machine. Python unit tests live in `tests/` (`pytest tests/`).

## Support

GhidraMCP Binary Reverse Engineering Bridge is 100% free, open-access, and unlocked software with zero paywalls. Optional community support is available via:

- **Stripe**: [☕ Buy Us a Coffee](https://buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X)
- **Solana Tip**: `GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK` (`solana:GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK`)

## License

MIT License — Engineered by Neal Frazier Tech ([`@1nc0gn30`](https://github.com/1nc0gn30)) • [NullAI Platform](https://nullai.tech).
