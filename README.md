<div align="center">
  <img src="assets/hero-banner.svg" alt="GhidraMCP Bridge — Sovereign Architecture Banner" width="100%" />
</div>

<br />

<div align="center">
  <a href="https://zoth.nullai.tech/tools/ghidra-mcp-bridge"><img src="https://img.shields.io/badge/Zoth_Studio_v2-Workspace-D4AF37?style=for-the-badge&logo=sparkles&logoColor=black" alt="Zoth Studio Workspace" /></a>
  <a href="http://127.0.0.1:8131"><img src="https://img.shields.io/badge/Daemon-Port_:8131-38BDF8?style=for-the-badge&logo=linux&logoColor=black" alt="Port :8131" /></a>
  <a href="https://nullai.tech"><img src="https://img.shields.io/badge/Protocol-MCP_2024--11--05-10B981?style=for-the-badge&logo=shield&logoColor=black" alt="MCP Protocol" /></a>
</div>

# ⚡ GhidraMCP Binary Reverse Engineering Bridge (`ghidra-mcp-bridge`)

> **LaurieWired Ghidra Model Context Protocol (MCP) bridge for autonomous binary decompilation, AST method analysis, and project variable annotation in the NullAI Platform.**

---

## 🏛️ Architectural Overview

**GhidraMCP Bridge** is an official sovereign reverse engineering tool in the **[Zoth Studio v2](https://zoth.nullai.tech)** (72-Tool Matrix) and **[ZothOS Linux 3.3](https://zothos.nullai.tech)** ecosystem, engineered by **1nc0gn30 • NullAI ([@1nc0gn30](https://github.com/1nc0gn30))**.

| Property | Specification |
| :--- | :--- |
| **Tool ID** | `ghidra-mcp-bridge` |
| **Category** | `Security & Enclave` |
| **Daemon Port** | `http://127.0.0.1:8131` |
| **Workbench Route** | `http://127.0.0.1:3000/tools/ghidra-mcp-bridge` |
| **Upstream Architecture** | [LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP) |
| **Protocol** | Model Context Protocol (MCP) 2024-11-05 via JSON-RPC 2.0 |
| **Execution Mode** | Local Enclave & MCP Server |
| **License** | 100% Free & Open Access (Zero Paywalls) |

---

## 💎 Key Capabilities

- **Autonomous Decompilation**: Exposes NSA Ghidra decompiler engine to LLMs and autonomous coding agents with zero cloud egress.
- **AST Method & Symbol Inspection**: Enumerates functions, data sections, and cross-references (XREFs) across x86_64, ARM, and MIPS binaries.
- **Variable & Stack Annotation**: Real-time renaming of decompiled variables and types directly synchronized back to Ghidra project files.
- **Dual-Pane Workstation**: Side-by-side native assembly instruction streams and syntax-highlighted C pseudocode.
- **JSON-RPC 2.0 MCP Protocol**: Native compatibility with Claude Code, Cursor, AGY, and Zoth Studio agents.

---

## 🚀 ZothOS CLI & Subcommands

Interact with the GhidraMCP bridge directly from your terminal:

```bash
# Check installation and live daemon telemetry
ghidra-mcp-bridge --status
# Or deterministic JSON telemetry
ghidra-mcp --json

# Decompile a function from a target binary
ghidra-bridge decompile zoth-vault-daemon main
ghidra-bridge decompile firmware-auth-arm Reset_Handler

# List available MCP tools
ghidra-mcp tools

# List indexed binary targets
ghidra-mcp programs

# Run local MCP daemon
ghidra-mcp-bridge serve --port 8131
```

---

## ☕ 100% Free Open Access & Sovereign Architecture

Every tool across the Zoth ecosystem is **100% free, open, and unlocked by default**. Zero paywalls, zero license modals, zero blur locks.

If you appreciate the sovereign reverse engineering tooling of ZothOS, consider supporting the continuous development:

* **☕ Buy Us a Coffee (Stripe)**: [buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X](https://buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X)
* **◎ Solana Tip Address**: `GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK` (`solana:GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK`)

---

<div align="center">
  <sub>Engineered by <b>1nc0gn30 • NullAI</b> (<a href="https://github.com/1nc0gn30">@1nc0gn30</a>) &bull; <a href="https://nullai.tech">NullAI Platform</a> &bull; <a href="https://zoth.nullai.tech">Zoth Studio v2</a></sub>
</div>
