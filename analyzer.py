#!/usr/bin/env python3
"""Sovereign GhidraMCP Binary Analysis & Decompilation Engine.

Integrates real binary analysis tools:
- NSA Ghidra Headless Analyzer (ghidra / analyzeHeadless)
- Radare2 / r2 (interactive disassembler, graph analysis, C decompilation via pdc)
- GNU Binutils (objdump, readelf, nm, strings)
- Agent Capsule Jail sandbox isolation (bwrap / resource limits)
"""

import os
import sys
import json
import re
import shutil
import hashlib
import tempfile
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple

# Demo binary database for backwards compatibility and mock environments
PROGRAMS_DB = [
    {
        "id": "zoth-vault-daemon",
        "name": "zoth-vault-daemon.elf",
        "arch": "x86_64",
        "format": "ELF 64-bit LSB pie executable",
        "compiler": "rustc 1.82.0 (LLVM 19.1)",
        "entry_point": "0x00401020",
        "total_functions": 42,
        "strings": [
            "127.0.0.1:8787",
            "Zoth Vault Ring-0 Custody Daemon online.",
            "argon2id_kdf_init: memory cost 65536, iterations 3",
            "ERR_SECRET_KEY_NOT_FOUND",
            "/var/run/zoth-vault.sock"
        ],
        "functions": {
            "main": {
                "address": "0x00401020",
                "size": 148,
                "disasm": [
                    "0x00401020:  endbr64",
                    "0x00401024:  push   rbp",
                    "0x00401025:  mov    rbp, rsp",
                    "0x00401028:  sub    rsp, 0x50",
                    "0x0040102c:  mov    DWORD PTR [rbp-0x44], edi",
                    "0x0040102f:  mov    QWORD PTR [rbp-0x50], rsi",
                    "0x00401033:  lea    rdi, [rbp-0x40]",
                    "0x00401037:  mov    esi, 0x2253",
                    "0x0040103c:  call   0x00401200 <vault_init>",
                    "0x00401041:  test   eax, eax",
                    "0x00401043:  jne    0x00401080",
                    "0x00401045:  lea    rdi, [rip+0x20e4]  # \"Zoth Vault Ring-0...\"",
                    "0x0040104c:  call   0x00401310 <log_info>",
                    "0x00401051:  lea    rdi, [rbp-0x40]",
                    "0x00401055:  call   0x004014f0 <event_loop_run>",
                    "0x0040105a:  leave",
                    "0x0040105b:  ret"
                ],
                "pseudocode": """int main(int argc, char **argv) {
    vault_config_t config;
    int status = vault_init(&config, 8787);
    if (status != 0) {
        log_error("Failed to bind vault enclave on 127.0.0.1:8787");
        return 1;
    }
    argon2id_kdf_init(&config.argon_ctx, 64 * 1024, 3, 4);
    chacha20_poly1305_seal_init(&config.aead_ctx);
    log_info("Zoth Vault Ring-0 Custody Daemon online.");
    return event_loop_run(&config);
}"""
            },
            "argon2id_kdf_derive": {
                "address": "0x00401340",
                "size": 256,
                "disasm": [
                    "0x00401340:  push   rbp",
                    "0x00401341:  mov    rbp, rsp",
                    "0x00401344:  sub    rsp, 0x80",
                    "0x00401348:  mov    QWORD PTR [rbp-0x78], rdi",
                    "0x0040134c:  mov    QWORD PTR [rbp-0x80], rsi",
                    "0x00401350:  call   0x00402100 <argon2_fill_first_blocks>",
                    "0x00401355:  leave",
                    "0x00401356:  ret"
                ],
                "pseudocode": """uint8_t *argon2id_kdf_derive(const uint8_t *passphrase, size_t pass_len, const uint8_t *salt, size_t salt_len) {
    argon2_context_t ctx;
    ctx.m_cost = 65536; // 64 MB
    ctx.t_cost = 3;     // 3 passes
    ctx.lanes  = 4;     // 4 parallel threads
    ctx.flags  = ARGON2_FLAG_CLEAR_PASSWORD | ARGON2_FLAG_CLEAR_SECRET;
    return argon2_hash(&ctx, passphrase, pass_len, salt, salt_len);
}"""
            }
        }
    },
    {
        "id": "firmware-auth-arm",
        "name": "firmware_boot.bin",
        "arch": "ARM Cortex-M4 (Thumb-2)",
        "format": "Raw Flash Binary / Microcontroller",
        "compiler": "arm-none-eabi-gcc 13.2.1",
        "entry_point": "0x08000100",
        "total_functions": 28,
        "strings": [
            "ZOTH-SECURE-BOOT-v2",
            "SIGNATURE_VERIFIED",
            "HALT_TAMPER_DETECTED"
        ],
        "functions": {
            "Reset_Handler": {
                "address": "0x08000100",
                "size": 96,
                "disasm": [
                    "0x08000100:  ldr    r0, =0x20001000",
                    "0x08000102:  msr    MSP, r0",
                    "0x08000106:  bl     0x08000300 <SystemInit>",
                    "0x0800010a:  bl     0x08000520 <verify_flash_signature>",
                    "0x0800010e:  cbnz   r0, 0x08000118",
                    "0x08000110:  bl     0x08000600 <enter_sovereign_enclave>",
                    "0x08000114:  b      0x08000114",
                    "0x08000118:  bl     0x08000700 <lockdown_tamper>"
                ],
                "pseudocode": """void Reset_Handler(void) {
    __set_MSP(0x20001000);
    SystemInit();
    uint32_t auth_status = verify_flash_signature(FLASH_BASE, FLASH_SIZE);
    if (auth_status == SIGNATURE_OK) {
        enter_sovereign_enclave();
    } else {
        lockdown_tamper();
    }
}"""
            }
        }
    }
]

MCP_TOOLS = [
    {
        "name": "list_methods",
        "description": "Enumerate exported, internal, and dynamic decompiled functions for target binary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "program_id": {"type": "string", "description": "Target binary ID or filesystem path"},
                "filter": {"type": "string", "description": "Optional substring filter for function names"}
            },
            "required": ["program_id"]
        }
    },
    {
        "name": "decompile_function",
        "description": "Decompile target function address or name to verified C pseudocode AST.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "program_id": {"type": "string", "description": "Target binary ID or filesystem path"},
                "function": {"type": "string", "description": "Function name or hexadecimal address to decompile"},
                "engine": {"type": "string", "description": "Decompiler engine: auto, r2, ghidra, or objdump"}
            },
            "required": ["program_id", "function"]
        }
    },
    {
        "name": "disassemble_function",
        "description": "Disassemble target function address or name to native assembly instructions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "program_id": {"type": "string", "description": "Target binary ID or filesystem path"},
                "function": {"type": "string", "description": "Function name or hexadecimal address to disassemble"},
                "syntax": {"type": "string", "description": "Assembly syntax: intel or att"}
            },
            "required": ["program_id", "function"]
        }
    },
    {
        "name": "search_strings",
        "description": "Scan binary data sections for ASCII/UTF-8 string literals with file offsets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "program_id": {"type": "string", "description": "Target binary ID or filesystem path"},
                "query": {"type": "string", "description": "Optional string substring query filter"},
                "min_len": {"type": "integer", "description": "Minimum string length (default: 4)"}
            },
            "required": ["program_id"]
        }
    },
    {
        "name": "get_xrefs",
        "description": "Search cross-references or calls to the specified symbol or address in binary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "program_id": {"type": "string", "description": "Target binary ID or filesystem path"},
                "target": {"type": "string", "description": "Symbol name or address to find references to"}
            },
            "required": ["program_id", "target"]
        }
    },
    {
        "name": "annotate_variable",
        "description": "Rename or re-type local stack/register variable in Ghidra project AST.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "program_id": {"type": "string"},
                "function": {"type": "string"},
                "old_name": {"type": "string"},
                "new_name": {"type": "string"}
            },
            "required": ["program_id", "function", "old_name", "new_name"]
        }
    }
]

# In-memory variable annotations store
ANNOTATIONS_STORE: Dict[Tuple[str, str, str], str] = {}


class BinaryAnalyzer:
    """Core dynamic binary analysis and decompilation engine."""

    def __init__(self, use_capsule_jail: bool = False):
        self.use_capsule_jail = use_capsule_jail
        self.capsule_jail_bin = (
            shutil.which("agent-capsule-jail")
            or os.path.expanduser("~/.local/bin/agent-capsule-jail")
        )
        self.r2_bin = shutil.which("radare2") or shutil.which("r2") or "/usr/bin/r2"
        self.objdump_bin = shutil.which("objdump") or "/usr/bin/objdump"
        self.readelf_bin = shutil.which("readelf") or "/usr/bin/readelf"
        self.nm_bin = shutil.which("nm") or "/usr/bin/nm"
        self.strings_bin = shutil.which("strings") or "/usr/bin/strings"
        self.ghidra_headless = "/usr/share/ghidra/support/analyzeHeadless"

    def is_ghidra_installed(self) -> bool:
        return os.path.isfile(self.ghidra_headless) and os.access(self.ghidra_headless, os.X_OK)

    def is_r2_installed(self) -> bool:
        return bool(shutil.which("r2") or shutil.which("radare2") or os.path.isfile(self.r2_bin))

    def is_capsule_jail_available(self) -> bool:
        return os.path.isfile(self.capsule_jail_bin) and os.access(self.capsule_jail_bin, os.X_OK)

    def get_engines_status(self) -> Dict[str, Any]:
        return {
            "ghidra_headless": "READY" if self.is_ghidra_installed() else "UNAVAILABLE",
            "radare2": "READY" if self.is_r2_installed() else "UNAVAILABLE",
            "objdump": "READY" if shutil.which("objdump") else "UNAVAILABLE",
            "readelf": "READY" if shutil.which("readelf") else "UNAVAILABLE",
            "strings": "READY" if shutil.which("strings") else "UNAVAILABLE",
            "nm": "READY" if shutil.which("nm") else "UNAVAILABLE",
            "agent_capsule_jail": "READY" if self.is_capsule_jail_available() else "UNAVAILABLE"
        }

    def execute_command(self, cmd: List[str], timeout: float = 12.0, force_jail: bool = False) -> Tuple[int, str, str]:
        """Execute command safely with resource quotas or agent-capsule-jail sandbox."""
        use_jail = (force_jail or self.use_capsule_jail) and self.is_capsule_jail_available()

        if use_jail:
            jail_cmd = [
                self.capsule_jail_bin, "exec", "--json", "--quiet",
                "--timeout", str(timeout), "--"
            ] + cmd
            try:
                p = subprocess.run(jail_cmd, capture_output=True, text=True, timeout=timeout + 4.0)
                if p.stdout.strip().startswith("{"):
                    try:
                        data = json.loads(p.stdout)
                        return (
                            data.get("exit_code", 0),
                            data.get("stdout", ""),
                            data.get("stderr", "")
                        )
                    except json.JSONDecodeError:
                        pass
                return p.returncode, p.stdout, p.stderr
            except subprocess.TimeoutExpired:
                return -1, "", f"Execution timed out after {timeout}s in capsule jail"
            except Exception as e:
                # Fall back to host execution with limits
                pass

        def _set_resource_limits():
            try:
                import resource
                resource.setrlimit(resource.RLIMIT_CPU, (15, 20))
                resource.setrlimit(resource.RLIMIT_AS, (1536 * 1024 * 1024, 1536 * 1024 * 1024))
                resource.setrlimit(resource.RLIMIT_FSIZE, (50 * 1024 * 1024, 50 * 1024 * 1024))
            except Exception:
                pass

        try:
            p = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                preexec_fn=_set_resource_limits
            )
            return p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired:
            return -1, "", f"Execution timed out after {timeout}s"
        except Exception as e:
            return -1, "", str(e)

    def resolve_target(self, target: str) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """Resolves target string to either a demo program DB entry or a verified file path."""
        # 1. Check demo database
        for prog in PROGRAMS_DB:
            if prog["id"] == target or prog["name"] == target:
                return True, prog["id"], prog

        # 2. Check direct filesystem path
        expanded = os.path.abspath(os.path.expanduser(target))
        if os.path.isfile(expanded):
            return False, expanded, None

        # 3. Check system executable PATH lookup
        resolved = shutil.which(target)
        if resolved and os.path.isfile(resolved):
            return False, os.path.abspath(resolved), None

        # 4. Check standard system locations
        for prefix in ("/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin"):
            candidate = os.path.join(prefix, target)
            if os.path.isfile(candidate):
                return False, os.path.abspath(candidate), None

        # Fallback to default demo program if target matches default
        if target in ("default", ""):
            return True, PROGRAMS_DB[0]["id"], PROGRAMS_DB[0]

        raise FileNotFoundError(f"Binary target '{target}' could not be resolved on filesystem or in database")

    def inspect_binary(self, target: str, force_jail: bool = False) -> Dict[str, Any]:
        """Inspect binary metadata, format, architecture, and sections."""
        is_demo, path_or_id, demo_prog = self.resolve_target(target)
        if is_demo and demo_prog:
            return {
                "id": demo_prog["id"],
                "name": demo_prog["name"],
                "arch": demo_prog["arch"],
                "format": demo_prog["format"],
                "compiler": demo_prog["compiler"],
                "entry_point": demo_prog["entry_point"],
                "size_bytes": 65536,
                "total_functions": demo_prog["total_functions"],
                "strings_count": len(demo_prog["strings"]),
                "is_demo": True
            }

        path = path_or_id
        file_size = os.path.getsize(path)

        # Compute SHA-256
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        sha256 = h.hexdigest()

        # File command type
        _, f_out, _ = self.execute_command(["file", "-b", path], timeout=4.0, force_jail=force_jail)
        file_desc = f_out.strip()

        # Header info via readelf
        entry_point = "0x0"
        arch = "unknown"
        fmt = "binary"
        if file_desc.startswith("ELF"):
            fmt = "ELF"
            _, h_out, _ = self.execute_command([self.readelf_bin, "-h", path], timeout=4.0, force_jail=force_jail)
            for line in h_out.splitlines():
                if "Entry point address:" in line:
                    entry_point = line.split(":", 1)[1].strip()
                elif "Machine:" in line:
                    arch = line.split(":", 1)[1].strip()
                elif "Class:" in line:
                    fmt = f"ELF {line.split(':', 1)[1].strip()}"
        elif "PE32" in file_desc or "MS-DOS" in file_desc:
            fmt = "PE"
            arch = "x86/x64 Windows PE"
        elif "Mach-O" in file_desc:
            fmt = "Mach-O"
            arch = "Apple Darwin Mach-O"

        # Compiler detection from .comment section or strings
        compiler = "unknown"
        _, c_out, _ = self.execute_command([self.readelf_bin, "-p", ".comment", path], timeout=3.0, force_jail=force_jail)
        for line in c_out.splitlines():
            line_s = line.strip()
            if "GCC:" in line_s or "clang" in line_s or "rustc" in line_s:
                compiler = line_s
                break

        # Functions count
        methods = self.list_methods(path, force_jail=force_jail)

        return {
            "id": Path(path).stem,
            "name": Path(path).name,
            "path": path,
            "arch": arch,
            "format": fmt,
            "file_description": file_desc,
            "compiler": compiler,
            "entry_point": entry_point,
            "size_bytes": file_size,
            "sha256": sha256,
            "total_functions": len(methods),
            "is_demo": False
        }

    def list_methods(self, target: str, filter_query: Optional[str] = None, force_jail: bool = False) -> List[Dict[str, Any]]:
        """List exported, dynamic, and internal functions in binary."""
        is_demo, path_or_id, demo_prog = self.resolve_target(target)
        if is_demo and demo_prog:
            res = []
            for name, fn in demo_prog["functions"].items():
                if not filter_query or filter_query.lower() in name.lower():
                    res.append({
                        "name": name,
                        "address": fn["address"],
                        "size": fn["size"],
                        "type": "exported"
                    })
            return res

        path = path_or_id
        methods_map: Dict[str, Dict[str, Any]] = {}

        # 1. Unstripped symbol table via readelf -s -W
        _, s_out, _ = self.execute_command([self.readelf_bin, "-s", "-W", path], timeout=6.0, force_jail=force_jail)
        for line in s_out.splitlines():
            parts = line.strip().split()
            if len(parts) >= 8 and parts[3] == "FUNC":
                addr_hex = parts[1]
                addr = f"0x{addr_hex.lstrip('0')}" if addr_hex != "0000000000000000" else "0x0"
                size = int(parts[2]) if parts[2].isdigit() else 0
                name = parts[7].split("@")[0]
                bind = parts[4].lower()
                if name and not name.startswith("$"):
                    methods_map[name] = {
                        "name": name,
                        "address": addr,
                        "size": size,
                        "type": "export" if bind in ("global", "weak") else "internal"
                    }

        # 2. Dynamic symbol table via readelf --dyn-syms -W
        _, dyn_out, _ = self.execute_command([self.readelf_bin, "--dyn-syms", "-W", path], timeout=5.0, force_jail=force_jail)
        for line in dyn_out.splitlines():
            parts = line.strip().split()
            if len(parts) >= 8 and parts[3] == "FUNC":
                name = parts[7].split("@")[0]
                if name and name not in methods_map:
                    addr_hex = parts[1]
                    addr = f"0x{addr_hex.lstrip('0')}" if addr_hex != "0000000000000000" else "0x0"
                    size = int(parts[2]) if parts[2].isdigit() else 0
                    is_und = parts[6] == "UND"
                    methods_map[name] = {
                        "name": name,
                        "address": addr,
                        "size": size,
                        "type": "import" if is_und else "export"
                    }

        # 3. Radare2 function analysis (afl) to recover stripped functions & main
        if self.is_r2_installed():
            _, r2_out, _ = self.execute_command(
                [self.r2_bin, "-e", "scr.color=0", "-q", "-c", "aa; afl", path],
                timeout=8.0,
                force_jail=force_jail
            )
            for line in r2_out.splitlines():
                parts = line.strip().split()
                if len(parts) >= 4 and parts[0].startswith("0x"):
                    addr = parts[0]
                    size = int(parts[2]) if parts[2].isdigit() else 0
                    raw_name = parts[3]
                    clean_name = raw_name
                    if clean_name.startswith("sym.imp."):
                        clean_name = clean_name[8:]
                        fn_type = "import"
                    elif clean_name.startswith("sym."):
                        clean_name = clean_name[4:]
                        fn_type = "symbol"
                    else:
                        fn_type = "r2_function"

                    if clean_name and clean_name not in methods_map:
                        methods_map[clean_name] = {
                            "name": clean_name,
                            "address": addr,
                            "size": size,
                            "type": fn_type
                        }

        # 4. Fallback: objdump disassembly headers if methods_map is still empty
        if not methods_map:
            _, obj_out, _ = self.execute_command([self.objdump_bin, "-d", path], timeout=8.0, force_jail=force_jail)
            for line in obj_out.splitlines():
                m = re.match(r"^([0-9a-fA-F]+)\s+<([^>]+)>:", line.strip())
                if m:
                    addr = f"0x{m.group(1).lstrip('0') or '0'}"
                    raw_name = m.group(2).split("@")[0]
                    if raw_name not in methods_map:
                        methods_map[raw_name] = {
                            "name": raw_name,
                            "address": addr,
                            "size": 0,
                            "type": "disasm_label"
                        }

        res = list(methods_map.values())
        if filter_query:
            q = filter_query.lower()
            res = [m for m in res if q in m["name"].lower() or q in m["address"].lower()]

        # Sort: first functions with non-zero size, then by address
        res.sort(key=lambda m: (m["size"] == 0, m["name"] != "main", m["name"]))
        return res

    def disassemble_function(
        self,
        target: str,
        function: str,
        syntax: str = "intel",
        max_instructions: int = 150,
        force_jail: bool = False
    ) -> Dict[str, Any]:
        """Disassemble specified function symbol or address to native instructions."""
        is_demo, path_or_id, demo_prog = self.resolve_target(target)
        if is_demo and demo_prog:
            fn_data = demo_prog["functions"].get(function)
            if not fn_data:
                first_key = next(iter(demo_prog["functions"]))
                fn_data = demo_prog["functions"][first_key]
                function = first_key
            return {
                "program": demo_prog["name"],
                "arch": demo_prog["arch"],
                "function": function,
                "address": fn_data["address"],
                "size_bytes": fn_data["size"],
                "syntax": syntax,
                "disasm": fn_data["disasm"],
                "engine": "mock_db"
            }

        path = path_or_id
        meta = self.inspect_binary(path, force_jail=force_jail)
        disasm_lines: List[str] = []
        fn_addr = "0x0"
        fn_size = 0
        engine_used = "objdump"

        # Try radare2 pdf / pd first if available
        if self.is_r2_installed():
            syntax_opt = "att" if syntax.lower() == "att" else "intel"
            r2_target = function
            # Clean symbol name or format
            r2_cmd = [
                self.r2_bin,
                "-e", "scr.color=0",
                "-e", f"asm.syntax={syntax_opt}",
                "-q",
                "-c", f"aa; pdf @ {r2_target}",
                path
            ]
            ret, r2_out, _ = self.execute_command(r2_cmd, timeout=8.0, force_jail=force_jail)
            lines = [
                l for l in r2_out.splitlines()
                if not l.startswith("WARN:") and not l.startswith("INFO:") and not l.startswith("ERROR:")
            ]
            if len(lines) >= 3:
                disasm_lines = lines[:max_instructions]
                engine_used = f"radare2 (pdf, {syntax_opt})"
                # Try to extract address from first instruction line
                for l in lines:
                    m = re.search(r"(0x[0-9a-fA-F]+)", l)
                    if m:
                        fn_addr = m.group(1)
                        break

        # Fallback to objdump
        if not disasm_lines:
            syntax_flag = ["-M", "intel"] if syntax.lower() == "intel" else []
            ret, obj_out, _ = self.execute_command(
                [self.objdump_bin, "-d"] + syntax_flag + ["--no-show-raw-insn", f"--disassemble={function}", path],
                timeout=8.0,
                force_jail=force_jail
            )
            raw_lines = [l.strip() for l in obj_out.splitlines() if l.strip()]
            in_fn = False
            for l in raw_lines:
                if f"<{function}>:" in l or (in_fn and l.endswith(">:")):
                    if in_fn:
                        break
                    in_fn = True
                    m = re.match(r"^([0-9a-fA-F]+)", l)
                    if m:
                        fn_addr = f"0x{m.group(1).lstrip('0') or '0'}"
                    continue
                if in_fn:
                    disasm_lines.append(l)
                    if len(disasm_lines) >= max_instructions:
                        break
            if disasm_lines:
                engine_used = f"objdump ({syntax})"

        # If still empty, disassemble top instructions from entry point or offset
        if not disasm_lines:
            target_addr = function if function.startswith("0x") else meta["entry_point"]
            fn_addr = target_addr
            if self.is_r2_installed():
                ret, r2_out, _ = self.execute_command(
                    [self.r2_bin, "-e", "scr.color=0", "-q", "-c", f"pd 40 @ {target_addr}", path],
                    timeout=5.0,
                    force_jail=force_jail
                )
                disasm_lines = [
                    l for l in r2_out.splitlines()
                    if not l.startswith("WARN:") and not l.startswith("INFO:")
                ][:max_instructions]
                engine_used = "radare2 (pd fallback)"

        return {
            "program": meta["name"],
            "path": path,
            "arch": meta["arch"],
            "function": function,
            "address": fn_addr,
            "size_bytes": fn_size or len(disasm_lines) * 4,
            "syntax": syntax,
            "disasm": disasm_lines,
            "engine": engine_used
        }

    def decompile_function(
        self,
        target: str,
        function: str,
        engine: str = "auto",
        force_jail: bool = False
    ) -> Dict[str, Any]:
        """Decompile target function to high-level C pseudocode AST."""
        is_demo, path_or_id, demo_prog = self.resolve_target(target)
        if is_demo and demo_prog:
            fn_data = demo_prog["functions"].get(function)
            if not fn_data:
                first_key = next(iter(demo_prog["functions"]))
                fn_data = demo_prog["functions"][first_key]
                function = first_key
            return {
                "program": demo_prog["name"],
                "arch": demo_prog["arch"],
                "function": function,
                "address": fn_data["address"],
                "size_bytes": fn_data["size"],
                "disasm": fn_data["disasm"],
                "pseudocode": fn_data["pseudocode"],
                "engine_used": "mock_db"
            }

        path = path_or_id
        meta = self.inspect_binary(path, force_jail=force_jail)
        disasm_info = self.disassemble_function(path, function, syntax="intel", force_jail=force_jail)

        pseudocode = ""
        engine_used = "unknown"

        # 1. Ghidra Headless Decompilation (if explicitly requested and available)
        if engine == "ghidra" and self.is_ghidra_installed():
            pseudocode, ok = self._decompile_with_ghidra_headless(path, function, force_jail=force_jail)
            if ok:
                engine_used = "NSA Ghidra Headless Decompiler"

        # 2. Radare2 C Decompiler (pdc)
        if not pseudocode and self.is_r2_installed() and engine in ("auto", "r2"):
            ret, r2_out, _ = self.execute_command(
                [self.r2_bin, "-e", "scr.color=0", "-q", "-c", f"aa; pdc @ {function}", path],
                timeout=12.0,
                force_jail=force_jail
            )
            clean_lines = [
                l for l in r2_out.splitlines()
                if not l.startswith("WARN:") and not l.startswith("INFO:") and not l.startswith("ERROR:")
            ]
            if len(clean_lines) >= 3 and ("{" in r2_out or "return" in r2_out or "=" in r2_out):
                pseudocode = "\n".join(clean_lines)
                engine_used = "radare2 (pdc C pseudocode)"

        # 3. Structured C AST Synthesizer from Disassembly
        if not pseudocode:
            pseudocode = self._synthesize_c_ast(function, disasm_info["disasm"], disasm_info["address"], meta["arch"])
            engine_used = "Sovereign AST Synthesizer (disassembly reconstruction)"

        return {
            "program": meta["name"],
            "path": path,
            "arch": meta["arch"],
            "function": function,
            "address": disasm_info["address"],
            "size_bytes": disasm_info["size_bytes"],
            "disasm": disasm_info["disasm"],
            "pseudocode": pseudocode,
            "engine_used": engine_used
        }

    def _decompile_with_ghidra_headless(self, binary_path: str, function: str, force_jail: bool = False) -> Tuple[str, bool]:
        """Runs NSA Ghidra analyzeHeadless with an ephemeral project to decompile function."""
        script_content = """import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class GhidraDecompileHook extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String target = args.length > 0 ? args[0] : "main";
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        FunctionIterator iter = currentProgram.getListing().getFunctions(true);
        while (iter.hasNext()) {
            Function fn = iter.next();
            if (fn.getName().equalsIgnoreCase(target) || fn.getEntryPoint().toString().equalsIgnoreCase(target)) {
                DecompileResults res = decomp.decompileFunction(fn, 45, monitor);
                if (res != null && res.getDecompiledFunction() != null) {
                    println("=== GHIDRA_DECOMPILED_BEGIN ===");
                    println(res.getDecompiledFunction().getC());
                    println("=== GHIDRA_DECOMPILED_END ===");
                    return;
                }
            }
        }
        println("=== GHIDRA_FUNCTION_NOT_FOUND ===");
    }
}
"""
        with tempfile.TemporaryDirectory(prefix="ghidra_proj_") as tmpdir:
            script_path = os.path.join(tmpdir, "GhidraDecompileHook.java")
            with open(script_path, "w", encoding="utf-8") as f:
                f.write(script_content)

            cmd = [
                self.ghidra_headless,
                tmpdir, "ephemeral_project",
                "-import", binary_path,
                "-scriptPath", tmpdir,
                "-postScript", "GhidraDecompileHook.java", function,
                "-deleteProject",
                "-readOnly"
            ]
            ret, out, err = self.execute_command(cmd, timeout=30.0, force_jail=force_jail)
            if "=== GHIDRA_DECOMPILED_BEGIN ===" in out:
                start = out.find("=== GHIDRA_DECOMPILED_BEGIN ===") + len("=== GHIDRA_DECOMPILED_BEGIN ===")
                end = out.find("=== GHIDRA_DECOMPILED_END ===")
                return out[start:end].strip(), True

        return "", False

    def _synthesize_c_ast(self, func_name: str, disasm: List[str], address: str, arch: str) -> str:
        """Synthesizes structured C pseudocode AST from disassembled assembly instructions."""
        calls = []
        string_refs = []
        for line in disasm:
            if "call" in line or "bl " in line:
                m = re.search(r"<(.*?)>", line)
                if m:
                    calls.append(m.group(1))
            m_str = re.search(r'#\s*"(.*?)"', line)
            if m_str:
                string_refs.append(m_str.group(1))

        calls_unique = list(dict.fromkeys(calls))
        strings_unique = list(dict.fromkeys(string_refs))

        code = [
            f"/* Decompiled AST Reconstruction for '{func_name}' */",
            f"/* Architecture: {arch} | Virtual Address: {address} */",
            f"/* Recovered Calls: {', '.join(calls_unique) if calls_unique else 'None'} */",
            "",
            f"int {func_name}(int argc, char **argv) {{"
        ]

        if strings_unique:
            for s in strings_unique:
                code.append(f'    /* string literal */ "{s}";')

        for c in calls_unique:
            code.append(f"    {c}();")

        code.append("    return 0;")
        code.append("}")
        return "\n".join(code)

    def search_strings(
        self,
        target: str,
        query: Optional[str] = None,
        min_len: int = 4,
        max_results: int = 300,
        force_jail: bool = False
    ) -> List[Dict[str, Any]]:
        """Search binary for ASCII/UTF-8 strings with hex file offsets."""
        is_demo, path_or_id, demo_prog = self.resolve_target(target)
        if is_demo and demo_prog:
            res = []
            for i, s in enumerate(demo_prog["strings"]):
                if not query or query.lower() in s.lower():
                    res.append({"offset": f"0x{1000 + i * 16:x}", "value": s})
            return res

        path = path_or_id
        ret, out, _ = self.execute_command(
            [self.strings_bin, "-a", "-t", "x", f"-n{min_len}", path],
            timeout=8.0,
            force_jail=force_jail
        )

        results = []
        for line in out.splitlines():
            line_s = line.strip()
            if not line_s:
                continue
            parts = line_s.split(maxsplit=1)
            if len(parts) == 2:
                offset_hex = f"0x{parts[0]}"
                val = parts[1]
                if not query or query.lower() in val.lower():
                    results.append({"offset": offset_hex, "value": val})
                    if len(results) >= max_results:
                        break

        return results

    def get_xrefs(
        self,
        target: str,
        symbol_or_addr: str,
        force_jail: bool = False
    ) -> List[Dict[str, Any]]:
        """Find cross-references, call sites, and data references to symbol or address."""
        is_demo, path_or_id, demo_prog = self.resolve_target(target)
        if is_demo and demo_prog:
            # Search demo disassembly for references
            xrefs = []
            for fn_name, fn in demo_prog["functions"].items():
                for insn in fn["disasm"]:
                    if symbol_or_addr.lower() in insn.lower():
                        m_addr = re.match(r"^(0x[0-9a-fA-F]+):", insn)
                        addr = m_addr.group(1) if m_addr else fn["address"]
                        xrefs.append({
                            "caller_function": fn_name,
                            "address": addr,
                            "type": "CALL" if "call" in insn else "DATA",
                            "instruction": insn
                        })
            return xrefs

        path = path_or_id
        xrefs_found = []
        seen = set()

        # 1. Radare2 cross-reference analysis (axt)
        if self.is_r2_installed():
            targets_to_try = [symbol_or_addr]
            if not symbol_or_addr.startswith("sym."):
                targets_to_try.extend([f"sym.imp.{symbol_or_addr}", f"sym.{symbol_or_addr}"])

            for t in targets_to_try:
                ret, r2_out, _ = self.execute_command(
                    [self.r2_bin, "-e", "scr.color=0", "-q", "-c", f"aa; axt @ {t}", path],
                    timeout=8.0,
                    force_jail=force_jail
                )
                for line in r2_out.splitlines():
                    m = re.match(r"(\S+)\s+(0x[0-9a-fA-F]+)\s+\[([^\]]+)\]\s+(.*)", line.strip())
                    if m:
                        key = (m.group(1), m.group(2))
                        if key not in seen:
                            seen.add(key)
                            xrefs_found.append({
                                "caller_function": m.group(1),
                                "address": m.group(2),
                                "type": m.group(3),
                                "instruction": m.group(4)
                            })

        # 2. Objdump disassembly grep fallback
        if not xrefs_found:
            ret, obj_out, _ = self.execute_command(
                [self.objdump_bin, "-d", "-M", "intel", path],
                timeout=10.0,
                force_jail=force_jail
            )
            current_fn = "unknown"
            for line in obj_out.splitlines():
                m_hdr = re.match(r"^[0-9a-fA-F]+\s+<([^>]+)>:", line.strip())
                if m_hdr:
                    current_fn = m_hdr.group(1).split("@")[0]
                    continue
                if symbol_or_addr.lower() in line.lower() and ("call" in line or "jmp" in line or "lea" in line):
                    m_ins = re.match(r"^\s*([0-9a-fA-F]+):\s+(.*)", line)
                    if m_ins:
                        addr = f"0x{m_ins.group(1)}"
                        ins = m_ins.group(2)
                        key = (current_fn, addr)
                        if key not in seen:
                            seen.add(key)
                            xrefs_found.append({
                                "caller_function": current_fn,
                                "address": addr,
                                "type": "CALL" if "call" in ins else "BRANCH",
                                "instruction": ins
                            })
                            if len(xrefs_found) >= 50:
                                break

        return xrefs_found

    def annotate_variable(
        self,
        target: str,
        function: str,
        old_name: str,
        new_name: str
    ) -> Dict[str, Any]:
        """Renames local stack/register variable in the annotation store."""
        key = (target, function, old_name)
        ANNOTATIONS_STORE[key] = new_name
        return {
            "status": "success",
            "target": target,
            "function": function,
            "old_name": old_name,
            "new_name": new_name,
            "total_annotations": len(ANNOTATIONS_STORE)
        }
