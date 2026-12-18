# pe-triage

Zero-dependency PE triage in a single Python file (standard library only, Python 3.8+).

```bash
python pe_triage.py sample.exe
python pe_triage.py a.exe b.dll c.sys
```

## What it does
- Parses DOS / COFF / Optional headers and section table (PE32 & PE32+)
- Walks the import table and resolves DLL!Function names (ordinals shown as `#N`)
- Computes per-section Shannon entropy
- Extracts URLs and IPv4-like strings for quick eyeballing
- Prints **observation points** — triage hints to prioritize manual review, **not a verdict**

## Example (Windows notepad.exe, x64)
```text
PE TRIAGE :: C:/Windows/System32/notepad.exe
Arch        : x64 (AMD64)
Format      : PE32+ (64-bit)
-- Sections (7) --
  .text      0x00001000 0x000249F2 0x00024A00    6.287  CODE EXECUTE READ
  ...
-- Imports (27 DLLs) --
  KERNEL32.dll                  83 funcs  GetProcAddress, CreateMutexExW, ...
  total imported functions: 264
-- Observation points (triage hints, NOT a verdict) --
  * KERNEL32.dll!GetProcAddress
  * KERNEL32.dll!IsDebuggerPresent
  ...
[summary] sections=7 imports=27 funcs=264 findings=6
```

## How to read the hints
| Signal | Why it matters | Caveat |
|---|---|---|
| `RWX` section | self-modifying / loader / shellcode carrier | some protectors & JIT do this legitimately |
| entropy > 7.2 (size ≥ 512) | packed / encrypted payload | resources can be compressed too |
| VSize >> RawSize | packer / uninitialized data | `.bss`-style data is normal |
| `WATCH_APIS` hits | injection, persistence, network, anti-debug | normal software imports these too — check xrefs in Ghidra |
| timestamps | never trust: Windows reproducible builds hash them | — |

## Scope & disclaimer
For **authorized analysis, CTF, teaching and defensive malware research only**.
Do not use it on systems or samples you do not own or have permission to analyze.
The tool outputs hints, not conclusions; always verify manually.

## 配套中文手册
本仓库是《逆向工程自动化实战包》的免费开源脚本之一。完整版含 Ghidra headless 批量分析、3 个 Ghidra 脚本、3 个 Crackme 实战解析与 30 天文字答疑：

**→ 完整手册 + 脚本包（早鸟 ¥49，7 天无理由退款）：`https://m.tb.cn/h.jvmof0J?tk=MiGK6Ms26EE`**

## License
MIT — see [LICENSE](LICENSE).
