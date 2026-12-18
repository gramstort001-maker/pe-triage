#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pe_triage.py - Zero-dependency PE triage tool (Python stdlib only).

Usage:
    python pe_triage.py <file.exe|dll> [more files...]

What it does:
    - Parses DOS/COFF/Optional headers, sections, import table
    - Computes per-section entropy
    - Extracts URLs / IPv4 strings
    - Prints "observation points" (NOT a verdict) for manual review

Scope: authorized analysis, CTF, malware/defensive research only.
"""
import argparse
import math
import re
import struct
import sys
from datetime import datetime, timezone

# API names worth a second look during triage. Presence != malicious.
WATCH_APIS = {
    # memory / injection
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
    "WriteProcessMemory", "ReadProcessMemory", "CreateRemoteThread",
    "CreateRemoteThreadEx", "NtUnmapViewOfSection", "QueueUserAPC",
    "SetThreadContext", "ResumeThread", "OpenProcess", "HeapCreate",
    # loading / resolving
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
    "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress",
    # execution
    "WinExec", "CreateProcessA", "CreateProcessW", "ShellExecuteA",
    "ShellExecuteW", "CreateThread", "NtCreateThreadEx",
    # persistence / registry
    "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW",
    "CreateServiceA", "CreateServiceW", "SchTasks",
    # network
    "InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW",
    "URLDownloadToFileA", "URLDownloadToFileW", "WinHttpOpen",
    "WSAStartup", "connect", "send", "recv", "HttpSendRequestA",
    # anti-analysis
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
    "GetTickCount", "QueryPerformanceCounter", "GetForegroundWindow",
    "SetWindowsHookExA", "SetWindowsHookExW",
    # crypto-ish
    "CryptEncrypt", "CryptDecrypt", "CryptAcquireContextA", "CryptAcquireContextW",
}

MACHINE = {
    0x014C: "x86 (I386)",
    0x8664: "x64 (AMD64)",
    0x01C0: "ARM",
    0x01C4: "ARMv7 (Thumb-2)",
    0xAA64: "ARM64",
    0x0200: "IA64",
}

SCN_CHARS = {
    0x00000020: "CODE",
    0x00000040: "INITDATA",
    0x00000080: "UNINITDATA",
    0x02000000: "DISCARDABLE",
    0x04000000: "NOT_CACHED",
    0x08000000: "NOT_PAGED",
    0x10000000: "SHARED",
    0x20000000: "EXECUTE",
    0x40000000: "READ",
    0x80000000: "WRITE",
}


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for x in data:
        counts[x] += 1
    n = len(data)
    e = 0.0
    for c in counts:
        if c:
            p = c / n
            e -= p * math.log2(p)
    return e


def cstr(data, off, limit=256):
    if off is None or off < 0 or off >= len(data):
        return None
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end == -1:
        end = min(len(data), off + limit)
    return data[off:end].decode("latin1", "replace")


class PE:
    def __init__(self, path):
        self.path = path
        self.data = open(path, "rb").read()
        self.ok = False
        self.sections = []
        self.imports = []
        self.parse()

    def rva_to_off(self, rva):
        for s in self.sections:
            span = max(s["vsize"], s["rawsize"])
            if rva >= s["va"] and rva < s["va"] + span:
                delta = rva - s["va"]
                if delta < s["rawsize"]:
                    return s["rawptr"] + delta
                return None
        # header region (no section mapped yet)
        if rva < 0x1000:
            return rva
        return None

    def parse(self):
        d = self.data
        if len(d) < 0x40 or d[:2] != b"MZ":
            self.error = "not a MZ/PE file"
            return
        ln = u32(d, 0x3C)
        if ln + 24 > len(d) or d[ln:ln + 4] != b"PE\x00\x00":
            self.error = "missing PE signature"
            return
        self.ln = ln
        self.machine = u16(d, ln + 4)
        self.nsec = u16(d, ln + 6)
        self.timestamp = u32(d, ln + 8)
        self.opt_size = u16(d, ln + 20)
        self.characteristics = u16(d, ln + 22)
        opt = ln + 24
        if opt + 2 > len(d):
            self.error = "truncated optional header"
            return
        self.magic = u16(d, opt)
        self.is64 = self.magic == 0x20B
        if self.magic not in (0x10B, 0x20B):
            self.error = "unknown optional header magic 0x%x" % self.magic
            return
        self.entry_rva = u32(d, opt + 16)
        if self.is64:
            self.image_base = u64(d, opt + 24)
            dd_off, n_dd_off = opt + 112, opt + 108
        else:
            self.image_base = u32(d, opt + 28)
            dd_off, n_dd_off = opt + 96, opt + 92
        if n_dd_off + 4 > len(d):
            self.error = "truncated data directories"
            return
        n_dd = min(u32(d, n_dd_off), 16)
        self.dirs = []
        for i in range(n_dd):
            o = dd_off + i * 8
            if o + 8 > len(d):
                break
            self.dirs.append((u32(d, o), u32(d, o + 4)))

        # sections
        sec_off = opt + self.opt_size
        for i in range(min(self.nsec, 96)):
            o = sec_off + i * 40
            if o + 40 > len(d):
                break
            name = d[o:o + 8].split(b"\x00", 1)[0].decode("latin1", "replace")
            s = {
                "name": name,
                "vsize": u32(d, o + 8),
                "va": u32(d, o + 12),
                "rawsize": u32(d, o + 16),
                "rawptr": u32(d, o + 20),
                "chars": u32(d, o + 36),
            }
            if s["rawptr"] + s["rawsize"] > len(d):
                s["rawsize"] = max(0, len(d) - s["rawptr"])
            self.sections.append(s)
        self.imports = self.parse_imports()
        self.ok = True

    def parse_imports(self):
        if len(self.dirs) < 2:
            return []
        rva, size = self.dirs[1]
        if not rva:
            return []
        off = self.rva_to_off(rva)
        if off is None:
            return []
        d = self.data
        out = []
        thunk_size = 8 if self.is64 else 4
        for i in range(512):
            o = off + i * 20
            if o + 20 > len(d):
                break
            ilt, _, _, name_rva, iat = struct.unpack_from("<IIIII", d, o)
            if not name_rva:
                break
            dll_off = self.rva_to_off(name_rva)
            dll = cstr(d, dll_off) if dll_off is not None else None
            if not dll:
                break
            funcs = []
            thunk_rva = ilt or iat
            t_off = self.rva_to_off(thunk_rva)
            if t_off is not None:
                for j in range(4096):
                    to = t_off + j * thunk_size
                    if to + thunk_size > len(d):
                        break
                    val = u64(d, to) if self.is64 else u32(d, to)
                    if val == 0:
                        break
                    high = (1 << 63) if self.is64 else (1 << 31)
                    if val & high:
                        funcs.append("#%d" % (val & 0xFFFF))
                        continue
                    n_off = self.rva_to_off(val & 0x7FFFFFFF)
                    if n_off is None or n_off + 2 >= len(d):
                        funcs.append("<?>")
                        continue
                    nm = cstr(d, n_off + 2)
                    funcs.append(nm if nm else "<?>")
            out.append({"dll": dll, "funcs": funcs, "iat": iat})
        return out


def analyze(path):
    pe = PE(path)
    if not pe.ok:
        print("[!] %s: %s" % (path, pe.error))
        return False

    print("=" * 74)
    print("PE TRIAGE :: %s" % path)
    print("=" * 74)
    ts = pe.timestamp
    ts_s = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if 0 < ts < 4102444800 else "invalid/zero"
    print("Arch        : %s" % MACHINE.get(pe.machine, "0x%04x" % pe.machine))
    print("Format      : %s" % ("PE32+ (64-bit)" if pe.is64 else "PE32 (32-bit)"))
    print("Timestamp   : %s" % ts_s)
    print("Entry RVA   : 0x%X" % pe.entry_rva)
    print("ImageBase   : 0x%X" % pe.image_base)
    print("Characteristics: 0x%04X%s" % (
        pe.characteristics,
        " [DLL]" if pe.characteristics & 0x2000 else (" [EXE]" if not pe.characteristics & 0x0002 else ""),
    ))

    print("\n-- Sections (%d) --" % len(pe.sections))
    print("  %-10s %10s %10s %10s %8s  %s" % ("name", "VA", "VSize", "RawSize", "Entropy", "Flags"))
    flags = []
    for s in pe.sections:
        raw = pe.data[s["rawptr"]:s["rawptr"] + s["rawsize"]]
        ent = entropy(raw)
        fl = " ".join(v for k, v in SCN_CHARS.items() if s["chars"] & k)
        print("  %-10s 0x%08X 0x%08X 0x%08X %8.3f  %s" % (
            s["name"] or "<noname>", s["va"], s["vsize"], s["rawsize"], ent, fl))
        if (s["chars"] & 0x20000000) and (s["chars"] & 0x80000000):
            flags.append("RWX section: %s" % (s["name"] or "<noname>"))
        if ent > 7.2 and s["rawsize"] >= 512:
            flags.append("high entropy (%.2f) in %s" % (ent, s["name"] or "<noname>"))
        if s["vsize"] >= 0x1000 and s["rawsize"] == 0:
            flags.append("uninitialized/large virtual-only section: %s" % (s["name"] or "<noname>"))
        if s["rawsize"] and s["vsize"] > s["rawsize"] * 5 and s["vsize"] > 0x4000:
            flags.append("VSize/RawSize mismatch in %s (packer/loader hint)" % (s["name"] or "<noname>"))

    print("\n-- Imports (%d DLLs) --" % len(pe.imports))
    hits = []
    total_funcs = 0
    for imp in pe.imports:
        fs = imp["funcs"]
        total_funcs += len(fs)
        mark = [f for f in fs if f in WATCH_APIS]
        hits.extend("%s!%s" % (imp["dll"], f) for f in mark)
        shown = ", ".join(fs[:10]) + (" ...(+%d)" % (len(fs) - 10) if len(fs) > 10 else "")
        print("  %-28s %3d funcs  %s" % (imp["dll"], len(fs), shown))
    print("  total imported functions: %d" % total_funcs)

    # strings of interest
    text = pe.data.decode("latin1", "replace")
    urls = sorted(set(re.findall(r"https?://[\w\-./?%&=#:+~]{4,120}", text)))
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)))
    ips = [i for i in ips if all(0 <= int(p) <= 255 for p in i.split("."))][:12]
    print("\n-- Strings of interest --")
    print("  URLs: %s" % (", ".join(urls[:8]) if urls else "(none)"))
    print("  IPv4: %s" % (", ".join(ips[:8]) if ips else "(none)"))

    print("\n-- Observation points (triage hints, NOT a verdict) --")
    points = flags + hits
    # de-dup hit entries keeping order
    seen = set()
    for p in points:
        if p in seen:
            continue
        seen.add(p)
        print("  * %s" % p)
    if not points:
        print("  (none from static heuristics; manual review still required)")

    print("\n[summary] sections=%d imports=%d funcs=%d findings=%d" % (
        len(pe.sections), len(pe.imports), total_funcs, len(seen)))
    return True


def main(argv=None):
    ap = argparse.ArgumentParser(description="Zero-dependency PE triage tool (defensive/CTF/authorized use only)")
    ap.add_argument("files", nargs="+", help="PE files (.exe/.dll/.sys)")
    args = ap.parse_args(argv)
    ok = 0
    for f in args.files:
        try:
            if analyze(f):
                ok += 1
        except Exception as e:  # noqa: BLE001
            print("[!] %s: parse failed: %r" % (f, e))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
