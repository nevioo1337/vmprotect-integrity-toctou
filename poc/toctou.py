#!/usr/bin/env python3
r"""
toctou.py -- unpack-aware memory patcher (VMProtect integrity TOCTOU primitive)

launch a process, open it (OpenProcess + Read/Write memory),
wait until a packed section is unpacked, wait a tuned delay to land after the
integrity check has read the original bytes but before the patched code runs,
then suspend and patch -- so the check passes yet the patched bytes execute
(time-of-check / time-of-use).

    unpack ──(integrity hash: CHECK)── [ our delay lands here ] ──(USE)──
    patch before CHECK -> detected    patch in the window -> survives

The patch site is a raw RVA (base/ASLR is handled automatically) and the
patch bytes are arbitrary. Nothing here is specific to one target; the
defaults just happen to match the bundled one.

Windows x64 only. See requirements.txt.
"""

import argparse
import ctypes
import os
import sys
import time
import zlib
from ctypes import wintypes

import pefile
import pymem
from colorama import Fore, Style, init as colorama_init

colorama_init()

# --------------------------------------------------------------------- #
#  defaults (match the bundled target; override on the command line)
# --------------------------------------------------------------------- #
DEF_NAME    = "target.vmp.exe"
DEF_SECTION = ".text"
# MSVC /O2 compiles the gate to `test eax,eax; 0F 85 jne grant; jmp deny`.
# Flip the condition byte: 0x85 (JNE) -> 0x84 (JE). With g_patched==0 the ZF
# is set, so JE is taken -> grant() -> ACCESS GRANTED.
DEF_RVA     = 0x1049          # the 0x85 condition byte of the 0F 85 jne
DEF_PATCH   = "84"            # JNE -> JE

# --------------------------------------------------------------------- #
#  logging
# --------------------------------------------------------------------- #
def _log(tag, col, m): print(f"  {col}{tag}{Style.RESET_ALL} {m}")
def info(m): _log("[*]", Fore.CYAN, m)
def good(m): _log("[+]", Fore.GREEN + Style.BRIGHT, m)
def warn(m): _log("[!]", Fore.YELLOW, m)
def fail(m): _log("[-]", Fore.RED + Style.BRIGHT, m)
def step(m): print(f"\n  {Fore.MAGENTA}==>{Style.RESET_ALL} {Style.BRIGHT}{m}{Style.RESET_ALL}")
def hexs(b): return " ".join(f"{x:02x}" for x in b)

# --------------------------------------------------------------------- #
#  process control  (NtSuspendProcess/NtResumeProcess have no pymem/stdlib
#  equivalent; everything else is pymem or stdlib)
# --------------------------------------------------------------------- #
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
winmm = ctypes.WinDLL("winmm", use_last_error=True)
ntdll.NtSuspendProcess.argtypes = [wintypes.HANDLE]
ntdll.NtResumeProcess.argtypes  = [wintypes.HANDLE]

def suspend(h): ntdll.NtSuspendProcess(h)
def resume(h):  ntdll.NtResumeProcess(h)

def fine_timer():
    """1 ms timer resolution (Windows' ~15.6 ms default would blur our sleeps)."""
    winmm.timeBeginPeriod(1)

def prewarm(path):
    """Read the image into the OS file cache so the first launch isn't disk-bound."""
    try:
        with open(path, "rb") as f:
            while f.read(1 << 20):
                pass
    except Exception:
        pass

# --------------------------------------------------------------------- #
#  PE / memory
# --------------------------------------------------------------------- #
def section_info(exe, name):
    """(rva, virtual_size) of a section from the on-disk PE header."""
    pe = pefile.PE(exe, fast_load=True)
    try:
        want = name.encode()
        for s in pe.sections:
            if s.Name.rstrip(b"\x00") == want:
                return s.VirtualAddress, s.Misc_VirtualSize
    finally:
        pe.close()
    raise RuntimeError(f"section {name!r} not found in {exe}")

def crc(pm, addr, size):
    try:
        return zlib.crc32(pm.read_bytes(addr, size))
    except Exception:
        return None

def watch_unpack(pm, addr, size, baseline, timeout, stable_needed=4, poll=0.001):
    """Return once the section's hash has changed off `baseline` (the packed
    snapshot) and then held steady for a few polls -> unpacked, not mid-unpack.
    False on timeout."""
    prev, stable, t = None, 0, time.time()
    while time.time() - t < timeout:
        h = crc(pm, addr, size)
        if h is None:
            time.sleep(poll); continue
        if baseline is None:
            baseline = h
        elif h != baseline:
            stable = stable + 1 if h == prev else 0
            if stable >= stable_needed:
                return True
        prev = h
        time.sleep(poll)
    return False

# --------------------------------------------------------------------- #
#  the patch
# --------------------------------------------------------------------- #
def toctou_patch(args):
    section = args.section
    patch = bytes(int(b, 16) for b in args.patch.split())
    args.spawn = os.path.abspath(args.spawn)      # startfile needs a full path
    sec_rva, sec_size = section_info(args.spawn, section)
    fine_timer()

    step("launch")
    if args.prewarm:
        prewarm(args.spawn); info(f"{'prewarm':<8} image cached")
    os.startfile(args.spawn); info(f"{'spawn':<8} {os.path.basename(args.spawn)}")

    # pymem.Pymem(name) finds the pid by name and opens it; base_address is the
    # main module base. Both may not be ready instantly after launch -> retry.
    pm, base, t = None, 0, time.time()
    while time.time() - t < args.wait and not base:
        try:
            pm = pymem.Pymem(args.name); base = pm.base_address
        except Exception:
            pm = None; time.sleep(0.01)
    if not base:
        fail("process not found / not opened"); return 1
    hproc = pm.process_handle
    good(f"{'opened':<8} pid {pm.process_id}  base 0x{base:x}")
    info(f"{'section':<8} {section} rva 0x{sec_rva:x} vsize 0x{sec_size:x}")
    info(f"{'target':<8} rva 0x{args.rva:x}")

    if args.wait_unpack:
        step("unpack")
        text_addr = base + sec_rva
        suspend(hproc); info("suspend")
        baseline = crc(pm, text_addr, sec_size)          # packed baseline (frozen read)
        info(f"{'snapshot':<8} crc 0x{baseline:08x}" if baseline is not None else f"{'snapshot':<8} (read failed)")
        resume(hproc); info("resume")
        t = time.time()
        if not watch_unpack(pm, text_addr, sec_size, baseline, args.timeout):
            fail("unpack timeout"); return 1
        good(f"{'unpacked':<8} {(time.time()-t)*1000:.0f} ms")
    else:
        info(f"{'unpack':<8} skipped")

    step("window")
    info(f"{'delay':<8} {args.delay*1000:.0f} ms")
    if args.delay > 0:
        time.sleep(args.delay)

    step("patch")
    addr = base + args.rva
    suspend(hproc); info("suspend")
    try:
        before = pm.read_bytes(addr, len(patch))
        pm.write_bytes(addr, patch, len(patch))
        after = pm.read_bytes(addr, len(patch))
        info(f"{'write':<8} rva 0x{args.rva:x}  {hexs(before)} -> {hexs(after)}")
    finally:
        resume(hproc); info("resume")

    if after == patch:
        good(f"{'ok':<8} patched")
        return 0
    fail(f"{'mismatch':<8} read back {hexs(after)}")
    return 1

# --------------------------------------------------------------------- #
#  cli
# --------------------------------------------------------------------- #
def build_parser():
    here = os.path.dirname(os.path.abspath(__file__))
    default_exe = os.path.normpath(os.path.join(here, "..", "target", "bin", DEF_NAME))

    ap = argparse.ArgumentParser(description="unpack-aware TOCTOU memory patcher")
    ap.add_argument("--spawn", default=default_exe, help="exe to ShellExecute, then open")
    ap.add_argument("--name", default=DEF_NAME, help="process name to open")
    ap.add_argument("--section", default=DEF_SECTION, help="section watched for unpack")
    ap.add_argument("--rva", type=lambda x: int(x, 0), default=DEF_RVA,
                    help="RVA to patch (after unpack); base/ASLR handled automatically")
    ap.add_argument("--patch", default=DEF_PATCH, help='bytes to write, e.g. "EB" or "90 90"')
    ap.add_argument("--delay", type=float, default=1.0,
                    help="seconds after unpack before patching (the check->use window; "
                         "tune per build -- bigger packs push it out)")
    ap.add_argument("--no-unpack-wait", dest="wait_unpack", action="store_false",
                    help="patch immediately; target is not packed")
    ap.add_argument("--no-prewarm", dest="prewarm", action="store_false",
                    help="skip reading the image into the OS cache")
    ap.add_argument("--wait", type=float, default=30.0, help="seconds to wait for the process")
    ap.add_argument("--timeout", type=float, default=15.0, help="seconds to wait for unpack")
    return ap

def main():
    return toctou_patch(build_parser().parse_args())

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
