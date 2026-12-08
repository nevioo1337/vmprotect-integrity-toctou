# vmprotect-integrity-toctou

> A reproducible time-of-check / time-of-use
> ([TOCTOU](https://cwe.mitre.org/data/definitions/367.html)) study of a software integrity
> check, with VMProtect's *Memory Protection* as the concrete case.

A runtime integrity check hashes a region of code and refuses to run if the bytes were
modified. The check and the use are not atomic: there is a window between *"the integrity
check has already read the original bytes"* and *"the protected code actually runs"*. A
change applied inside that window is read as original by the check, while the modified
instruction is what executes.

**Platform:** Windows x64 · **Target:** C++ (MSVC) · **Tool:** Python 3 · **Tested on:** VMProtect 3.8.1

---

## What it looks like

The same binary and the same one-byte change. The only variable is *when* it is applied.

| Normal run (check holds) | Applied inside the window |
|---|---|
| ![normal run: ACCESS DENIED](docs/img/target-denied.png) | ![inside the window: ACCESS GRANTED](docs/img/target-granted.png) |

The gate's conditional jump (`0F 85 JNE`) becomes `0F 84 JE`. On the left the integrity check
is intact, so the original branch is taken (`ACCESS DENIED`). On the right the change was
applied after the check had already read the original bytes, so the check still passed, but
the CPU executed the `JE` (`ACCESS GRANTED`).

---

## Why the window exists

A protected program does not run its real code immediately. VMProtect first unpacks the
section, then its Memory Protection hashes it and compares against the expected value, and
only then does control reach the original code. The integrity check is a single read at one
point in time, not a continuous guard:

```mermaid
flowchart LR
    A[process starts] --> B[VMProtect unpacks .text]
    B --> C{{Memory Protection<br/>CRC reads bytes}}
    C --> W["⟵ the window ⟶"]:::win
    W --> D[gate code executes<br/>time-of-use]
    classDef win fill:#7a2230,stroke:#cd3131,color:#fff;
```

- A change applied **before** `C` is seen by the CRC → the check fails.
- A change applied in **`W`** (after `C`, before `D`) is invisible to the CRC, yet present
  when the gate runs.

The tool never touches the integrity routine. It waits until the section has finished
unpacking, waits a tuned `--delay` so the CRC has already run, then applies the change just
before the gate executes.

```mermaid
sequenceDiagram
    participant P as toctou.py
    participant T as target.vmp.exe
    P->>T: launch target
    activate T
    T->>T: unpack .text
    T->>T: Memory Protection CRC (reads original bytes)
    Note over P,T: wait --delay → land inside the window
    P->>T: NtSuspendProcess
    P->>T: WriteProcessMemory @ rva 0x1049 (85 → 84)
    P->>T: NtResumeProcess
    T->>T: gate runs on the modified byte → GRANTED
    deactivate T
```

---

## The three runs

Three commands, differing only in timing:

```mermaid
flowchart TD
    S([same one-byte change: 85 → 84]) --> Q{when is it applied?}
    Q -->|never · just normal| N[CRC intact<br/>original branch] --> ND[ACCESS DENIED]:::deny
    Q -->|before the check · just naive| E[CRC reads modified bytes] --> EC["File corrupted! (tamper response)"]:::corrupt
    Q -->|inside the window · just run| I[CRC already read originals] --> IG[ACCESS GRANTED]:::grant
    classDef deny fill:#3a2a2a,stroke:#f14c4c,color:#fff;
    classDef corrupt fill:#4a3a1a,stroke:#e5b84b,color:#fff;
    classDef grant fill:#1f3a2a,stroke:#3fd68f,color:#fff;
```

| Command | When the change is applied | Outcome |
|---|---|---|
| `just normal` | never (baseline) | `ACCESS DENIED` |
| `just naive` | before the check (`--delay 0`) | `File corrupted!` (tamper response fires) |
| `just run` | inside the window (`--delay 1.0`) | `ACCESS GRANTED` |

### `just run`: inside the window

The patcher launches the target, waits for `.text` to finish unpacking (detected
reference-free: it hashes the section and waits for it to change off the packed snapshot and
then stabilize), waits the delay, then suspends/writes/resumes:

![toctou.py running with --delay 1.0, writing 85 -> 84](docs/img/patcher-success.png)

### `just naive`: too early

Same tool, same patch, only `--delay 0`, so the write lands the instant `.text` unpacks,
before the CRC reads it. The patcher log is the same as the run above apart from the delay,
so there is nothing new to show there. The difference is in the target: Memory Protection
sees the modified bytes and trips its tamper response. Instead of console output, VMProtect
shows a modal dialog and the protected code never runs:

![VMProtect tamper dialog: File corrupted!](docs/img/vmp-file-corrupted.png)

The dialog text is VMProtect's built-in `File corrupted!` message (the same one listed under
*Messages* in the project settings above).

---

## Quickstart

Requires [`just`](https://github.com/casey/just), Python 3, and (to rebuild the target)
CMake + a compiler. The packed target is committed, so the three demo runs work on a fresh
clone without any build step.

```powershell
just setup     # create poc/.venv and install the Python deps

just normal    # baseline            -> ACCESS DENIED
just naive     # applied before check -> File corrupted!
just run       # applied in the window -> ACCESS GRANTED
```

`just run` passes extra args through, e.g. `just run --delay 1.2`. The delay is a fixed wait
in real seconds, so the right value depends on both the build and the machine: a larger pack
pushes the window out, and a slower or more heavily loaded CPU and disk shift it too. It even
varies run to run on the same machine, so re-tune if the default misses.

Running the Python tool directly instead of through `just`:

```powershell
py -m venv poc\.venv
poc\.venv\Scripts\python -m pip install -r poc\requirements.txt

# bundled target (defaults match it)
poc\.venv\Scripts\python poc\toctou.py
```

---

## Repository layout

```
vmprotect-integrity-toctou/
├─ justfile                 task runner (setup / build / normal / naive / run / clean)
├─ poc/
│  ├─ toctou.py             the memory-patcher
│  └─ requirements.txt      pymem, pefile, colorama
├─ target/
│  ├─ src/main.cpp          the target: one self-locating license gate
│  ├─ CMakeLists.txt        Release, static CRT, no debug info, /Brepro
│  ├─ CMakePresets.json     Ninja preset
│  ├─ build.bat             builds via CMake; bootstraps MSVC (vcvars) if needed
│  └─ bin/
│     ├─ target.exe         unpacked build output
│     └─ target.vmp.exe     packed target (committed so the demos run out of the box)
└─ docs/img/                screenshots used by this README
```

---

## The target

`target/src/main.cpp` is a minimal but realistic stand-in for a licensed program:

- Built with MSVC (Release, static CRT, no debug info, deterministic `/Brepro`), so the
  packed binary looks like a real shipped executable (VMProtect lists only the entry point).
- Contains exactly one gate (`integrity_check`). The two outcomes are separate non-inline
  functions on purpose: that keeps a genuine conditional jump in the code under `/O2` (fold
  both branches into `setcc`/`cmov` and there would be no jump to study).
- The gate flag is `volatile` so the compiler can't optimize the check away.
- It is self-locating: on launch it prints its own module base, the gate's RVA and absolute
  address, and a hexdump of the check bytes with the conditional jump highlighted, so you can
  see what is being changed and where.

### Reproducing the protected binary

Packed with VMProtect 3.8.1 (Windows x64). Build `target/bin/target.exe` with `just build`,
open it in VMProtect, and apply the settings below.

**Only the entry point is protected, on purpose.** The license gate (`integrity_check`) is
left as plain native code; the single protected item is the EntryPoint (Ultra = Mutation +
Virtualization). Two reasons:

1. It gives the PoC something to patch. A fully virtualized gate has no machine instruction
   to change, so there would be nothing to demonstrate. Leaving the gate native is what makes
   the integrity check the thing under study.
2. It mirrors what is common in the wild. Many packed binaries are only partially protected:
   the hot or entry code is virtualized, but ordinary logic is left native. In that state the
   Memory Protection CRC is often the only thing standing between patching that native code
   and a working change, however many bytes the change takes.

| Entry-point protection | File / project settings |
|---|---|
| ![VMProtect entry-point protection: Ultra, EntryPoint only](docs/img/vmp-entrypoint-protection.png) | ![VMProtect project settings: Memory Protection on, pack output, messages](docs/img/vmp-project-settings.png) |

The settings that matter for this PoC:

- **Protection:** Compilation Type = Ultra (Mutation + Virtualization), Complexity 100%, a
  single protected Function = EntryPoint; nothing else is virtualized.
- **File → Memory Protection: ON.** This is the integrity check being studied. It is a
  file-wide option, so virtualizing the entry point alone does not create it.
- **File → Pack the Output File: ON** (plus Import/Resource Protection ON).
- The `File corrupted!` text seen in the naive run is VMProtect's own built-in tamper message
  (defined under *Messages*), shown as a modal dialog.

---

## The tool

`poc/toctou.py` is deliberately generic: nothing in it is specific to the bundled target, and
the defaults just happen to match it. Everything is a parameter:

```powershell
# change a condition byte at an RVA you found, 0.4s after .text unpacks
toctou.py --spawn foo.exe --name foo.exe --rva 0x1049 --patch 84 --delay 0.4

# write two bytes instead
toctou.py --spawn foo.exe --name foo.exe --rva 0x4010 --patch "90 90"

# non-packed target: skip the unpack wait
toctou.py --spawn foo.exe --no-unpack-wait --rva 0x4010 --patch EB
```

Key flags: `--rva`, `--patch`, `--delay`, `--section` (default `.text`),
`--no-unpack-wait`, `--no-prewarm`. See `--help` for the rest.

**How it interacts with the process.** It launches the target with `os.startfile` (which
calls `ShellExecute`), then uses only `OpenProcess` + `ReadProcessMemory` /
`WriteProcessMemory` and `NtSuspendProcess` / `NtResumeProcess`, with no debugger APIs.

---

## Scope & threat model

This defeats the integrity layer over native code, and no more. The boundaries:

- The gate is native by design; only the entry point is virtualized. That reflects both the
  demonstration need (a virtualized gate has no byte to patch) and a realistic, common state:
  binaries that are only partially protected, where the Memory Protection CRC is the sole
  obstacle to a patch.
- An integrity check over native code is a check at one point in time, not a guarantee across
  the use. That is inherent to any check-then-run verification; it is not specific to this
  version.
- **Open question (untested here):** whether VMProtect also performs a runtime integrity
  check around genuinely virtualized functions on every execution. This PoC does not probe
  that; it targets the Memory-Protection CRC over native code only. The stronger per-function
  virtualization case is out of scope. If the gate itself were virtualized, this technique
  would not apply as-is.
- It assumes a local operator with full process access (`WriteProcessMemory`,
  `NtSuspendProcess`). That is the standard assumption for this class of protection: a runtime
  self-check is expected to be defeatable by someone who already controls the process. It is
  not a remote or privilege-escalation vulnerability.
- Tested against VMProtect 3.8.1 with the settings above. Behavior may differ on other
  versions or configurations.
- The value is pedagogical: an observable reproduction of the check/use gap, with the target
  narrating what happens at each step.

---

## References

- [CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition](https://cwe.mitre.org/data/definitions/367.html)

---

## License

Released under the [MIT License](LICENSE).
For educational and authorized security-research use only.
