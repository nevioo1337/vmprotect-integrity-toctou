# vmprotect-integrity-toctou -- task runner (https://github.com/casey/just)

set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-Command"]

py := "poc/.venv/Scripts/python.exe"

# list tasks
default:
    @just --list

# create the PoC venv and install deps
setup:
    python -m venv poc/.venv
    {{py}} -m pip install -q --upgrade pip
    {{py}} -m pip install -q -r poc/requirements.txt
    @Write-Host "[just] venv ready" -ForegroundColor Green

# build target/bin/target.exe
build:
    & ./target/build.bat

# run the target with no patcher -- baseline ACCESS DENIED
normal:
    Start-Process "target\bin\target.vmp.exe"

# naive patch, no TOCTOU timing (--delay 0, before the check) -> "File corrupted"
naive:
    {{py}} poc/toctou.py --delay 0

# TOCTOU bypass -> ACCESS GRANTED  (args pass through, e.g. `just run --delay 1.2`)
run *ARGS:
    {{py}} poc/toctou.py {{ARGS}}

# remove venv + build outputs (keeps target.vmp.exe)
clean:
    #!powershell.exe -NoProfile
    Remove-Item -Recurse -Force poc/.venv, target/build -ErrorAction SilentlyContinue
    Remove-Item -Force target/bin/target.exe -ErrorAction SilentlyContinue
    Write-Host "[just] cleaned (kept target.vmp.exe)" -ForegroundColor Green
