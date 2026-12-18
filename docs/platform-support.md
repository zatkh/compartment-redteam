# Platform Support

## Scope

The framework's Python team runner, Node.js repository-management CLI and public
Python research tools are intended to run on Windows, macOS and Linux. Source
review does not require the target to build or run on your host.

| Component | Windows | macOS | Linux |
|---|---|---|---|
| Python team validate/plan/run/results/compare | Native | Native | Native |
| Node.js repository management and source inventory | Native | Native | Native |
| KB and orchestration research tools | Python, UTF-8 mode | Python, UTF-8 mode | Python, UTF-8 mode |
| Optional pre-commit shell hook | Git for Windows shell | POSIX shell | POSIX shell |
| Target runtime labs | Target-dependent | Target-dependent | Target-dependent |

CI configuration in [.github/workflows/cross-platform.yml](../.github/workflows/cross-platform.yml)
runs framework tests on all three OS families with Python 3.12 and 3.14 and Node.js
22. A separate three-OS job runs KB and research-tool self-tests with PyYAML.
Configured coverage is not proof of a passing run: check the repository's Actions
results for the revision you use. Private-overlay gates and actual model inference
are not exercised by these public CI jobs.

## Prerequisites

Install Git and Python 3.12 or newer on each host. Install Node.js 22+ only for
the JavaScript CLI and its tests. The Python team runner uses only the standard
library; the KB and research tools additionally require PyYAML.

Windows PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m compartment_redteam --help
```

macOS or Linux:

```sh
python3 -m venv .venv
./.venv/bin/python -m compartment_redteam --help
```

Ensure the selected Python is 3.12+; the system Python on macOS or Linux may be
older. Some Linux distributions package venv support separately. Explicit
interpreter paths avoid activation-script and PowerShell execution-policy issues.
In the other documentation, `python` means your selected interpreter; substitute
the full venv executable above when necessary. Run commands from the repository
root. Quote checkout paths containing spaces.

## Models and Target Labs

Install Ollama separately using its native installer for your OS, then ensure
`ollama list` works in a new terminal. Model downloads and hardware requirements
are separate from Python setup. The template's loopback endpoint works with a
local Ollama server on all three host OS families. Hosted HTTPS endpoints are
also supported.

Do not assume every inference backend runs natively everywhere. For example,
vLLM primarily targets Linux; on Windows use a supported Linux/WSL deployment or
another compatible server. The Python runner only requires an accessible
compatible HTTP endpoint. WSL is a separate environment: Python, paths, models
and loopback networking must be configured for where each process runs.

Linux-only sandbox runtimes, KVM, namespaces, seccomp and hardware-specific TEE
labs do not become portable because the review framework is portable. Use the
target's supported disposable host. Never treat a source-review result as evidence
that a target ran on Windows or macOS.

## Files and Hooks

Use `/` separators in JSON source selections on every OS. `--checkout` accepts
native paths. UTF-8 JSON with or without a BOM is accepted by the Python runner,
including UTF-8 output from Windows PowerShell 5.1. UTF-16 JSON is not supported.
Source bytes, including CRLF, are preserved and hashed rather than normalized.
Consequently, a Git checkout with different line-ending settings can produce a
different source packet and must receive its own approval.

Plans contain descriptive absolute checkout paths, but execution reads frozen
excerpts, not the original checkout. A copied, unmodified Python plan can run
under another reports root with the same hash. Model endpoints and key-variable
names remain frozen: inspect whether they are appropriate on the new host.
JavaScript and Python plan formats are not interchangeable.

Symlinks and Windows junctions are rejected for selected source and report paths.
File-symlink tests can skip on Windows without Developer Mode or the necessary
privilege; the separate directory-junction test does not require elevation.
Case-sensitive or Windows-incompatible target filenames remain a property of the
checkout's filesystem and may require a different host/filesystem.

The optional [.githooks/pre-commit](../.githooks/pre-commit) runs under the shell
provided by Git for Windows, or a POSIX shell on macOS/Linux. It is not a
PowerShell script. Enable it with `git config core.hooksPath .githooks`.
`SVKB_PYTHON` can point to an interpreter when `python` is unavailable; the hook
also requires the separately configured private overlay. Public CI never needs
that overlay. Do not copy private term lists into this repository.

For legacy research scripts that use the default text encoding, run Python with
UTF-8 mode (`python -X utf8 ...`) or set `PYTHONUTF8=1`. For redirected console
output, set `PYTHONIOENCODING=utf-8` as well. The matrix sets both explicitly.

## Verification

Using the selected interpreter:

```sh
python -m unittest discover -s test -p "test_python_*.py" -v
node compartment-redteam.mjs validate
npm test
```

The tests use temporary repositories and synthetic loopback HTTP servers; they
do not download models, call paid providers or execute target attack code.
The existing Linux-only scheduled harvest workflows are automation jobs, not
requirements for running the framework locally.