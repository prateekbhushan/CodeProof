# CodeProof v1.2.0

![CodeProof CI](https://github.com/prateekbhushan/codeproof/actions/workflows/ci.yml/badge.svg)

CodeProof is an AST-guided neuro-symbolic Automated Program Repair (APR) and vulnerability remediation framework for C and Python. It combines `tree-sitter` / Python `ast` parsing, `networkx` Program Dependence Graph (PDG) backward slicing, constrained patch synthesis, and multi-tier verification (Clang ASan/UBSan, Semgrep/AST taint reachability, Z3 SMT boundary proofs, and compiler syntax gating).

> **Versioning note:** The CodeProof package and VS Code extension are released as **`v1.2.0`**, while the machine-readable JSON audit report format remains backward-compatible at **`CODEPROOF_SCHEMA_VERSION = "1.1.0"`** (no breaking schema changes).

## 4-Stage Pipeline

1. **AST & PDG Slicing (`slicer/`)**: Parses C source with `tree-sitter-c` (with line-based fallback), builds a `networkx` PDG, and extracts backward slices around vulnerable sinks.
2. **Constrained Synthesis (`generator/`, `adapters/`)**: Generates grammar-constrained C patches (with `tree-sitter-c` validation) and Python AST patches (with `ast.parse` validation). Optional quantized `Qwen/Qwen2.5-Coder-7B-Instruct` generation is available behind `CODEPROOF_RUN_LLM=1`.
3. **Multi-Tier Verification (`verifier/`)**:
   - **Dynamic Sanitizer (`c_sanitizer.py`)**: Compiles and runs `-fsanitize=address,undefined` via Docker (`clang:latest`) or host `clang`/`gcc`, or runs bounded simulation (`ASan: SIMULATED`) when `--skip-dynamic` / `--mock` is set or no compiler/entry point is available.
   - **Static Taint Tracer (`taint_tracer.py`)**: Confirms unguarded sink reachability is eliminated via Semgrep (when responsive) and the single-pass AST scanner.
   - **Symbolic Prover (`smt_prover.py`)**: Translates buffer guards, bounded calls, and allocation arithmetic into `z3-solver` constraints to reject off-by-one and integer-overflow bugs.
   - **Compiler Syntax Gate (`--compile-check`)**: Runs `clang`/`gcc -fsyntax-only -Wall -Wextra` to block new errors/warnings (gracefully reporting `UNAVAILABLE` when no compiler is installed).
4. **Unified Diff Preview, Audit Reports & Apply Gate (`engine.py`, `cli/main.py`, `cli/wizard.py`)**: Writes unified diffs (`patch.diff` by default), optional repaired copies (`--save-fixed` / `--repaired-out`), structured Markdown (`--report-md`) and JSON (`--json`, schema `v1.1.0`) audit reports, optional VS Code diff preview (`--preview-diff`), and explicit overwrite confirmation (`-y` to auto-approve, `--no-prompt` for IDE/CI non-destructive runs).

## Installation

```bash
pip install -e .
```

If `setuptools` is already installed in your virtual environment and you want to skip build isolation:

```bash
pip install -e . --no-build-isolation
```

Optional extras:
- `pip install -e ".[dev]"` for `pytest`
- `pip install -e ".[llm]"` for local quantized LLM generation (`torch`, `transformers`, `bitsandbytes`)

## CLI Usage

```bash
# Full-file scan, save repaired_<file>, and open VS Code diff before [y/N] prompt
codeproof -f path/to/target.c --save-fixed --preview-diff

# Non-destructive IDE/CI scan (never prompts or overwrites) with JSON & Markdown reports
codeproof -f path/to/target.c --no-prompt --json audit.json --report-md audit.md --skip-dynamic

# Resolve local quoted #include "..." headers via repeatable -I / --include-dir with compiler gate
codeproof -f path/to/target.c -I path/to/include --compile-check --json audit.json --skip-dynamic

# Batch non-destructive directory scan (skips .git, build, dist, .venv, __pycache__)
codeproof --dir path/to/repo --out-dir path/to/repaired_repo -I path/to/include --lang auto --compile-check --json batch.json --report-md batch.md --skip-dynamic

# Run Python security adapter explicitly or via .py extension
codeproof -f path/to/app.py --lang python --save-fixed --no-prompt --skip-dynamic

# Single-sink mode at a specific 1-indexed line
codeproof -f path/to/target.c -s 8 -c CWE-120 -o patch.diff
```

### Interactive CLI Wizard (`codeproof fix`)

Launch the guided non-destructive wizard for a single `.c`/`.py` file or a directory:

```bash
codeproof fix path/to/target_or_dir
```

> **Note:** Root flags (such as `--skip-dynamic` or `--json`) cannot precede the `fix` subcommand.

- Prompts for language (`C` / `Python`, auto-detected from target) and target standard/version:
  - **C standards:** `c89`, `c99`, `c11`, `c17` (default), `c23` — passed as `-std=<ver>` via `extra_flags` when `--compile-check` runs.
  - **Python versions:** `3.11`, `3.12`, `3.13`, `3.14`, `3.15` — passed as `target_py_version` for `ast.parse(..., feature_version=...)` compatibility checks (falls back gracefully when the target exceeds the runtime interpreter).
- Displays a summary table and requires an explicit confirmation gate (`confirm`/`y`) before staging repairs in a temporary directory.
- After showing the diff preview / summary, prompts: `[1] Apply in place / [2] Save repaired copy / [3] Discard` (default).

### External Real-World C Validation

Run non-destructive batch scanning with the real compiler gate (`clang`/`gcc -fsyntax-only -Wall -Wextra`) against any external C codebase:

```bash
python benchmarks/run_external_c_check.py --dir path/to/external_c -I path/to/include --out-dir path/to/out --json external_report.json
```

## Supported Vulnerability Classes

### C Engine (Primary)
- **CWE-120 / SEI CERT C (`STR31-C`, `ARR38-C`)**: `strcpy`, `strcat`, unbounded `strncat`, `sprintf`, `vsprintf`, `gets`, `memcpy`, `memmove`, overbound `snprintf` (Module 8B), and unbounded `%s` in `scanf` / `sscanf` / `fscanf` (including multi-line calls), while leaving safe bounded calls untouched.
- **Capacity Resolution & Call-Graph Propagation**: Resolves numeric/parenthesized `#define` constants, file-scope globals, same-file and nested `struct` fields (`.` and `->`), pointer casts, comma-separated multi-declarations (Module 8B), 2D `char` array row slices (`grid[i]`), `malloc` / `calloc` / `realloc` heap allocations, intraprocedural pointer aliasing, local quoted `.h` header context (`-I` / `--include-dir`), and same-file interprocedural call-graph parameter propagation (taking the conservative `min_cap` across resolved callers and skipping mixed/unbounded callers).
- **CWE-170 / SEI CERT `STR32-C`**: Detects `strncpy` missing explicit null-termination, clamps `n >= cap` to `cap - 1`, and appends `dst[<bound> - 1] = '\0';`.
- **CWE-134 / SEI CERT `FIO30-C`**: Rewrites non-literal `printf(arg)` and `fprintf(stream, arg)` calls to `"%s"` format strings.
- **CWE-190**: Integer overflow detection and guarded checks for `malloc` / `calloc` size arithmetic, verified with Z3.
- **CWE-415 (Double-Free)**: Guards unguarded duplicate `free(ptr);` calls with `if (ptr != NULL) { free(ptr); ptr = NULL; }`.
- **CWE-416 (Use-After-Free)**: Detects and guards pointer dereferences following `free()` without a `NULL` reset.
- **CWE-401 (`realloc` Self-Assignment Leak)**: Rewrites `ptr = realloc(ptr, new_size);` using a line-unique `void *tmp_realloc_<line>` pointer with a `NULL` check preserving `ptr` on failure.
- **C89/C99 → C17/C23 Modernization & Header Injection**: Modernizes K&R function definitions and `void main(...)` signatures and injects missing standard headers (`<stdio.h>`, `<stdlib.h>`, `<string.h>`, `<stdint.h>`) only when repairs are applied.

### Python Security Adapter (`--lang auto|c|python`)
- **CWE-95**: Rewrites single-argument `eval()` to `ast.literal_eval()` (adding `import ast`); flags `exec()` and ambiguous calls as `SKIPPED`.
- **CWE-78**: Rewrites safe literal `subprocess` calls with `shell=True` into `shlex.split` argument lists with `shell=False`; flags dynamic commands and shell metacharacters as `SKIPPED`.
- **CWE-502**: Rewrites `yaml.load()` (without `SafeLoader` / `CSafeLoader`) and `yaml.unsafe_load()` to `yaml.safe_load()`; flags `pickle.load()` / `pickle.loads()` as `SKIPPED`.
- **CWE-89**: Parameterizes SQL f-string, `%`, and `.format()` queries in `execute` / `executemany` calls (skips unsafe identifier slots / dynamic expressions).
- **CWE-22**: Adds path traversal containment guards for file sinks where applicable.
- **CWE-798**: Detects hardcoded credential assignments (ignoring placeholders and non-credential metadata suffixes).
- Validates AST compatibility against `target_py_version` using `ast.parse(..., feature_version=...)` when supported by the runtime interpreter.

## VS Code Extension (`vscode-extension/`)

Native VS Code diagnostics, hover proofs, and side-by-side diff Quick Fixes for C and Python using `--json` (schema `v1.1.0`) and `--no-prompt`:

```bash
cd vscode-extension
npm install
npm run compile
# Optional VSIX packaging:
npx @vscode/vsce package --allow-missing-repository
```

- **Settings (`codeproof.*`):** `executablePath` (auto-detects workspace `.venv` or `PATH`), `includeDirs` (extra `-I` paths), `compileCheck` (`true`; gracefully handles `UNAVAILABLE` when no compiler is installed), `scanOnSave` (`true`).
- **Commands:** `codeproof.scanFile` (`Scan Current File`), `codeproof.scanWorkspace` (`Scan Workspace`), `codeproof.applyFix` (`Apply Patch Preview`).
- See [vscode-extension/README.md](vscode-extension/README.md) for details. Legacy `.vscode/` tasks and `codeproof-runner` stub remain available for quick task execution.

## Verified Test & Benchmark Results (`v1.2.0`)

Measured on Windows with `.venv` (Python 3.14.4):

```powershell
.\.venv\Scripts\pytest.exe -v
.\.venv\Scripts\python.exe benchmarks/run_c_benchmark.py
.\.venv\Scripts\python.exe benchmarks/run_python_benchmark.py
```

- **Full test suite (`pytest -v`):** **73 passed in 20.84s** (C engine, Module 8B regressions, Python adapter, and interactive wizard tests).
- **C Suite 1 — 38-Case C89–C23 & SEI CERT C Accuracy Benchmark:**
  - `TP=26`, `TN=12`, `FP=0`, `FN=0` | Precision **`100.00%`**, Recall **`100.00%`**, Accuracy **`100.00%`** | Mean latency **`13.93 ms`** | Tree-sitter syntax errors **`0`**.
- **C Suite 2 — 5,200-Line 2006-Era Legacy C Stress Test:**
  - **`5,514`** lines | **`108/108`** detected sinks repaired (`VERIFIED`), **`0`** skipped, **`0`** remaining | Syntax valid **`True`** | Safe control functions untouched **`True`** | Elapsed **`51.81 s`** (**`106.4 lines/sec`**).
- **Python Security Benchmark (`run_python_benchmark.py`):**
  - **`26`** total cases (`TP=16`, `TN=10`, `FP=0`, `FN=0`; **`11`** repaired / **`5`** expected-skipped) | Precision **`100.00%`**, Recall **`100.00%`**, Accuracy **`100.00%`** | Mean latency **`28.47 ms`** | AST syntax errors **`0`**.

## Known Scope / Roadmap (`v1.3.0`)

Intentionally deferred beyond `v1.2.0`:
- Evaluation against large external corpora (e.g., NIST SARD Juliet C/C++ subsets, DiverseVul).
- Live LLM-guided multi-turn synthesis loop for unpatchable/complex semantic sinks.
- Automatic 32-bit signed `int * int` pre-promotion casts in `CWE-190` `malloc` arguments, nullifying `free(p)` across complex `CWE-416` control-flow paths, and broader early-return `CWE-401` leak remediation.
