# CodeProof

![CodeProof CI](https://github.com/prateekbhushan/codeproof/actions/workflows/ci.yml/badge.svg)

CodeProof is an AST-guided neuro-symbolic Automated Program Repair (APR) and vulnerability remediation CLI framework. It combines `tree-sitter` AST parsing, `networkx` Program Dependence Graph (PDG) backward slicing, constrained patch synthesis, and multi-tier verification (Clang ASan/UBSan, Semgrep/AST taint reachability, and Z3 SMT boundary proofs).

## 4-Stage Pipeline

1. **AST & PDG Slicing (`slicer/`)**: Parses C source with `tree-sitter-c` (with line-based fallback), builds a `networkx` Program Dependence Graph, and extracts backward slices around vulnerable sinks.
2. **Constrained Synthesis (`generator/`)**: Generates grammar-constrained patches using AST context and buffer-capacity resolution, validated with `tree-sitter-c` syntax checks. Optionally supports quantized `Qwen/Qwen2.5-Coder-7B-Instruct` generation when `CODEPROOF_RUN_LLM=1`.
3. **Multi-Tier Verification (`verifier/`)**:
   - **Dynamic Sanitizer (`c_sanitizer.py`)**: Compiles and runs `-fsanitize=address,undefined` via Docker (`clang:latest`) or host `clang`/`gcc`, or runs bounded simulation (`ASan: SIMULATED`) when `--skip-dynamic` / `--mock` is set or no compiler/entry point is available.
   - **Static Taint Tracer (`taint_tracer.py`)**: Confirms unguarded sink reachability is eliminated using Semgrep (when responsive) and the single-pass AST scanner.
   - **Symbolic Prover (`smt_prover.py`)**: Translates buffer guards, bounded calls, and allocation arithmetic into `z3-solver` constraints to prove bounds safety and reject off-by-one or integer-overflow bugs.
4. **Unified Diff Preview, Audit Report & Overwrite Gate (`engine.py`, `cli/main.py`)**: Writes a unified diff (`patch.diff` by default), optionally writes a repaired copy (`--save-fixed` / `--repaired-out`), optionally exports a structured Markdown security & modernization audit report (`--report-md`), optionally opens a side-by-side VS Code diff (`--preview-diff`), and prompts `[y/N]` before overwriting the original source file (or auto-approves with `-y` / `--yes`).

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

# Skip Clang/Docker ASan execution (reports ASan: SIMULATED in summary tables)
codeproof -f path/to/target.c --save-fixed --skip-dynamic

# Non-interactive mode (auto-approve overwriting the target file) and export Markdown audit report
codeproof -f path/to/target.c --save-fixed --skip-dynamic --report-md audit.md -y

# Resolve local quoted #include "..." headers via repeatable -I / --include-dir, verify with real compiler gate, and export JSON
codeproof -f path/to/target.c -I path/to/include --compile-check --json audit.json --skip-dynamic

# Batch non-destructive directory scan (skips .git, build, dist, .venv, __pycache__)
codeproof --dir path/to/repo --out-dir path/to/repaired_repo -I path/to/include --compile-check --json batch.json --report-md batch.md --skip-dynamic

# Single-sink mode at a specific 1-indexed line
codeproof -f path/to/target.c -s 8 -c CWE-120 -o patch.diff

# Run experimental Python adapter explicitly or by .py extension
codeproof -f path/to/app.py --lang python --save-fixed --skip-dynamic
```

### External Real-World C Validation

Run non-destructive batch scanning with the real compiler gate (`clang`/`gcc -fsyntax-only -Wall -Wextra`) against any external open-source C codebase or downloaded NIST SARD Juliet C/C++ subset:

```bash
python benchmarks/run_external_c_check.py --dir path/to/external_c -I path/to/include --out-dir path/to/out --json external_report.json
```

## Supported Vulnerability Classes

### C (Primary)
- **CWE-120 / SEI CERT C (`STR31-C`, `ARR38-C`)**: `strcpy`, `strcat`, unbounded `strncat`, `sprintf`, `vsprintf`, `gets`, `memcpy`, `memmove`, and unbounded `%s` in `scanf` / `sscanf` / `fscanf` (including multi-line calls), while leaving bounded `snprintf`, `cap - strlen(dst) - 1` `strncat`, and `len <= cap` guarded `memcpy`/`memmove` untouched.
- **Macro, Global, Struct, 2D Array & Call-Graph Capacity Resolution**: Resolves numeric/parenthesized `#define` constants, file-scope global fixed arrays, same-file `struct` fields (`.` and `->`), 2D `char` array row slices (`grid[i]`), `malloc` / `calloc` / `realloc` heap allocations, intraprocedural pointer aliasing chains, and same-file interprocedural call-graph parameter propagation (taking the conservative `min_cap` across all resolved callers and skipping mixed/unbounded callers).
- **CWE-170 / SEI CERT `STR32-C` (`strncpy` Null-Termination)**: Detects `strncpy(dst, src, n)` missing explicit null-termination, clamps `n >= cap` to `cap - 1`, and appends `dst[<bound> - 1] = '\0';`, verified in Z3.
- **CWE-134 / SEI CERT `FIO30-C` (Format Strings)**: Rewrites non-literal `printf(arg)` and `fprintf(stream, arg)` calls to `"%s"` format strings.
- **CWE-190 (Integer Overflow)**: Multiplication and addition overflow in `malloc` and `calloc` size expressions, verified with Z3.
- **CWE-415 (Double-Free)**: Detects unguarded duplicate `free(ptr);` calls without intervening reassignment or `NULL` reset and rewrites them to `if (ptr != NULL) { free(ptr); ptr = NULL; }`.
- **CWE-416 (Use-After-Free)**: Pointer dereferences following `free()` without a `NULL` reset or guard.
- **CWE-401 (`realloc` Self-Assignment Memory Leak)**: Detects `ptr = realloc(ptr, new_size);` and rewrites it to use a line-unique `void *tmp_realloc_<line>` temporary pointer with a `NULL` check preserving `ptr` on failure.
- **C89/C99 -> C17/C23 Modernization & Header Injection**: Modernizes K&R function definitions and `void main(...)` signatures to typed C17/C23 prototypes, and injects missing standard headers (`<stdio.h>`, `<stdlib.h>`, `<string.h>`, `<stdint.h>`) only when repairs are applied.

### Python (Experimental Adapter)
- **CWE-78**: Detects `subprocess.run` / `Popen` / `call` / `check_call` / `check_output` with `shell=True`. Rewrites safe literal string commands (without shell metacharacters `|`, `;`, `&`, `>`, `<`, `$`, `` ` ``) into `shlex.split` argument lists with `shell=False` and validates with `ast.parse`; dynamic commands or commands with metacharacters are flagged and marked `SKIPPED`.
- **CWE-95**: Rewrites single-argument `eval()` calls to `ast.literal_eval()` (adding `import ast` when needed); flags `exec()` and ambiguous calls without unsafe auto-rewrites.
- **CWE-502**: Rewrites `yaml.load()` (without `SafeLoader` / `CSafeLoader`) and `yaml.unsafe_load()` to `yaml.safe_load()`. Also detects `pickle.loads()` and `pickle.load()` and marks them `SKIPPED` (requires format/schema migration such as `json`, not an automatic drop-in swap).

## VS Code Integration (`.vscode/`)

- **Tasks (`.vscode/tasks.json`)**:
  - `CodeProof: Run on Active File (Interactive)`: runs `.venv\Scripts\python.exe -m cli.main -f ${file} --save-fixed --skip-dynamic`.
  - `CodeProof: Run on Active File (Auto-Approve -y)`: adds `-y` for non-interactive overwrite.
- **Local Extension (`.vscode/extensions/codeproof-runner/`)**:
  - Registers `CodeProof: Run on Active File` (`codeproof.runActiveFile`, exposed in the editor title bar) and `CodeProof: Run on Active File (Auto-Approve -y)` (`codeproof.runActiveFileAutoApprove`).

## Running Tests & Benchmarks

Runs the 38-case accuracy benchmark suite (`Suite 1`) and the 5,200+ line 2006-era legacy C stress test (`Suite 2`):

```bash
pytest -v tests/test_apr.py
python benchmarks/run_c_benchmark.py
```

On Windows with the repository virtual environment:

```powershell
.\.venv\Scripts\pytest.exe -v tests/test_apr.py
.\.venv\Scripts\python.exe benchmarks/run_c_benchmark.py
```

## Current Scope & Future Work

- **Interprocedural Analysis**: Same-file call-graph resolution covers direct local arrays, `#define` macros, globals, and `struct` fields passed to pointer parameters; cross-translation-unit propagation, mixed/unbounded callers, and pointer-arithmetic offsets (e.g., `buf + 4`) are safely skipped rather than patched with guessed bounds.
- **General Logic Bugs**: Patch synthesis and Z3 proofs target memory safety, integer allocation bounds, UAF guards, and specific Python AST sinks rather than arbitrary semantic bugs.
- **Dynamic Sanitizer Execution**: Full live ASan/UBSan execution requires Docker (`clang:latest`) or host `clang`/`gcc` and a `main()` entry point; `--skip-dynamic`, `--mock`, and compilation-only targets report `ASan: SIMULATED` in verification output.
