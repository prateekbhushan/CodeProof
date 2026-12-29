# Real-World Messy C Hardening Corpus (Module 8B)

Compact adversarial C corpus (2 chained headers + 12 `.c` files) covering real-world patterns synthetic benchmarks miss. Originals are never modified; run via `benchmarks/run_external_c_check.py`.

| File | Category | Expected Behavior |
| :--- | :--- | :--- |
| `include/base_limits.h`, `include/app_types.h` | Chained headers + macro arithmetic | `NAME_LEN=36`, `LABEL_LEN=18`, `TAG_LEN=32` |
| `01_nested_structs_headers.c` | Nested `typedef struct` & array-of-struct members | `update_ctx_name` (cap 36) & `update_table_label` (cap 18) detected & repaired; `update_ctx_tag_safe` untouched |
| `02_ifdef_guarded_blocks.c` | `#ifdef` / `#ifndef` wrapping decls & sinks | Both sinks detected; repaired safely or skipped cleanly without corrupting preprocessor blocks |
| `03_pointer_alias_and_offset.c` | Pointer aliasing & offset writes | `alias_copy` (cap 32) & `chained_alias_copy` (cap 20) repaired; offset writes (`buf + off`, `buf + 4`) must NEVER emit wrong full-buffer capacity |
| `04_sizeof_ptr_trap.c` | `sizeof(ptr)` trap & interproc caller bound | `copy_unknown_ptr` & `copy_runtime_heap` stay `SKIPPED` (never emit `sizeof(dst)` or guessed cap); `copy_via_callers` repaired with `min_cap=16` |
| `05_const_casts_multidecl_kr.c` | `const`, `(char *)` casts, multi-decl, K&R | `a[16]`, `b[32]`, `alias -> out[24]`, `legacy_kr_helper` K&R header + `local[20]` handled cleanly without broken casts/syntax |
| `06_strncpy_cwe170.c` | `strncpy` missing NUL (`CWE-170`) | Two missing-NUL calls detected & repaired; `safe_terminated_strncpy` untouched |
| `07_sprintf_snprintf_cwe134.c` | `sprintf`, `snprintf`, `printf`, `fprintf` | `sprintf` -> `snprintf(32)`, `printf`/`fprintf` -> `"%s"`, `safe_snprintf_literal` untouched; `unsafe_snprintf_too_large` flagged if detected (document current behavior) |
| `08_int_overflow_cwe190.c` | `malloc(n * sz)` overflow (`CWE-190`) | Two unguarded `malloc` calls repaired with overflow guards; `alloc_safe_guarded` untouched |
| `09_double_free_uaf_cwe415_416.c` | Branch double-free (`CWE-415`) & UAF (`CWE-416`) | `branch_double_free` & `uaf_read_after_free` repaired; `safe_exclusive_free` untouched |
| `10_early_return_and_realloc_cwe401.c` | `realloc` self-assign & early-return leak (`CWE-401`) | `realloc_self_assign_leak` repaired; `early_return_leak` documented if unsupported |
| `11_decoys_and_safe_controls.c` | Negative / decoy controls | 0 findings, file untouched (comments, string literals, lookalike names, guarded copies) |
| `12_legacy_warning_tolerance.c` | Legacy warning tolerance | `strcpy(out, src)` repaired with cap 24; `--compile-check` delta reports `COMPILE_PASSED` when compiler exists, `UNAVAILABLE` otherwise |
