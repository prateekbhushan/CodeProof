import os
import sys
import time
import tempfile
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

# Ensure repository root is importable when invoked as `python benchmarks/run_c_benchmark.py`
_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import tree_sitter
import tree_sitter_c
from rich.console import Console
from rich.table import Table

from engine import run_multi_sink_apr_engine
from verifier.taint_tracer import scan_vulnerabilities

_TS_C_PARSER = tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()))


def _tree_has_syntax_errors(code: str) -> bool:
    """Returns True if tree-sitter-c reports has_error or any ERROR/MISSING node."""
    tree = _TS_C_PARSER.parse(code.encode("utf-8", errors="replace"))
    root = tree.root_node
    if root.has_error:
        return True
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "ERROR" or node.is_missing:
            return True
        stack.extend(node.children)
    return False


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    category: str
    expect_repair: bool
    code: str
    expected_substrings: Tuple[str, ...] = ()
    allow_skipped: bool = False


def build_benchmark_cases() -> List[BenchmarkCase]:
    """Builds the 38-case C89-C23, SEI CERT C, and v1.0.0 accuracy benchmark suite (26 vuln/legacy + 12 safe)."""
    return [
        # --- 20 Vulnerable / Legacy Cases ---
        BenchmarkCase(
            case_id="cwe120_strcpy",
            category="CWE-120",
            expect_repair=True,
            code="#include <stdio.h>\n#include <string.h>\nvoid f(const char *s) {\n    char buf[16];\n    strcpy(buf, s);\n}\n",
            expected_substrings=("if (strlen(s) < 16)",),
        ),
        BenchmarkCase(
            case_id="cwe120_sprintf",
            category="CWE-120",
            expect_repair=True,
            code='#include <stdio.h>\nvoid f(const char *user) {\n    char buf[64];\n    sprintf(buf, "User: %s", user);\n}\n',
            expected_substrings=('snprintf(buf, 64, "User: %s", user);',),
        ),
        BenchmarkCase(
            case_id="cwe120_gets",
            category="CWE-120",
            expect_repair=True,
            code="#include <stdio.h>\nvoid f(void) {\n    char line[128];\n    gets(line);\n}\n",
            expected_substrings=("fgets(line, 128, stdin);",),
        ),
        BenchmarkCase(
            case_id="cwe120_scanf",
            category="CWE-120",
            expect_repair=True,
            code='#include <stdio.h>\nvoid f(void) {\n    char tok[20];\n    scanf("%s", tok);\n}\n',
            expected_substrings=('scanf("%19s", tok);',),
        ),
        BenchmarkCase(
            case_id="cwe120_strcat",
            category="CWE-120",
            expect_repair=True,
            code='#include <stdio.h>\n#include <string.h>\nvoid f(const char *extra) {\n    char buf[32];\n    strcpy(buf, "pre:");\n    strcat(buf, extra);\n}\n',
            expected_substrings=("if (strlen(buf) + strlen(extra) < 32)",),
        ),
        BenchmarkCase(
            case_id="cwe120_memcpy",
            category="CWE-120",
            expect_repair=True,
            code="#include <stdio.h>\n#include <string.h>\nint f(const char *src, size_t n) {\n    char dst[24];\n    memcpy(dst, src, n);\n    return 0;\n}\n",
            expected_substrings=("if (n <= 24)", "return -1;"),
        ),
        BenchmarkCase(
            case_id="cwe120_memmove",
            category="CWE-120",
            expect_repair=True,
            code="#include <stdio.h>\n#include <string.h>\nvoid f(const char *src, size_t n) {\n    char dst[24];\n    memmove(dst, src, n);\n}\n",
            expected_substrings=("if (n <= 24)", "memmove(dst, src, n);"),
        ),
        BenchmarkCase(
            case_id="cwe120_macro_expr",
            category="CWE-120",
            expect_repair=True,
            code="#include <stdio.h>\n#include <string.h>\n#define BUF_SZ (16 * 2)\nvoid f(const char *src) {\n    char buf[BUF_SZ];\n    strcpy(buf, src);\n}\n",
            expected_substrings=("if (strlen(src) < 32)",),
        ),
        BenchmarkCase(
            case_id="cwe120_global_buf",
            category="CWE-120",
            expect_repair=True,
            code="#include <stdio.h>\n#include <string.h>\nstatic char g_buf[64];\nvoid f(const char *src) {\n    strcpy(g_buf, src);\n}\n",
            expected_substrings=("if (strlen(src) < 64)",),
        ),
        BenchmarkCase(
            case_id="cwe120_struct_buf",
            category="CWE-120",
            expect_repair=True,
            code="#include <stdio.h>\n#include <string.h>\nstruct Packet { char buf[48]; };\nvoid f(struct Packet *s, const char *src) {\n    strcpy(s->buf, src);\n}\n",
            expected_substrings=("if (strlen(src) < 48)", "strcpy(s->buf, src);"),
        ),
        BenchmarkCase(
            case_id="cwe120_alias_chain",
            category="CWE-120",
            expect_repair=True,
            code="#include <stdio.h>\n#include <string.h>\nvoid f(const char *src) {\n    char buf[16];\n    char *p = buf;\n    char *q = p;\n    strcpy(q, src);\n}\n",
            expected_substrings=("if (strlen(src) < 16)", "strcpy(q, src);"),
        ),
        BenchmarkCase(
            case_id="cwe120_multiline_sprintf",
            category="CWE-120",
            expect_repair=True,
            code='#include <stdio.h>\nvoid f(const char *dir, const char *name) {\n    char dst[64];\n    sprintf(\n        dst,\n        "%s/%s",\n        dir,\n        name);\n}\n',
            expected_substrings=('snprintf(dst, 64, "%s/%s", dir, name);',),
        ),
        BenchmarkCase(
            case_id="cwe190_malloc",
            category="CWE-190",
            expect_repair=True,
            code="#include <stdio.h>\n#include <stdlib.h>\n#include <stdint.h>\nint *f(size_t n) {\n    return (int *)malloc(n * sizeof(int));\n}\n",
            expected_substrings=("n > SIZE_MAX / sizeof(int)", "return NULL;"),
        ),
        BenchmarkCase(
            case_id="cwe190_calloc",
            category="CWE-190",
            expect_repair=True,
            code="#include <stdio.h>\n#include <stdlib.h>\n#include <stdint.h>\nvoid *f(size_t count, size_t elem_sz) {\n    return calloc(count, elem_sz);\n}\n",
            expected_substrings=("elem_sz != 0 && count > SIZE_MAX / elem_sz", "return NULL;"),
        ),
        BenchmarkCase(
            case_id="cwe416_uaf",
            category="CWE-416",
            expect_repair=True,
            code='#include <stdio.h>\n#include <stdlib.h>\nvoid f(void) {\n    char *ptr = (char *)malloc(16);\n    if (!ptr) return;\n    ptr[0] = \'A\';\n    free(ptr);\n    printf("%c\\n", *ptr);\n}\n',
            expected_substrings=("if (ptr != NULL)",),
        ),
        BenchmarkCase(
            case_id="cwe134_printf",
            category="CWE-134",
            expect_repair=True,
            code="#include <stdio.h>\nvoid f(const char *user_msg) {\n    printf(user_msg);\n}\n",
            expected_substrings=('printf("%s", user_msg);',),
        ),
        BenchmarkCase(
            case_id="cwe134_fprintf",
            category="CWE-134",
            expect_repair=True,
            code="#include <stdio.h>\nvoid f(const char *user_msg) {\n    fprintf(stderr, user_msg);\n}\n",
            expected_substrings=('fprintf(stderr, "%s", user_msg);',),
        ),
        BenchmarkCase(
            case_id="c23_kr_add",
            category="C23-KR",
            expect_repair=True,
            code="int add(a, b)\n    int a;\n    int b;\n{\n    return a + b;\n}\n",
            expected_substrings=("int add(int a, int b) {",),
        ),
        BenchmarkCase(
            case_id="c23_kr_with_strcpy",
            category="C23-KR+CWE-120",
            expect_repair=True,
            code="#include <stdio.h>\n#include <string.h>\nvoid greet(s)\n    char *s;\n{\n    char buf[16];\n    strcpy(buf, s);\n}\n",
            expected_substrings=("void greet(char *s) {", "if (strlen(s) < 16)"),
        ),
        BenchmarkCase(
            case_id="c23_void_main",
            category="C23-MAIN",
            expect_repair=True,
            code='#include <stdio.h>\nvoid main() {\n    printf("ok\\n");\n}\n',
            expected_substrings=("int main(void) {",),
        ),
        # --- 8 Already-Safe Control Cases ---
        BenchmarkCase(
            case_id="safe_snprintf",
            category="SAFE",
            expect_repair=False,
            code='#include <stdio.h>\nvoid f(const char *src) {\n    char buf[32];\n    snprintf(buf, sizeof(buf), "%s", src);\n}\n',
        ),
        BenchmarkCase(
            case_id="safe_strncat",
            category="SAFE",
            expect_repair=False,
            code="#include <string.h>\nvoid f(const char *src) {\n    char buf[32];\n    buf[0] = '\\0';\n    strncat(buf, src, sizeof(buf) - strlen(buf) - 1);\n}\n",
        ),
        BenchmarkCase(
            case_id="safe_memcpy_guarded",
            category="SAFE",
            expect_repair=False,
            code="#include <string.h>\nvoid f(const char *src, size_t n) {\n    char buf[24];\n    if (n <= sizeof(buf)) {\n        memcpy(buf, src, n);\n    }\n}\n",
        ),
        BenchmarkCase(
            case_id="safe_malloc_sizemax",
            category="SAFE",
            expect_repair=False,
            code="#include <stdlib.h>\n#include <stdint.h>\nint *f(size_t n) {\n    if (n > SIZE_MAX / sizeof(int)) {\n        return NULL;\n    }\n    return (int *)malloc(n * sizeof(int));\n}\n",
        ),
        BenchmarkCase(
            case_id="safe_free_null",
            category="SAFE",
            expect_repair=False,
            code="#include <stdlib.h>\nvoid f(void) {\n    char *p = (char *)malloc(16);\n    if (!p) return;\n    free(p);\n    p = NULL;\n    if (p != NULL) {\n        *p = 'x';\n    }\n}\n",
        ),
        BenchmarkCase(
            case_id="safe_printf_literal",
            category="SAFE",
            expect_repair=False,
            code='#include <stdio.h>\nvoid f(const char *msg) {\n    printf("%s", msg);\n}\n',
        ),
        BenchmarkCase(
            case_id="safe_int_main",
            category="SAFE",
            expect_repair=False,
            code="int main(void) {\n    return 0;\n}\n",
        ),
        BenchmarkCase(
            case_id="safe_helper_fn",
            category="SAFE",
            expect_repair=False,
            code="int square(int x) {\n    return x * x;\n}\n",
        ),
        # --- v1.0.0 Additions: Interprocedural, 2D Arrays, CWE-170, CWE-415, CWE-401 (6 vuln + 4 safe) ---
        BenchmarkCase(
            case_id="interproc_single_caller",
            category="INTERPROC-CWE-120",
            expect_repair=True,
            code="#include <stdio.h>\n#include <string.h>\nvoid copy_user(char *dst, const char *raw) {\n    strcpy(dst, raw);\n}\nint main(int argc, char **argv) {\n    char buf[48];\n    const char *raw = argc > 1 ? argv[1] : \"ok\";\n    copy_user(buf, raw);\n    return 0;\n}\n",
            expected_substrings=("if (strlen(raw) < 48)", "strcpy(dst, raw);"),
        ),
        BenchmarkCase(
            case_id="interproc_multi_caller_min",
            category="INTERPROC-CWE-120",
            expect_repair=True,
            code='#include <stdio.h>\nvoid format_entry(char *out, const char *val) {\n    sprintf(out, "%s", val);\n}\nvoid caller_a(const char *val) {\n    char a[64];\n    format_entry(a, val);\n}\nvoid caller_b(const char *val) {\n    char b[32];\n    format_entry(b, val);\n}\n',
            expected_substrings=('snprintf(out, 32, "%s", val);',),
        ),
        BenchmarkCase(
            case_id="safe_interproc_mixed_skipped",
            category="SAFE-INTERPROC",
            expect_repair=False,
            allow_skipped=True,
            code="#include <string.h>\nvoid copy_mixed(char *dst, const char *src) {\n    strcpy(dst, src);\n}\nvoid caller_bounded(const char *src) {\n    char a[64];\n    copy_mixed(a, src);\n}\nvoid caller_unbounded(char *heap_ptr, const char *src) {\n    copy_mixed(heap_ptr, src);\n}\n",
        ),
        BenchmarkCase(
            case_id="cwe120_2d_array_row",
            category="CWE-120-2D",
            expect_repair=True,
            code="#include <stdio.h>\n#include <string.h>\nvoid f(int idx, const char *input) {\n    char grid[8][40];\n    strcpy(grid[idx], input);\n}\n",
            expected_substrings=("if (strlen(input) < 40)", "strcpy(grid[idx], input);"),
        ),
        BenchmarkCase(
            case_id="cwe170_strncpy_unterminated",
            category="CWE-170",
            expect_repair=True,
            code="#include <string.h>\nvoid f(const char *input) {\n    char buf[32];\n    strncpy(buf, input, sizeof(buf));\n}\n",
            expected_substrings=("strncpy(buf, input, 31);", "buf[31] = '\\0';"),
        ),
        BenchmarkCase(
            case_id="safe_cwe170_strncpy_terminated",
            category="SAFE-CWE-170",
            expect_repair=False,
            code="#include <string.h>\nvoid f(const char *input) {\n    char buf[32];\n    strncpy(buf, input, sizeof(buf) - 1);\n    buf[sizeof(buf) - 1] = '\\0';\n}\n",
        ),
        BenchmarkCase(
            case_id="cwe415_double_free",
            category="CWE-415",
            expect_repair=True,
            code="#include <stdlib.h>\nvoid f(char *p) {\n    free(p);\n    free(p);\n}\n",
            expected_substrings=("if (p != NULL)", "p = NULL;"),
        ),
        BenchmarkCase(
            case_id="safe_cwe415_free_null_cleared",
            category="SAFE-CWE-415",
            expect_repair=False,
            code="#include <stdlib.h>\nvoid f(char *p) {\n    free(p);\n    p = NULL;\n}\n",
        ),
        BenchmarkCase(
            case_id="cwe401_realloc_self_assign",
            category="CWE-401",
            expect_repair=True,
            code="#include <stdlib.h>\nvoid f(char *buf, size_t new_sz) {\n    buf = realloc(buf, new_sz);\n}\n",
            expected_substrings=("tmp_realloc_", "== NULL)", "free(buf);"),
        ),
        BenchmarkCase(
            case_id="safe_cwe401_realloc_temp",
            category="SAFE-CWE-401",
            expect_repair=False,
            code="#include <stdlib.h>\nvoid f(char *buf, size_t new_sz) {\n    void *tmp = realloc(buf, new_sz);\n    if (tmp != NULL) {\n        buf = tmp;\n    }\n}\n",
        ),
    ]


def run_accuracy_benchmark() -> Dict[str, Any]:
    """Executes Suite 1 (28-case accuracy benchmark) and returns metrics and per-case outcomes."""
    cases = build_benchmark_cases()
    tp = tn = fp = fn = 0
    syntax_errors = 0
    latencies_ms: List[float] = []
    case_results: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as tmpdir:
        for case in cases:
            c_path = os.path.join(tmpdir, f"{case.case_id}.c")
            diff_path = os.path.join(tmpdir, f"{case.case_id}.diff")
            with open(c_path, "w", encoding="utf-8") as f:
                f.write(case.code)

            t0 = time.perf_counter()
            res = run_multi_sink_apr_engine(
                file_path=c_path,
                output_path=diff_path,
                skip_dynamic=True,
                save_fixed=False,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(elapsed_ms)

            patched = res.get("patched_code", "")
            has_syntax_err = _tree_has_syntax_errors(patched)
            if has_syntax_err:
                syntax_errors += 1

            if case.expect_repair:
                substrings_ok = all(sub in patched for sub in case.expected_substrings)
                clean_rescan = scan_vulnerabilities(patched, file_path=c_path) == []
                passed = (
                    res.get("success") is True
                    and res.get("verified_count", 0) > 0
                    and res.get("skipped_count", 0) == 0
                    and substrings_ok
                    and clean_rescan
                    and not has_syntax_err
                )
                if passed:
                    tp += 1
                    verdict = "TP"
                else:
                    fn += 1
                    verdict = "FN"
            else:
                if case.allow_skipped:
                    passed = (
                        res.get("verified_count", 0) == 0
                        and res.get("skipped_count", 0) == res.get("total_detected", 0)
                        and patched == case.code
                        and not has_syntax_err
                    )
                else:
                    passed = (
                        res.get("total_detected", 0) == 0
                        and res.get("verified_count", 0) == 0
                        and patched == case.code
                        and not has_syntax_err
                    )
                if passed:
                    tn += 1
                    verdict = "TN"
                else:
                    fp += 1
                    verdict = "FP"

            case_results.append({
                "case_id": case.case_id,
                "category": case.category,
                "verdict": verdict,
                "passed": passed,
                "syntax_ok": not has_syntax_err,
                "latency_ms": elapsed_ms,
            })

    total = len(cases)
    precision = (tp / (tp + fp) * 100.0) if (tp + fp) else 100.0
    recall = (tp / (tp + fn) * 100.0) if (tp + fn) else 100.0
    accuracy = ((tp + tn) / total * 100.0) if total else 0.0
    mean_latency_ms = sum(latencies_ms) / total if total else 0.0

    return {
        "total": total,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "accuracy": accuracy,
        "mean_latency_ms": mean_latency_ms,
        "syntax_errors": syntax_errors,
        "cases": case_results,
    }


def generate_legacy_stress_c_file(num_modules: int = 105) -> Tuple[str, int]:
    """Generates a 5,200+ line legacy C file mixing vulnerable, legacy, v1.0.0, and safe functions."""
    parts: List[str] = [
        "#include <stdio.h>\n",
        "#include <stdlib.h>\n",
        "#include <string.h>\n",
        "#include <stdint.h>\n\n",
        "#define LEGACY_CAP 32\n",
        "#define DOUBLE_CAP (LEGACY_CAP * 2)\n\n",
        "static char g_legacy_log[DOUBLE_CAP];\n\n",
        "struct LegacyRecord {\n",
        "    char tag[48];\n",
        "};\n\n",
    ]
    expected_safe_funcs = 0

    for i in range(num_modules):
        kind = i % 15
        pad_lines = "".join(f"    int pad_{i}_{j} = {j};\n" for j in range(46))

        if kind == 0:
            parts.append(
                f"void legacy_strcpy_{i}(const char *src) {{\n"
                f"    char buf_{i}[LEGACY_CAP];\n"
                f"{pad_lines}"
                f"    strcpy(buf_{i}, src);\n"
                f"}}\n\n"
            )
        elif kind == 1:
            parts.append(
                f"void legacy_ml_sprintf_{i}(const char *dir, const char *name) {{\n"
                f"    char path_{i}[64];\n"
                f"{pad_lines}"
                f"    sprintf(\n"
                f"        path_{i},\n"
                f'        "%s/%s",\n'
                f"        dir,\n"
                f"        name);\n"
                f"}}\n\n"
            )
        elif kind == 2:
            parts.append(
                f"void legacy_strcat_{i}(const char *extra) {{\n"
                f"    char msg_{i}[32];\n"
                f'    strcpy(msg_{i}, "id:");\n'
                f"{pad_lines}"
                f"    strcat(msg_{i}, extra);\n"
                f"}}\n\n"
            )
        elif kind == 3:
            parts.append(
                f"int legacy_memcpy_{i}(const char *src, size_t n) {{\n"
                f"    char raw_{i}[24];\n"
                f"{pad_lines}"
                f"    memcpy(raw_{i}, src, n);\n"
                f"    return 0;\n"
                f"}}\n\n"
            )
        elif kind == 4:
            parts.append(
                f"void legacy_struct_and_scanf_{i}(struct LegacyRecord *rec, const char *src) {{\n"
                f"    char tok_{i}[20];\n"
                f"{pad_lines}"
                f'    scanf("%s", tok_{i});\n'
                f"    strcpy(rec->tag, src);\n"
                f"}}\n\n"
            )
        elif kind == 5:
            parts.append(
                f"int *legacy_alloc_{i}(size_t count) {{\n"
                f"{pad_lines}"
                f"    int *arr = (int *)malloc(count * sizeof(int));\n"
                f"    return arr;\n"
                f"}}\n\n"
            )
        elif kind == 6:
            parts.append(
                f"void legacy_uaf_{i}(void) {{\n"
                f"    char *ptr = (char *)malloc(16);\n"
                f"    if (!ptr) return;\n"
                f"    ptr[0] = 'X';\n"
                f"{pad_lines}"
                f"    free(ptr);\n"
                f'    printf("%c\\n", *ptr);\n'
                f"}}\n\n"
            )
        elif kind == 7:
            parts.append(
                f"void legacy_fmt_{i}(const char *user_msg) {{\n"
                f"{pad_lines}"
                f"    printf(user_msg);\n"
                f"}}\n\n"
            )
        elif kind == 8:
            parts.append(
                f"int legacy_kr_{i}(a, b)\n"
                f"    int a;\n"
                f"    int b;\n"
                f"{{\n"
                f"{pad_lines}"
                f"    return a + b;\n"
                f"}}\n\n"
            )
        elif kind == 9:
            expected_safe_funcs += 1
            parts.append(
                f"void safe_control_{i}(const char *src, size_t n) {{\n"
                f"    char safe_buf[32];\n"
                f"    char safe_term[16];\n"
                f"{pad_lines}"
                f'    snprintf(safe_buf, sizeof(safe_buf), "%s", src);\n'
                f"    if (n <= sizeof(safe_buf)) {{\n"
                f"        memcpy(safe_buf, src, n);\n"
                f"    }}\n"
                f"    strncpy(safe_term, src, sizeof(safe_term) - 1);\n"
                f"    safe_term[sizeof(safe_term) - 1] = '\\0';\n"
                f"}}\n\n"
            )
        elif kind == 10:
            parts.append(
                f"void legacy_interproc_helper_{i}(char *dst, const char *src) {{\n"
                f"{pad_lines}"
                f"    strcpy(dst, src);\n"
                f"}}\n\n"
                f"void legacy_interproc_caller_{i}(const char *src) {{\n"
                f"    char local_{i}[48];\n"
                f"    legacy_interproc_helper_{i}(local_{i}, src);\n"
                f"}}\n\n"
            )
        elif kind == 11:
            parts.append(
                f"void legacy_2d_{i}(int idx, const char *src) {{\n"
                f"    char grid_{i}[8][40];\n"
                f"{pad_lines}"
                f"    strcpy(grid_{i}[idx], src);\n"
                f"}}\n\n"
            )
        elif kind == 12:
            parts.append(
                f"void legacy_strncpy_{i}(const char *src) {{\n"
                f"    char tag_{i}[32];\n"
                f"{pad_lines}"
                f"    strncpy(tag_{i}, src, sizeof(tag_{i}));\n"
                f"}}\n\n"
            )
        elif kind == 13:
            parts.append(
                f"void legacy_dfree_{i}(char *p) {{\n"
                f"{pad_lines}"
                f"    free(p);\n"
                f"    free(p);\n"
                f"}}\n\n"
            )
        else:
            parts.append(
                f"void legacy_realloc_{i}(char *p, size_t sz) {{\n"
                f"{pad_lines}"
                f"    p = realloc(p, sz);\n"
                f"}}\n\n"
            )

    parts.append(
        "void main() {\n"
        "    char line[128];\n"
        "    gets(line);\n"
        "    strcpy(g_legacy_log, line);\n"
        "}\n"
    )
    return "".join(parts), expected_safe_funcs


def run_stress_test() -> Dict[str, Any]:
    """Executes Suite 2 (5,200+ line legacy C stress test) and returns timing & validation stats."""
    num_modules = 105
    stress_code, expected_safe_funcs = generate_legacy_stress_c_file(num_modules=num_modules)
    total_lines = len(stress_code.splitlines())

    with tempfile.TemporaryDirectory() as tmpdir:
        c_path = os.path.join(tmpdir, "legacy_2006_stress.c")
        diff_path = os.path.join(tmpdir, "legacy_2006_stress.diff")
        with open(c_path, "w", encoding="utf-8") as f:
            f.write(stress_code)

        t0 = time.perf_counter()
        res = run_multi_sink_apr_engine(
            file_path=c_path,
            output_path=diff_path,
            skip_dynamic=True,
            save_fixed=False,
        )
        elapsed_sec = time.perf_counter() - t0

    patched = res.get("patched_code", "")
    has_syntax_err = _tree_has_syntax_errors(patched)
    remaining = scan_vulnerabilities(patched, file_path="legacy_2006_stress.c")
    safe_untouched = all(
        (
            f"void safe_control_{i}(const char *src, size_t n)" in patched
            and f"strncpy(safe_term, src, sizeof(safe_term) - 1);" in patched
        )
        for i in range(9, num_modules, 15)
    )
    throughput = total_lines / elapsed_sec if elapsed_sec > 0 else 0.0

    return {
        "total_lines": total_lines,
        "total_detected": res.get("total_detected", 0),
        "verified_count": res.get("verified_count", 0),
        "skipped_count": res.get("skipped_count", 0),
        "remaining_findings": len(remaining),
        "syntax_ok": not has_syntax_err,
        "safe_untouched": safe_untouched,
        "expected_safe_funcs": expected_safe_funcs,
        "elapsed_sec": elapsed_sec,
        "throughput_lps": throughput,
    }


def _print_reports(acc: Dict[str, Any], stress: Dict[str, Any]) -> None:
    console = Console()

    acc_table = Table(title="Suite 1: 38-Case C89-C23 & SEI CERT C Accuracy Benchmark", border_style="cyan")
    acc_table.add_column("Metric", style="cyan")
    acc_table.add_column("Value", style="bold green", justify="right")
    acc_table.add_row("Total Cases", str(acc["total"]))
    acc_table.add_row("True Positives (TP)", str(acc["tp"]))
    acc_table.add_row("True Negatives (TN)", str(acc["tn"]))
    acc_table.add_row("False Positives (FP)", str(acc["fp"]))
    acc_table.add_row("False Negatives (FN)", str(acc["fn"]))
    acc_table.add_row("Precision", f"{acc['precision']:.2f}%")
    acc_table.add_row("Recall", f"{acc['recall']:.2f}%")
    acc_table.add_row("Overall Accuracy", f"{acc['accuracy']:.2f}%")
    acc_table.add_row("Mean Latency", f"{acc['mean_latency_ms']:.2f} ms")
    acc_table.add_row("Tree-sitter Syntax Errors", str(acc["syntax_errors"]))
    console.print(acc_table)

    failures = [c for c in acc["cases"] if not c["passed"]]
    if failures:
        fail_table = Table(title="Failed Cases", border_style="red")
        fail_table.add_column("Case ID")
        fail_table.add_column("Category")
        fail_table.add_column("Verdict")
        for c in failures:
            fail_table.add_row(c["case_id"], c["category"], c["verdict"])
        console.print(fail_table)

    stress_table = Table(title="Suite 2: 5,200-Line 2006-Era Legacy C Stress Test", border_style="magenta")
    stress_table.add_column("Metric", style="cyan")
    stress_table.add_column("Value", style="bold yellow", justify="right")
    stress_table.add_row("Total Lines", str(stress["total_lines"]))
    stress_table.add_row("Detected Sinks", str(stress["total_detected"]))
    stress_table.add_row("Repaired Sinks (VERIFIED)", str(stress["verified_count"]))
    stress_table.add_row("Skipped Sinks", str(stress["skipped_count"]))
    stress_table.add_row("Remaining Findings", str(stress["remaining_findings"]))
    stress_table.add_row("Tree-sitter Syntax Valid", str(stress["syntax_ok"]))
    stress_table.add_row("Safe Control Functions Untouched", str(stress["safe_untouched"]))
    stress_table.add_row("Elapsed Time", f"{stress['elapsed_sec']:.2f} s")
    stress_table.add_row("Throughput", f"{stress['throughput_lps']:.1f} lines/sec")
    console.print(stress_table)


def main() -> int:
    acc = run_accuracy_benchmark()
    stress = run_stress_test()
    _print_reports(acc, stress)

    if acc["accuracy"] < 96.0 or acc["syntax_errors"] > 0:
        return 1
    if not stress["syntax_ok"] or not stress["safe_untouched"] or stress["verified_count"] == 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
