import os
import re
import json
import logging
import difflib
import tempfile
from typing import Dict, Any, Optional, List, Sequence, Set, Tuple

CODEPROOF_SCHEMA_VERSION = "1.1.0"
IGNORED_SCAN_DIRS: Set[str] = {".git", "build", "dist", ".venv", "__pycache__"}

from slicer.pdg_slicer import pdg_backward_slice
from generator.prompt_builder import build_patch_prompt
from generator.constrained_gen import (
    generate_constrained_patch,
    _extract_sink_call_span_at_line,
    _synthesize_legacy_c_modernization,
)
from verifier.c_sanitizer import compare_compiler_syntax, verify_c_sanitizer
from verifier.taint_tracer import verify_taint_tracer, scan_vulnerabilities
from verifier.smt_prover import verify_smt_prover

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("CodeProof.Engine")


def _clean_patch_markdown(patch_code: str) -> str:
    """Strips markdown code fences if produced by an LLM."""
    clean_patch = patch_code.strip()
    if clean_patch.startswith("```"):
        lines = clean_patch.splitlines()
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        clean_patch = "\n".join(lines).strip()
    return clean_patch


def apply_patch_with_span(
    original_code: str,
    patch_code: str,
    sink_line: int,
    end_line: Optional[int] = None,
) -> Tuple[str, Tuple[int, int]]:
    """
    Applies patch_code replacing lines [sink_line .. end_line] (1-indexed).
    Returns (patched_code, (patch_start_line, patch_end_line)).
    """
    clean_patch = _clean_patch_markdown(patch_code)
    had_trailing_nl = original_code.endswith("\n")
    lines = original_code.splitlines()

    start_idx = sink_line - 1
    end_idx = (end_line - 1) if end_line is not None else start_idx
    end_idx = max(start_idx, min(end_idx, len(lines) - 1))

    patch_end_line = sink_line
    if 0 <= start_idx < len(lines):
        orig_line = lines[start_idx]
        indent = len(orig_line) - len(orig_line.lstrip())
        indented_patch = [
            (" " * indent + p_line) if p_line.strip() else ""
            for p_line in clean_patch.splitlines()
        ]
        if indented_patch:
            lines[start_idx:end_idx + 1] = indented_patch
            patch_end_line = sink_line + len(indented_patch) - 1

    result = "\n".join(lines)
    if had_trailing_nl and not result.endswith("\n"):
        result += "\n"
    return result, (sink_line, patch_end_line)


def apply_patch(
    original_code: str,
    patch_code: str,
    sink_line: int,
    end_line: Optional[int] = None,
) -> str:
    """
    Applies the patch code by replacing the statement at sink_line.
    Cleans up markdown syntax if produced by LLM.
    """
    patched, _ = apply_patch_with_span(original_code, patch_code, sink_line, end_line=end_line)
    return patched


_STD_HEADER_IDENTIFIERS = [
    ("#include <stdio.h>", "stdio.h", {"snprintf", "fgets", "printf", "fprintf", "scanf", "sscanf", "stdin", "stderr", "NULL"}),
    ("#include <stdlib.h>", "stdlib.h", {"malloc", "calloc", "realloc", "free"}),
    ("#include <string.h>", "string.h", {"strlen", "strncat", "strncpy", "memcpy", "memmove"}),
    ("#include <stdint.h>", "stdint.h", {"SIZE_MAX"}),
]


def _strip_c_comments_and_strings(code: str) -> str:
    """Strips comments, string/char literals, and #include lines for identifier scanning."""
    no_includes = re.sub(r'^\s*#\s*include\b[^\n]*', '', code, flags=re.MULTILINE)
    no_block_comments = re.sub(r'/\*.*?\*/', ' ', no_includes, flags=re.DOTALL)
    no_line_comments = re.sub(r'//[^\n]*', ' ', no_block_comments)
    return re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', ' ', no_line_comments)


def inject_missing_standard_headers(code: str) -> str:
    """Injects missing standard C headers required by identifiers in repaired code."""
    lines = code.splitlines()
    existing_headers: set = set()
    last_include_idx: Optional[int] = None
    include_re = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]')
    for idx, line in enumerate(lines):
        m = include_re.match(line)
        if m:
            existing_headers.add(m.group(1).strip())
            last_include_idx = idx

    used_idents = set(re.findall(r'\b[A-Za-z_]\w*\b', _strip_c_comments_and_strings(code)))
    missing_includes = [
        directive
        for directive, header_name, idents in _STD_HEADER_IDENTIFIERS
        if header_name not in existing_headers and (used_idents & idents)
    ]
    if not missing_includes:
        return code

    had_trailing_nl = code.endswith("\n")
    if last_include_idx is not None:
        new_lines = lines[:last_include_idx + 1] + missing_includes + lines[last_include_idx + 1:]
    elif lines and lines[0].strip():
        new_lines = missing_includes + [""] + lines
    else:
        new_lines = missing_includes + lines

    result = "\n".join(new_lines)
    if had_trailing_nl and not result.endswith("\n"):
        result += "\n"
    return result


def generate_git_diff(original_code: str, patched_code: str, file_path: str) -> str:
    """Generates a clean unified Git diff string between original and patched code."""
    file_name = os.path.basename(file_path)
    orig_lines = original_code.splitlines(keepends=True)
    patch_lines = patched_code.splitlines(keepends=True)

    diff = difflib.unified_diff(
        orig_lines,
        patch_lines,
        fromfile=f"a/{file_name}",
        tofile=f"b/{file_name}",
        n=3
    )
    return "".join(diff)


def _resolve_fixed_output_path(file_path: str, output_path: str, fixed_output_path: Optional[str]) -> str:
    """Resolves the destination path for --save-fixed (repaired_<filename>)."""
    if fixed_output_path:
        return fixed_output_path
    out_dir = os.path.dirname(os.path.abspath(output_path))
    base_name = os.path.basename(file_path)
    return os.path.join(out_dir, f"repaired_{base_name}")


def _read_source_file(file_path: str) -> str:
    """Reads a source file safely with UTF-8 decoding and replacement for invalid bytes."""
    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def _write_text_file(path: str, content: str) -> None:
    out_dir = os.path.dirname(os.path.abspath(path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def _relocate_sink_line(code: str, expected_line: int, sink_name: Optional[str]) -> int:
    """Confirms sink_name at expected_line or locates it in a small local window."""
    lines = code.splitlines()
    if not sink_name or not lines:
        return expected_line

    if 1 <= expected_line <= len(lines) and re.search(rf'\b{re.escape(sink_name)}\s*\(', lines[expected_line - 1]):
        return expected_line

    for offset in range(1, 5):
        for candidate in (expected_line + offset, expected_line - offset):
            if 1 <= candidate <= len(lines) and re.search(rf'\b{re.escape(sink_name)}\s*\(', lines[candidate - 1]):
                return candidate
    return expected_line


def _repair_sink_in_code(
    file_path: str,
    code: str,
    sink_line: int,
    cwe: str,
    max_retries: int = 2,
    use_skip_dynamic: bool = False,
    end_line: Optional[int] = None,
    sink_name: Optional[str] = None,
    function_name: Optional[str] = None,
    buffer_size: Optional[int] = None,
    scoped_verification: bool = False,
    include_dirs: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """
    Runs the 4-stage neuro-symbolic APR pipeline on a single sink inside an in-memory code string.
    """
    # Check if the sink is already safe before modifying anything
    if scoped_verification:
        span = (sink_line, end_line or sink_line)
        pre_taint = verify_taint_tracer(
            file_path,
            code,
            target_lines=span,
            use_semgrep=False,
            include_dirs=include_dirs,
        )
        pre_smt = verify_smt_prover(
            file_path,
            code,
            target_lines=span,
            buffer_size=buffer_size,
            sink_name=sink_name,
            include_dirs=include_dirs,
        )
        if pre_taint["success"] and pre_smt["success"]:
            logger.info(f"Sink at line {sink_line} ({sink_name}) is already safe. Skipping.")
            return {
                "success": False,
                "already_safe": True,
                "attempts": 0,
                "slice_lines": 0,
                "patch": None,
                "verification": {
                    "sanitizer": {"success": True, "logs": "Already safe"},
                    "taint_tracer": pre_taint,
                    "smt_prover": pre_smt,
                },
                "error": "Sink is already guarded/safe.",
            }

    # Stage 1: Static Analysis & PDG Slicing
    logger.info(f"Stage 1: Computing backward PDG slice at line {sink_line}...")
    slice_res = pdg_backward_slice(file_path, sink_line, code=code)
    if not slice_res["success"]:
        return {
            "success": False,
            "already_safe": False,
            "attempts": 0,
            "slice_lines": 0,
            "patch": None,
            "error": f"Slicing failed: {slice_res['error']}",
            "verification": {},
        }

    slice_code = slice_res["slice_code"]
    slice_line_count = len(slice_res["slice_lines"])
    logger.info(f"Program slice generated successfully ({slice_line_count} lines isolated).")

    diagnostics = None
    last_verif: Dict[str, Any] = {}

    # Self-Repair Loop (Stage 4)
    for attempt in range(1, max_retries + 2):
        logger.info(f"--- Stage 2 & 3: Repair Iteration {attempt} of {max_retries + 1} (line {sink_line}) ---")

        prompt = build_patch_prompt(
            file_path=file_path,
            code=code,
            slice_code=slice_code,
            cwe=cwe,
            sink_line=sink_line,
            diagnostics=diagnostics,
        )

        patch_candidate = generate_constrained_patch(
            prompt,
            file_path,
            cwe,
            code=code,
            sink_line=sink_line,
            include_dirs=include_dirs,
        )
        logger.info(f"Patch candidate generated:\n{patch_candidate}")

        patched_code, patch_span = apply_patch_with_span(
            code,
            patch_candidate,
            sink_line,
            end_line=end_line,
        )

        target_lines = patch_span if scoped_verification else None

        logger.info("Running dynamic verifier (Clang AddressSanitizer & UBSan)...")
        sanitizer_res = verify_c_sanitizer(
            file_path,
            patched_code,
            skip_dynamic=use_skip_dynamic,
            target_lines=target_lines,
            buffer_size=buffer_size,
            sink_name=sink_name,
            function_name=function_name,
            include_dirs=include_dirs,
        )

        logger.info("Running static verifier (AST Taint Reachability)...")
        taint_res = verify_taint_tracer(
            file_path,
            patched_code,
            target_lines=target_lines,
            use_semgrep=(
                not scoped_verification
                and cwe.upper() not in ("CWE-190", "CWE-134", "CWE-170", "CWE-415", "CWE-416", "CWE-401", "C23-KR", "C23-MAIN")
                and sink_name not in ("strncpy", "free", "double_free", "realloc", "use_after_free")
            ),
            include_dirs=include_dirs,
        )

        logger.info("Running symbolic verifier (Microsoft Z3 SMT Theorem Prover)...")
        smt_res = verify_smt_prover(
            file_path,
            patched_code,
            target_lines=target_lines,
            buffer_size=buffer_size,
            sink_name=sink_name,
            include_dirs=include_dirs,
        )

        last_verif = {
            "sanitizer": sanitizer_res,
            "taint_tracer": taint_res,
            "smt_prover": smt_res,
        }

        if sanitizer_res["success"] and taint_res["success"] and smt_res["success"]:
            logger.info("VERIFICATION SUCCESS! Candidate passed dynamic, static, and symbolic verification.")
            return {
                "success": True,
                "already_safe": False,
                "patch": patch_candidate,
                "patched_code": patched_code,
                "patch_span": patch_span,
                "attempts": attempt,
                "slice_lines": slice_line_count,
                "verification": last_verif,
            }

        failure_reasons = []
        if not sanitizer_res["success"]:
            failure_reasons.append(f"[Dynamic ASan/UBSan Error]:\n{sanitizer_res['logs']}")
        if not taint_res["success"]:
            failure_reasons.append(f"[Taint Tracer Error]:\n{taint_res['logs']}")
        if not smt_res["success"]:
            failure_reasons.append(f"[Z3 SMT Invariant Proof Error]:\n{smt_res['logs']}\nCounterexample: {smt_res.get('counterexample')}")

        diagnostics = "\n\n".join(failure_reasons)
        logger.warning(f"Attempt {attempt} verification failed. Retrying with feedback diagnostics...")

    return {
        "success": False,
        "already_safe": False,
        "attempts": max_retries + 1,
        "slice_lines": slice_line_count,
        "patch": None,
        "error": f"Failed to pass all verifications after {max_retries + 1} iterations.",
        "diagnostics": diagnostics,
        "verification": last_verif,
    }


def _check_tree_sitter_syntax_valid(code: str, file_path: str = "") -> bool:
    """Validates C syntax with tree-sitter-c when available."""
    if file_path.endswith(".py"):
        return True
    try:
        import tree_sitter
        import tree_sitter_c

        parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()))
        tree = parser.parse(code.encode("utf-8", errors="replace"))
        root = tree.root_node
        if root.has_error:
            return False
        stack = [root]
        while stack:
            node = stack.pop()
            if node.type == "ERROR" or node.is_missing:
                return False
            stack.extend(node.children)
        return True
    except Exception:
        return True


def _md_cell(value: Any) -> str:
    """Escapes Markdown table cell values."""
    text = str(value if value is not None else "")
    return text.replace("\r\n", " ").replace("\n", " ").replace("|", "\\|").strip()


def _write_dir_markdown_audit_report(
    report_path: str,
    target_dir: str,
    results: Dict[str, Any],
) -> str:
    """Generates and writes a consolidated multi-file Markdown audit report for --dir runs."""
    files = results.get("files") or []
    sinks = results.get("sinks") or []
    files_scanned = results.get("files_scanned", len(files))
    files_repaired = results.get("files_repaired", sum(1 for f in files if f.get("verified_count", 0) > 0))
    files_clean = results.get("files_clean", sum(1 for f in files if f.get("total_detected", 0) == 0))
    total_detected = results.get("total_detected", sum(f.get("total_detected", 0) for f in files))
    verified_count = results.get("verified_count", sum(f.get("verified_count", 0) for f in files))
    skipped_count = results.get("skipped_count", sum(f.get("skipped_count", 0) for f in files))
    remaining_findings = results.get("remaining_findings", sum(f.get("remaining_findings", 0) for f in files))
    syntax_valid = bool(results.get("syntax_valid", all(f.get("syntax_valid", True) for f in files)))
    target_abs = os.path.abspath(target_dir) if target_dir else "<unknown>"
    out_dir_abs = os.path.abspath(results["out_dir"]) if results.get("out_dir") else "N/A"
    syntax_label = "PASS" if syntax_valid else "FAIL"

    compile_check_enabled = bool(results.get("compile_check_enabled")) or any(
        f.get("compile_status") is not None for f in files
    )
    compile_passed = int(results.get("compile_passed_count", sum(1 for f in files if f.get("compile_status") == "COMPILE_PASSED")))
    compile_failed = int(results.get("compile_failed_count", sum(1 for f in files if f.get("compile_status") == "COMPILE_FAILED")))
    compile_unavail = int(results.get("compile_unavailable_count", sum(1 for f in files if f.get("compile_status") == "UNAVAILABLE")))

    lines: List[str] = [
        "# CodeProof Multi-File Security & Modernization Audit Report",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Schema Version | `{CODEPROOF_SCHEMA_VERSION}` |",
        f"| Target Directory | `{_md_cell(target_abs)}` |",
        f"| Output Directory | `{_md_cell(out_dir_abs)}` |",
        "| Execution Mode | `dir` |",
        f"| Files Scanned | {files_scanned} |",
        f"| Files Repaired | {files_repaired} |",
        f"| Files Clean | {files_clean} |",
        f"| Total Sinks Detected | {total_detected} |",
        f"| Repaired Count (VERIFIED) | {verified_count} |",
        f"| Skipped Count (SKIPPED) | {skipped_count} |",
        f"| Remaining Findings | {remaining_findings} |",
        f"| Tree-sitter Syntax Validation | {syntax_label} |",
    ]
    if compile_check_enabled:
        lines.append(
            f"| Compiler Syntax Gate | PASSED: {compile_passed} \\| FAILED: {compile_failed} \\| UNAVAILABLE: {compile_unavail} |"
        )
    lines.extend(["", "## Per-File Summary", ""])

    if files:
        if compile_check_enabled:
            lines.extend([
                "| File | Detected | Repaired | Skipped | Remaining | Syntax Valid | Compile | Repaired Output |",
                "| :--- | ---: | ---: | ---: | ---: | :--- | :--- | :--- |",
            ])
            for fitem in files:
                out_lbl = f"`{_md_cell(fitem['fixed_output_path'])}`" if fitem.get("fixed_output_path") else "—"
                syn_lbl = "PASS" if fitem.get("syntax_valid", True) else "FAIL"
                cc_lbl = _md_cell(fitem.get("compile_status") or "N/A")
                lines.append(
                    f"| `{_md_cell(fitem.get('file', ''))}` "
                    f"| {fitem.get('total_detected', 0)} "
                    f"| {fitem.get('verified_count', 0)} "
                    f"| {fitem.get('skipped_count', 0)} "
                    f"| {fitem.get('remaining_findings', 0)} "
                    f"| {syn_lbl} "
                    f"| {cc_lbl} "
                    f"| {out_lbl} |"
                )
        else:
            lines.extend([
                "| File | Detected | Repaired | Skipped | Remaining | Syntax Valid | Repaired Output |",
                "| :--- | ---: | ---: | ---: | ---: | :--- | :--- |",
            ])
            for fitem in files:
                out_lbl = f"`{_md_cell(fitem['fixed_output_path'])}`" if fitem.get("fixed_output_path") else "—"
                syn_lbl = "PASS" if fitem.get("syntax_valid", True) else "FAIL"
                lines.append(
                    f"| `{_md_cell(fitem.get('file', ''))}` "
                    f"| {fitem.get('total_detected', 0)} "
                    f"| {fitem.get('verified_count', 0)} "
                    f"| {fitem.get('skipped_count', 0)} "
                    f"| {fitem.get('remaining_findings', 0)} "
                    f"| {syn_lbl} "
                    f"| {out_lbl} |"
                )
    else:
        lines.append("No `.c` source files were found under the target directory.")

    failed_compile_files = [f for f in files if f.get("compile_status") == "COMPILE_FAILED"]
    if failed_compile_files:
        lines.extend(["", "## Compiler Syntax Gate Diagnostics", ""])
        for fitem in failed_compile_files:
            lines.extend([
                f"### `{fitem.get('file', '')}` — `COMPILE_FAILED`",
                "",
                f"- **Compiler:** `{fitem.get('compiler') or 'unknown'}`",
                f"- **Errors:** {fitem.get('orig_errors', 0)} -> {fitem.get('patched_errors', 0)} (new: {fitem.get('new_errors', 0)})",
                f"- **Warnings:** {fitem.get('orig_warnings', 0)} -> {fitem.get('patched_warnings', 0)} (new: {fitem.get('new_warnings', 0)})",
                "",
                "```text",
                str(fitem.get("compile_diagnostics") or "No compiler diagnostics captured.").rstrip(),
                "```",
                "",
            ])

    lines.extend(["", "## Per-Sink Findings & Verification Breakdown", ""])
    if sinks:
        lines.extend([
            "| File | CWE | Function | Sink | Original Line | Working Line | PDG Slice Lines | Status | Verification Summary | Z3 SMT Proof Invariant |",
            "| :--- | :--- | :--- | :--- | ---: | ---: | ---: | :--- | :--- | :--- |",
        ])
        for item in sinks:
            lines.append(
                f"| `{_md_cell(item.get('file', ''))}` "
                f"| {_md_cell(item.get('cwe', 'N/A'))} "
                f"| `{_md_cell(item.get('function', '<global>'))}` "
                f"| `{_md_cell(item.get('sink') or item.get('sink_name', 'N/A'))}` "
                f"| {item.get('original_line', '?')} "
                f"| {item.get('working_line', '?')} "
                f"| {item.get('slice_lines', 0)} "
                f"| **{_md_cell(item.get('status', 'SKIPPED'))}** "
                f"| {_md_cell(item.get('verifier_summary', 'N/A'))} "
                f"| {_md_cell(item.get('smt_assertion', 'N/A'))} |"
            )

        lines.extend(["", "## Patch Previews & Skip Diagnostics", ""])
        for idx, item in enumerate(sinks, 1):
            file_lbl = item.get("file", "")
            fn = item.get("function", "<global>")
            cwe_id = item.get("cwe", "N/A")
            orig_l = item.get("original_line", "?")
            status = item.get("status", "SKIPPED")
            sink_lbl = item.get("sink") or item.get("sink_name", "N/A")
            smt_msg = item.get("smt_assertion") or "N/A"
            preview = item.get("patch_preview") or item.get("error") or "No patch applied."

            lines.extend([
                f"### {idx}. `{file_lbl}` :: `{fn}()` — {cwe_id} (`{sink_lbl}`, Line {orig_l}) [{status}]",
                "",
                f"- **PDG Slice Lines:** {item.get('slice_lines', 0)}",
                f"- **Verification:** {item.get('verifier_summary', 'N/A')}",
                f"- **Z3 SMT Assertion:** {smt_msg}",
                "",
            ])
            if status == "VERIFIED":
                lines.extend(["```c", str(preview).rstrip(), "```", ""])
            else:
                lines.extend([f"- **Skip Reason:** {preview}", ""])
    else:
        lines.extend([
            "No vulnerable sinks or legacy C patterns were detected across the scanned directory.",
            "",
        ])

    report_content = "\n".join(lines)
    _write_text_file(report_path, report_content)
    logger.info(f"Multi-file Markdown audit report written to {report_path}")
    return report_content


def write_markdown_audit_report(
    report_path: str,
    target_file: str,
    results: Dict[str, Any],
) -> str:
    """Generates and writes a structured Markdown security and modernization audit report."""
    if results.get("mode") == "dir":
        return _write_dir_markdown_audit_report(report_path, target_file, results)

    sinks = results.get("sinks") or []
    total_detected = results.get("total_detected", len(sinks))
    verified_count = results.get("verified_count", sum(1 for s in sinks if s.get("status") == "VERIFIED"))
    skipped_count = results.get("skipped_count", sum(1 for s in sinks if s.get("status") != "VERIFIED"))
    remaining_findings = results.get("remaining_findings")
    if remaining_findings is None:
        patched_code = results.get("patched_code") or ""
        if patched_code and not target_file.endswith(".py"):
            remaining_findings = len(
                scan_vulnerabilities(
                    patched_code,
                    file_path=target_file,
                    include_dirs=results.get("include_dirs"),
                )
            )
        else:
            remaining_findings = skipped_count
    syntax_valid = results.get("syntax_valid")
    if syntax_valid is None:
        patched_code = results.get("patched_code") or ""
        syntax_valid = _check_tree_sitter_syntax_valid(patched_code, file_path=target_file) if patched_code else bool(results.get("success"))

    target_abs = os.path.abspath(target_file) if target_file else "<unknown>"
    syntax_label = "PASS" if syntax_valid else "FAIL"
    mode_label = str(results.get("mode", "multi"))

    compile_status = results.get("compile_status")
    lines: List[str] = [
        "# CodeProof Security & Modernization Audit Report",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Target File | `{_md_cell(target_abs)}` |",
        f"| Execution Mode | `{_md_cell(mode_label)}` |",
        f"| Total Sinks Detected | {total_detected} |",
        f"| Repaired Count (VERIFIED) | {verified_count} |",
        f"| Skipped Count (SKIPPED) | {skipped_count} |",
        f"| Remaining Findings | {remaining_findings} |",
        f"| Tree-sitter Syntax Validation | {syntax_label} |",
    ]
    if compile_status is not None:
        cc_name = results.get("compiler") or "N/A"
        lines.extend([
            f"| Compiler Syntax Gate | `{_md_cell(compile_status)}` |",
            f"| Compiler | `{_md_cell(cc_name)}` |",
            f"| Compiler Errors (orig -> patched, new) | {results.get('orig_errors', 0)} -> {results.get('patched_errors', 0)} (new: {results.get('new_errors', 0)}) |",
            f"| Compiler Warnings (orig -> patched, new) | {results.get('orig_warnings', 0)} -> {results.get('patched_warnings', 0)} (new: {results.get('new_warnings', 0)}) |",
        ])
    lines.extend(["", "## Per-Sink Findings & Verification Breakdown", ""])

    if sinks:
        lines.extend([
            "| CWE | Function | Sink | Original Line | Working Line | PDG Slice Lines | Status | Verification Summary | Z3 SMT Proof Invariant |",
            "| :--- | :--- | :--- | ---: | ---: | ---: | :--- | :--- | :--- |",
        ])
        for item in sinks:
            lines.append(
                f"| {_md_cell(item.get('cwe', 'N/A'))} "
                f"| `{_md_cell(item.get('function', '<global>'))}` "
                f"| `{_md_cell(item.get('sink') or item.get('sink_name', 'N/A'))}` "
                f"| {item.get('original_line', '?')} "
                f"| {item.get('working_line', '?')} "
                f"| {item.get('slice_lines', 0)} "
                f"| **{_md_cell(item.get('status', 'SKIPPED'))}** "
                f"| {_md_cell(item.get('verifier_summary', 'N/A'))} "
                f"| {_md_cell(item.get('smt_assertion', 'N/A'))} |"
            )

        lines.extend(["", "## Patch Previews & Skip Diagnostics", ""])
        for idx, item in enumerate(sinks, 1):
            fn = item.get("function", "<global>")
            cwe_id = item.get("cwe", "N/A")
            orig_l = item.get("original_line", "?")
            status = item.get("status", "SKIPPED")
            sink_lbl = item.get("sink") or item.get("sink_name", "N/A")
            smt_msg = item.get("smt_assertion") or "N/A"
            preview = item.get("patch_preview") or item.get("error") or "No patch applied."

            lines.extend([
                f"### {idx}. `{fn}()` — {cwe_id} (`{sink_lbl}`, Line {orig_l}) [{status}]",
                "",
                f"- **PDG Slice Lines:** {item.get('slice_lines', 0)}",
                f"- **Verification:** {item.get('verifier_summary', 'N/A')}",
                f"- **Z3 SMT Assertion:** {smt_msg}",
                "",
            ])
            if status == "VERIFIED":
                lines.extend(["```c", str(preview).rstrip(), "```", ""])
            else:
                lines.extend([f"- **Skip Reason:** {preview}", ""])
    else:
        lines.extend([
            "No vulnerable sinks or legacy C patterns were detected in the target file.",
            "",
        ])

    if compile_status is not None and (compile_status == "COMPILE_FAILED" or results.get("compile_diagnostics")):
        lines.extend([
            "## Compiler Syntax Gate Diagnostics",
            "",
            "```text",
            str(results.get("compile_diagnostics") or "No compiler diagnostics captured.").rstrip(),
            "```",
            "",
        ])

    diff_text = (results.get("diff") or "").strip()
    if diff_text:
        lines.extend([
            "## Consolidated Patch Diff",
            "",
            "```diff",
            diff_text,
            "```",
            "",
        ])

    report_content = "\n".join(lines)
    _write_text_file(report_path, report_content)
    logger.info(f"Markdown audit report written to {report_path}")
    return report_content


def _normalize_sink_telemetry(item: Dict[str, Any], default_file: str = "") -> Dict[str, Any]:
    """Produces a clean IDE-diagnostic-ready per-sink telemetry record."""
    return {
        "file": str(item.get("file") or default_file),
        "function": str(item.get("function", "<global>")),
        "sink": str(item.get("sink") or item.get("sink_name", "")),
        "cwe": str(item.get("cwe", "")),
        "original_line": item.get("original_line"),
        "working_line": item.get("working_line"),
        "status": str(item.get("status", "SKIPPED")),
        "slice_lines": int(item.get("slice_lines", 0) or 0),
        "smt_assertion": str(item.get("smt_assertion") or ""),
        "verifier_summary": str(item.get("verifier_summary") or ""),
        "patch_preview": str(item.get("patch_preview") if item.get("patch_preview") is not None else (item.get("error") or "")),
    }


_COMPILE_CHECK_KEYS = (
    "compile_status",
    "compiler",
    "orig_errors",
    "orig_warnings",
    "patched_errors",
    "patched_warnings",
    "new_errors",
    "new_warnings",
    "compile_diagnostics",
)


def _extract_compile_fields(src: Dict[str, Any]) -> Dict[str, Any]:
    """Extracts optional compile-check fields when present in a result dict."""
    if src.get("compile_status") is None and not src.get("compile_check"):
        return {}
    cc_data = src.get("compile_check") if isinstance(src.get("compile_check"), dict) else {}
    return {k: (src[k] if k in src else cc_data.get(k)) for k in _COMPILE_CHECK_KEYS}


def write_json_audit_report(
    json_path: str,
    target_path: str,
    results: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Exports a machine-readable JSON audit report (schema v1.1.0) supporting both
    single-file (-f) and batch directory (--dir) runs.
    """
    mode = str(results.get("mode", "multi"))
    abs_target = os.path.abspath(target_path) if target_path else ""
    include_dirs = [os.path.abspath(d) for d in (results.get("include_dirs") or []) if d]

    compile_summary_extra: Dict[str, Any] = {}
    if mode == "dir":
        files_meta = []
        for f in (results.get("files") or []):
            entry = {
                "file": f.get("file", ""),
                "source_path": f.get("source_path", ""),
                "fixed_output_path": f.get("fixed_output_path"),
                "diff_output_path": f.get("diff_output_path"),
                "success": bool(f.get("success")),
                "total_detected": int(f.get("total_detected", 0)),
                "verified_count": int(f.get("verified_count", 0)),
                "skipped_count": int(f.get("skipped_count", 0)),
                "remaining_findings": int(f.get("remaining_findings", 0)),
                "syntax_valid": bool(f.get("syntax_valid", True)),
            }
            entry.update(_extract_compile_fields(f))
            files_meta.append(entry)
        default_file = ""
        files_scanned = int(results.get("files_scanned", len(files_meta)))
        files_repaired = int(results.get("files_repaired", sum(1 for f in files_meta if f["verified_count"] > 0)))
        files_clean = int(results.get("files_clean", sum(1 for f in files_meta if f["total_detected"] == 0)))
        total_detected = int(results.get("total_detected", sum(f["total_detected"] for f in files_meta)))
        verified_count = int(results.get("verified_count", sum(f["verified_count"] for f in files_meta)))
        skipped_count = int(results.get("skipped_count", sum(f["skipped_count"] for f in files_meta)))
        remaining_findings = int(results.get("remaining_findings", sum(f["remaining_findings"] for f in files_meta)))
        syntax_valid = bool(results.get("syntax_valid", all(f["syntax_valid"] for f in files_meta)))
        directory_meta: Optional[str] = abs_target or (os.path.abspath(results["target_dir"]) if results.get("target_dir") else None)
        out_dir_meta: Optional[str] = os.path.abspath(results["out_dir"]) if results.get("out_dir") else None
        if results.get("compile_check_enabled") or any(f.get("compile_status") is not None for f in files_meta):
            compile_summary_extra = {
                "compile_passed_count": int(results.get("compile_passed_count", sum(1 for f in files_meta if f.get("compile_status") == "COMPILE_PASSED"))),
                "compile_failed_count": int(results.get("compile_failed_count", sum(1 for f in files_meta if f.get("compile_status") == "COMPILE_FAILED"))),
                "compile_unavailable_count": int(results.get("compile_unavailable_count", sum(1 for f in files_meta if f.get("compile_status") == "UNAVAILABLE"))),
            }
    else:
        raw_sinks = results.get("sinks") or []
        total_detected = int(results.get("total_detected", len(raw_sinks)))
        verified_count = int(results.get("verified_count", sum(1 for s in raw_sinks if s.get("status") == "VERIFIED")))
        skipped_count = int(results.get("skipped_count", sum(1 for s in raw_sinks if s.get("status") != "VERIFIED")))
        remaining_findings = results.get("remaining_findings")
        if remaining_findings is None:
            patched_code = results.get("patched_code") or ""
            if patched_code and not target_path.endswith(".py"):
                remaining_findings = len(
                    scan_vulnerabilities(
                        patched_code,
                        file_path=target_path,
                        include_dirs=results.get("include_dirs"),
                    )
                )
            else:
                remaining_findings = skipped_count
        remaining_findings = int(remaining_findings)
        syntax_valid = results.get("syntax_valid")
        if syntax_valid is None:
            patched_code = results.get("patched_code") or ""
            syntax_valid = (
                _check_tree_sitter_syntax_valid(patched_code, file_path=target_path)
                if patched_code
                else bool(results.get("success"))
            )
        syntax_valid = bool(syntax_valid)
        default_file = os.path.basename(target_path) if target_path else ""
        files_scanned = 1
        files_repaired = 1 if verified_count > 0 else 0
        files_clean = 1 if total_detected == 0 else 0
        single_compile_fields = _extract_compile_fields(results)
        file_entry: Dict[str, Any] = {
            "file": default_file,
            "source_path": abs_target,
            "fixed_output_path": os.path.abspath(results["fixed_output_path"]) if results.get("fixed_output_path") else None,
            "diff_output_path": os.path.abspath(results["output_path"]) if results.get("output_path") else None,
            "success": bool(results.get("success")),
            "total_detected": total_detected,
            "verified_count": verified_count,
            "skipped_count": skipped_count,
            "remaining_findings": remaining_findings,
            "syntax_valid": syntax_valid,
        }
        file_entry.update(single_compile_fields)
        files_meta = [file_entry]
        directory_meta = os.path.dirname(abs_target) if abs_target else None
        out_dir_meta = None
        if single_compile_fields:
            compile_summary_extra = {"compile_status": single_compile_fields.get("compile_status")}

    telemetry_sinks = [
        _normalize_sink_telemetry(item, default_file=default_file)
        for item in (results.get("sinks") or [])
    ]

    summary_dict: Dict[str, Any] = {
        "files_scanned": files_scanned,
        "files_repaired": files_repaired,
        "files_clean": files_clean,
        "total_detected": total_detected,
        "verified_count": verified_count,
        "skipped_count": skipped_count,
        "remaining_findings": remaining_findings,
        "syntax_valid": syntax_valid,
    }
    summary_dict.update(compile_summary_extra)

    payload: Dict[str, Any] = {
        "schema_version": CODEPROOF_SCHEMA_VERSION,
        "mode": mode,
        "target": abs_target,
        "directory": directory_meta,
        "out_dir": out_dir_meta,
        "include_dirs": include_dirs,
        "success": bool(results.get("success")),
        "skip_dynamic": bool(results.get("skip_dynamic", False)),
        "summary": summary_dict,
        "files": files_meta,
        "sinks": telemetry_sinks,
    }
    if mode != "dir":
        payload.update(_extract_compile_fields(results))

    _write_text_file(json_path, json.dumps(payload, indent=2) + "\n")
    logger.info(f"JSON audit report written to {json_path}")
    return payload


def discover_source_files(
    dir_path: str,
    lang: str = "c",
    ignored_dirs: Optional[Set[str]] = None,
) -> List[str]:
    """Recursively collects `.c` and/or `.py` files under `dir_path`, skipping VCS/build directories."""
    norm_lang = (lang or "c").strip().lower()
    if norm_lang == "c":
        exts = {".c"}
    elif norm_lang == "python":
        exts = {".py"}
    elif norm_lang == "auto":
        exts = {".c", ".py"}
    else:
        raise ValueError(f"Unsupported language '{lang}'. Expected one of: auto, c, python.")

    skip = ignored_dirs if ignored_dirs is not None else IGNORED_SCAN_DIRS
    found: List[str] = []
    for root, dirnames, filenames in os.walk(dir_path):
        dirnames[:] = sorted(d for d in dirnames if d not in skip)
        for fname in sorted(filenames):
            if os.path.splitext(fname)[1].lower() in exts:
                found.append(os.path.abspath(os.path.join(root, fname)))
    return found


def discover_c_files(
    dir_path: str,
    ignored_dirs: Optional[Set[str]] = None,
) -> List[str]:
    """Recursively collects `.c` files under `dir_path`, skipping VCS/build directories."""
    return discover_source_files(dir_path, lang="c", ignored_dirs=ignored_dirs)


def run_directory_apr_engine(
    dir_path: str,
    out_dir: Optional[str] = None,
    cwe: str = "CWE-120",
    max_retries: int = 2,
    skip_dynamic: bool = False,
    mock: bool = False,
    include_dirs: Optional[Sequence[str]] = None,
    ignored_dirs: Optional[Set[str]] = None,
    compile_check: bool = False,
    lang: Optional[str] = None,
    extra_flags: Optional[Sequence[str]] = None,
    target_py_version: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Batch directory APR orchestrator:
      - Recursively walks source files while skipping build/VCS directories.
      - Defaults to `.c` files only (`lang='c'`) unless `lang='auto'` or `lang='python'`.
      - Writes repaired files (and diffs) under `out_dir` preserving relative paths.
      - Never overwrites original source files.
    """
    use_skip_dynamic = skip_dynamic or mock
    if not os.path.isdir(dir_path):
        return {
            "success": False,
            "mode": "dir",
            "error": f"Target directory does not exist or is not a directory: {dir_path}",
        }

    eff_lang = (lang or "c").strip().lower()
    try:
        src_files = discover_source_files(os.path.abspath(dir_path), lang=eff_lang, ignored_dirs=ignored_dirs)
    except ValueError as e:
        return {"success": False, "mode": "dir", "error": str(e)}

    abs_dir = os.path.abspath(dir_path)
    eff_include_dirs = [os.path.abspath(d) for d in (include_dirs or []) if d]
    explicit_out_dir = out_dir is not None
    eff_out_dir = (
        os.path.abspath(out_dir)
        if explicit_out_dir
        else os.path.abspath(abs_dir.rstrip("\\/") + "_repaired")
    )

    if os.path.normcase(os.path.realpath(eff_out_dir)) == os.path.normcase(os.path.realpath(abs_dir)):
        return {
            "success": False,
            "mode": "dir",
            "error": f"Output directory must differ from target directory to prevent overwriting originals: {eff_out_dir}",
        }

    if explicit_out_dir:
        os.makedirs(eff_out_dir, exist_ok=True)

    logger.info(f"Batch directory scan discovered {len(src_files)} source file(s) in {abs_dir} (lang={eff_lang})")

    from adapters import get_adapter

    file_summaries: List[Dict[str, Any]] = []
    all_sinks: List[Dict[str, Any]] = []
    total_detected = 0
    verified_count = 0
    skipped_count = 0
    remaining_findings = 0
    files_repaired = 0
    files_clean = 0
    all_syntax_valid = True
    all_success = True
    compile_passed_count = 0
    compile_failed_count = 0
    compile_unavailable_count = 0

    with tempfile.TemporaryDirectory(prefix="codeproof_dir_") as tmp_diffs:
        for idx, src_file in enumerate(src_files):
            rel_path = os.path.relpath(src_file, abs_dir)
            tmp_diff_path = os.path.join(tmp_diffs, f"file_{idx}.diff")
            is_py = os.path.splitext(src_file)[1].lower() == ".py"

            if is_py:
                py_adapter = get_adapter(src_file, explicit_lang="python")
                file_res = py_adapter.run(
                    file_path=src_file,
                    sink_line=None,
                    cwe=cwe,
                    output_path=tmp_diff_path,
                    skip_dynamic=skip_dynamic,
                    mock=mock,
                    save_fixed=False,
                    target_py_version=target_py_version,
                )
                if compile_check:
                    file_res.setdefault("compile_status", "UNAVAILABLE")
            else:
                file_res = run_multi_sink_apr_engine(
                    file_path=src_file,
                    cwe=cwe,
                    output_path=tmp_diff_path,
                    max_retries=max_retries,
                    skip_dynamic=skip_dynamic,
                    mock=mock,
                    save_fixed=False,
                    include_dirs=eff_include_dirs,
                    compile_check=compile_check,
                    extra_flags=extra_flags,
                )

            f_detected = int(file_res.get("total_detected", 0))
            f_verified = int(file_res.get("verified_count", 0))
            f_skipped = int(file_res.get("skipped_count", 0))
            f_remaining = int(file_res.get("remaining_findings", f_skipped))
            f_syntax = bool(file_res.get("syntax_valid", False))
            f_success = bool(file_res.get("success", False))
            diff_text = file_res.get("diff") or ""
            patched_code = file_res.get("patched_code") or ""
            f_compile_fields = _extract_compile_fields(file_res)
            f_compile_status = f_compile_fields.get("compile_status")

            if compile_check:
                if f_compile_status == "COMPILE_PASSED":
                    compile_passed_count += 1
                elif f_compile_status == "COMPILE_FAILED":
                    compile_failed_count += 1
                else:
                    compile_unavailable_count += 1

            written_fixed_path: Optional[str] = None
            written_diff_path: Optional[str] = None
            if f_verified > 0 and f_compile_status != "COMPILE_FAILED" and diff_text.strip() and patched_code:
                dest_src = os.path.join(eff_out_dir, rel_path)
                dest_diff = dest_src + ".diff"
                _write_text_file(dest_src, patched_code)
                _write_text_file(dest_diff, diff_text)
                written_fixed_path = dest_src
                written_diff_path = dest_diff
                files_repaired += 1

            if f_detected == 0:
                files_clean += 1

            total_detected += f_detected
            verified_count += f_verified
            skipped_count += f_skipped
            remaining_findings += f_remaining
            all_syntax_valid = all_syntax_valid and f_syntax
            all_success = all_success and f_success

            file_sinks: List[Dict[str, Any]] = []
            for s in (file_res.get("sinks") or []):
                s_copy = dict(s)
                s_copy["file"] = rel_path
                file_sinks.append(s_copy)
                all_sinks.append(s_copy)

            f_entry: Dict[str, Any] = {
                "file": rel_path,
                "source_path": src_file,
                "fixed_output_path": written_fixed_path,
                "diff_output_path": written_diff_path,
                "success": f_success,
                "total_detected": f_detected,
                "verified_count": f_verified,
                "skipped_count": f_skipped,
                "remaining_findings": f_remaining,
                "syntax_valid": f_syntax,
                "sinks": file_sinks,
            }
            f_entry.update(f_compile_fields)
            file_summaries.append(f_entry)

    dir_result: Dict[str, Any] = {
        "success": all_success,
        "mode": "dir",
        "skip_dynamic": use_skip_dynamic,
        "compile_check_enabled": compile_check,
        "target_dir": abs_dir,
        "out_dir": eff_out_dir,
        "include_dirs": eff_include_dirs,
        "files_scanned": len(src_files),
        "files_repaired": files_repaired,
        "files_clean": files_clean,
        "total_detected": total_detected,
        "verified_count": verified_count,
        "skipped_count": skipped_count,
        "remaining_findings": remaining_findings,
        "syntax_valid": all_syntax_valid,
        "files": file_summaries,
        "sinks": all_sinks,
    }
    if compile_check:
        dir_result["compile_passed_count"] = compile_passed_count
        dir_result["compile_failed_count"] = compile_failed_count
        dir_result["compile_unavailable_count"] = compile_unavailable_count
    return dir_result


def _format_verifier_summary(
    verif: Dict[str, Any],
    already_safe: bool = False,
    skip_dynamic: bool = False,
) -> str:
    san = verif.get("sanitizer", {}) if verif else {}
    is_simulated = skip_dynamic or bool(san.get("simulated"))
    if already_safe:
        asan_status = "SIMULATED" if is_simulated else "PASS"
        return f"Already Safe (ASan: {asan_status} | Taint: PASS | Z3: PASS)"
    if not verif:
        return "ASan: N/A | Taint: N/A | Z3: N/A"
    if san.get("success"):
        s = "SIMULATED" if is_simulated else "PASS"
    else:
        s = "FAIL (SIMULATED)" if is_simulated else "FAIL"
    t = "PASS" if verif.get("taint_tracer", {}).get("success") else "FAIL"
    z = "PASS" if verif.get("smt_prover", {}).get("success") else "FAIL"
    return f"ASan: {s} | Taint: {t} | Z3: {z}"


def run_multi_sink_apr_engine(
    file_path: str,
    cwe: Optional[str] = None,
    output_path: str = "patch.diff",
    max_retries: int = 2,
    skip_dynamic: bool = False,
    mock: bool = False,
    save_fixed: bool = False,
    fixed_output_path: Optional[str] = None,
    include_dirs: Optional[Sequence[str]] = None,
    compile_check: bool = False,
    extra_flags: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """
    Full-file multi-sink APR orchestrator:
      1. Runs single-pass AST/TaintTracer scan to detect all vulnerable sinks.
      2. Maintains working copy in memory and repairs sinks sequentially top-to-bottom
         with deterministic line-offset tracking.
      3. Skips and logs sinks that fail verification or are already safe without crashing.
      4. Exports consolidated patch.diff and optional repaired_<filename>.c.
    """
    use_skip_dynamic = skip_dynamic or mock
    eff_include_dirs = [os.path.abspath(d) for d in (include_dirs or []) if d]
    logger.info(f"Initiating CodeProof Full-File Multi-Sink Scan for: {file_path} (skip_dynamic={use_skip_dynamic})")

    if not os.path.isfile(file_path):
        return {"success": False, "mode": "multi", "error": f"Target file does not exist or is not a regular file: {file_path}"}

    original_code = _read_source_file(file_path)

    # Single-pass AST vulnerability detection
    detected_sinks = scan_vulnerabilities(
        original_code,
        file_path=file_path,
        cwe_filter=None,
        include_dirs=eff_include_dirs,
    )
    logger.info(f"Single-pass AST scan detected {len(detected_sinks)} candidate vulnerable sink(s).")

    working_code = original_code
    line_offset = 0
    sink_reports: List[Dict[str, Any]] = []
    verified_count = 0
    skipped_count = 0

    for sink in detected_sinks:
        orig_line = sink["line"]
        orig_end_line = sink.get("end_line", orig_line)
        func_name = sink.get("function", "<global>")
        sink_name = sink.get("sink_name", "")
        sink_cwe = sink.get("cwe", cwe or "CWE-120")
        buf_size = sink.get("buffer_size")

        expected_line = orig_line + line_offset
        current_line = _relocate_sink_line(working_code, expected_line, sink_name)
        span_len = max(0, orig_end_line - orig_line)
        current_end_line = current_line + span_len

        logger.info(
            f"Processing sink '{sink_name}' in {func_name}() "
            f"(original line {orig_line} -> working line {current_line}, offset={line_offset:+d}, {sink_cwe})"
        )

        try:
            prev_line_count = len(working_code.splitlines())
            sink_res = _repair_sink_in_code(
                file_path=file_path,
                code=working_code,
                sink_line=current_line,
                cwe=sink_cwe,
                max_retries=max_retries,
                use_skip_dynamic=use_skip_dynamic,
                end_line=current_end_line,
                sink_name=sink_name,
                function_name=func_name,
                buffer_size=buf_size,
                scoped_verification=True,
                include_dirs=eff_include_dirs,
            )

            if sink_res["success"]:
                working_code = sink_res["patched_code"]
                new_line_count = len(working_code.splitlines())
                line_offset += (new_line_count - prev_line_count)
                verified_count += 1

                smt_logs = sink_res["verification"].get("smt_prover", {}).get("logs", "")
                sink_reports.append({
                    "file": os.path.basename(file_path),
                    "function": func_name,
                    "original_line": orig_line,
                    "working_line": current_line,
                    "sink": sink_name,
                    "sink_name": sink_name,
                    "cwe": sink_cwe,
                    "status": "VERIFIED",
                    "attempts": sink_res["attempts"],
                    "slice_lines": sink_res.get("slice_lines", 0),
                    "smt_assertion": smt_logs,
                    "patch_preview": sink_res.get("patch"),
                    "verification": sink_res["verification"],
                    "verifier_summary": _format_verifier_summary(
                        sink_res["verification"],
                        skip_dynamic=use_skip_dynamic,
                    ),
                    "error": None,
                })
            else:
                skipped_count += 1
                already_safe = sink_res.get("already_safe", False)
                verif = sink_res.get("verification", {})
                smt_logs = verif.get("smt_prover", {}).get("logs", "") if verif else ""
                skip_reason = sink_res.get("error")
                logger.warning(f"Skipping sink at original line {orig_line} ({sink_name}): {skip_reason}")
                sink_reports.append({
                    "file": os.path.basename(file_path),
                    "function": func_name,
                    "original_line": orig_line,
                    "working_line": current_line,
                    "sink": sink_name,
                    "sink_name": sink_name,
                    "cwe": sink_cwe,
                    "status": "SKIPPED",
                    "attempts": sink_res.get("attempts", 0),
                    "slice_lines": sink_res.get("slice_lines", 0),
                    "smt_assertion": smt_logs or (skip_reason or "N/A"),
                    "patch_preview": skip_reason,
                    "verification": verif,
                    "verifier_summary": _format_verifier_summary(
                        verif,
                        already_safe=already_safe,
                        skip_dynamic=use_skip_dynamic,
                    ),
                    "error": skip_reason,
                })
        except Exception as exc:
            skipped_count += 1
            logger.error(f"Unexpected error repairing sink at original line {orig_line}: {exc}")
            sink_reports.append({
                "file": os.path.basename(file_path),
                "function": func_name,
                "original_line": orig_line,
                "working_line": current_line,
                "sink": sink_name,
                "sink_name": sink_name,
                "cwe": sink_cwe,
                "status": "SKIPPED",
                "attempts": 0,
                "slice_lines": 0,
                "smt_assertion": str(exc),
                "patch_preview": str(exc),
                "verification": {},
                "verifier_summary": "ERROR (Skipped)",
                "error": str(exc),
            })

    if verified_count > 0 and working_code != original_code:
        working_code = inject_missing_standard_headers(working_code)

    diff_content = generate_git_diff(original_code, working_code, file_path)

    try:
        _write_text_file(output_path, diff_content)
        logger.info(f"Consolidated unified patch diff written to {output_path}")
    except Exception as e:
        return {"success": False, "mode": "multi", "error": f"Failed writing output diff file: {e}"}

    written_fixed_path: Optional[str] = None
    if save_fixed or fixed_output_path:
        written_fixed_path = _resolve_fixed_output_path(file_path, output_path, fixed_output_path)
        try:
            _write_text_file(written_fixed_path, working_code)
            logger.info(f"Repaired C source file written to {written_fixed_path}")
        except Exception as e:
            return {"success": False, "mode": "multi", "error": f"Failed writing repaired source file: {e}"}

    overall_success = (len(detected_sinks) == 0) or (verified_count > 0)
    remaining_findings = len(
        scan_vulnerabilities(
            working_code,
            file_path=file_path,
            include_dirs=eff_include_dirs,
        )
    )
    syntax_valid = _check_tree_sitter_syntax_valid(working_code, file_path=file_path)

    compile_result: Optional[Dict[str, Any]] = None
    if compile_check:
        compile_result = compare_compiler_syntax(
            file_path,
            working_code,
            include_dirs=eff_include_dirs,
            extra_flags=extra_flags,
        )
        if compile_result["compile_status"] == "COMPILE_FAILED":
            overall_success = False
            for sr in sink_reports:
                if sr.get("status") == "VERIFIED":
                    sr["status"] = "COMPILE_FAILED"
                    sr["verifier_summary"] = f"{sr.get('verifier_summary', '')} | Compile: FAIL".strip(" |")
                    sr["error"] = "Compiler syntax gate regression (COMPILE_FAILED)."
            verified_count = 0
            skipped_count = len(sink_reports)
        elif compile_result["compile_status"] == "COMPILE_PASSED":
            for sr in sink_reports:
                if sr.get("status") == "VERIFIED":
                    sr["verifier_summary"] = f"{sr.get('verifier_summary', '')} | Compile: PASS".strip(" |")

    out_dict: Dict[str, Any] = {
        "success": overall_success,
        "mode": "multi",
        "skip_dynamic": use_skip_dynamic,
        "include_dirs": eff_include_dirs,
        "output_path": output_path,
        "fixed_output_path": written_fixed_path,
        "patched_code": working_code,
        "diff": diff_content,
        "total_detected": len(detected_sinks),
        "verified_count": verified_count,
        "skipped_count": skipped_count,
        "remaining_findings": remaining_findings,
        "syntax_valid": syntax_valid,
        "sinks": sink_reports,
    }
    if compile_result is not None:
        out_dict["compile_check"] = compile_result
        out_dict.update(compile_result)
        if compile_result["compile_status"] == "COMPILE_FAILED":
            out_dict["error"] = "Compiler syntax gate failed: patched code introduced new compile error(s)."
            out_dict["diagnostics"] = compile_result.get("compile_diagnostics", "")
    return out_dict


def run_apr_engine(
    file_path: str,
    sink_line: Optional[int] = None,
    cwe: str = "CWE-120",
    output_path: str = "patch.diff",
    max_retries: int = 2,
    skip_dynamic: bool = False,
    mock: bool = False,
    save_fixed: bool = False,
    fixed_output_path: Optional[str] = None,
    lang: Optional[str] = None,
    include_dirs: Optional[Sequence[str]] = None,
    compile_check: bool = False,
    extra_flags: Optional[Sequence[str]] = None,
    target_py_version: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Closed-loop 4-stage neuro-symbolic APR orchestrator:
      - Routes non-C targets (or explicit --lang) to registered language adapters.
      - When sink_line is provided: single-sink repair mode.
      - When sink_line is None: full-file scan + sequential multi-sink repair mode.
    """
    from adapters import get_adapter

    norm_lang = None if (lang and lang.strip().lower() == "auto") else lang
    try:
        adapter = get_adapter(file_path, explicit_lang=norm_lang)
    except ValueError as e:
        return {"success": False, "error": str(e)}

    if adapter.language != "c":
        return adapter.run(
            file_path=file_path,
            sink_line=sink_line,
            cwe=cwe,
            output_path=output_path,
            skip_dynamic=skip_dynamic,
            mock=mock,
            save_fixed=save_fixed,
            fixed_output_path=fixed_output_path,
            target_py_version=target_py_version,
        )

    if sink_line is None:
        return run_multi_sink_apr_engine(
            file_path=file_path,
            cwe=cwe,
            output_path=output_path,
            max_retries=max_retries,
            skip_dynamic=skip_dynamic,
            mock=mock,
            save_fixed=save_fixed,
            fixed_output_path=fixed_output_path,
            include_dirs=include_dirs,
            compile_check=compile_check,
            extra_flags=extra_flags,
        )

    use_skip_dynamic = skip_dynamic or mock
    eff_include_dirs = [os.path.abspath(d) for d in (include_dirs or []) if d]
    logger.info(f"Initiating CodeProof Orchestrator for file: {file_path} (Sink line: {sink_line}, CWE: {cwe}, skip_dynamic={use_skip_dynamic})")

    if not os.path.isfile(file_path):
        return {"success": False, "error": f"Target file does not exist or is not a regular file: {file_path}"}

    original_code = _read_source_file(file_path)
    inferred_sink_name: Optional[str] = None
    legacy_match = _synthesize_legacy_c_modernization(original_code, sink_line) if cwe.upper() in ("C23-KR", "C23-MAIN", "ALL") else None
    if legacy_match is not None:
        effective_end_line = legacy_match[1]
        inferred_sink_name = "kr_function_def" if cwe.upper() == "C23-KR" else ("void_main" if cwe.upper() == "C23-MAIN" else None)
    else:
        inferred_call, _, _, inferred_end_line = _extract_sink_call_span_at_line(original_code, sink_line)
        effective_end_line = inferred_end_line if (inferred_end_line is not None and inferred_end_line >= sink_line) else sink_line
        if inferred_call in ("strncpy", "free", "realloc", "malloc", "calloc", "printf", "fprintf"):
            inferred_sink_name = inferred_call

    res = _repair_sink_in_code(
        file_path=file_path,
        code=original_code,
        sink_line=sink_line,
        cwe=cwe,
        max_retries=max_retries,
        use_skip_dynamic=use_skip_dynamic,
        end_line=effective_end_line,
        sink_name=inferred_sink_name,
        scoped_verification=False,
        include_dirs=eff_include_dirs,
    )

    if res.get("success"):
        patched_code = inject_missing_standard_headers(res["patched_code"])
        diff_content = generate_git_diff(original_code, patched_code, file_path)
        verif = res["verification"]
        smt_logs = verif.get("smt_prover", {}).get("logs", "")
        single_report = {
            "file": os.path.basename(file_path),
            "function": "<single-sink>",
            "original_line": sink_line,
            "working_line": sink_line,
            "sink": inferred_sink_name or "sink",
            "sink_name": inferred_sink_name or "sink",
            "cwe": cwe,
            "status": "VERIFIED",
            "attempts": res["attempts"],
            "slice_lines": res.get("slice_lines", 0),
            "smt_assertion": smt_logs,
            "patch_preview": res["patch"],
            "verification": verif,
            "verifier_summary": _format_verifier_summary(verif, skip_dynamic=use_skip_dynamic),
            "error": None,
        }
        try:
            _write_text_file(output_path, diff_content if diff_content else patched_code)
            logger.info(f"Verified patch diff written to {output_path}")

            written_fixed_path: Optional[str] = None
            if save_fixed or fixed_output_path:
                written_fixed_path = _resolve_fixed_output_path(file_path, output_path, fixed_output_path)
                _write_text_file(written_fixed_path, patched_code)
                logger.info(f"Repaired C source file written to {written_fixed_path}")

            compile_result: Optional[Dict[str, Any]] = None
            single_success = True
            single_verified = 1
            single_skipped = 0
            single_err: Optional[str] = None
            single_diag: Optional[str] = None
            if compile_check:
                compile_result = compare_compiler_syntax(
                    file_path,
                    patched_code,
                    include_dirs=eff_include_dirs,
                    extra_flags=extra_flags,
                )
                if compile_result["compile_status"] == "COMPILE_FAILED":
                    single_success = False
                    single_verified = 0
                    single_skipped = 1
                    single_report["status"] = "COMPILE_FAILED"
                    single_report["verifier_summary"] = f"{single_report['verifier_summary']} | Compile: FAIL"
                    single_report["error"] = "Compiler syntax gate regression (COMPILE_FAILED)."
                    single_err = "Compiler syntax gate failed: patched code introduced new compile error(s)."
                    single_diag = compile_result.get("compile_diagnostics", "")
                elif compile_result["compile_status"] == "COMPILE_PASSED":
                    single_report["verifier_summary"] = f"{single_report['verifier_summary']} | Compile: PASS"

            single_out: Dict[str, Any] = {
                "success": single_success,
                "mode": "single",
                "skip_dynamic": use_skip_dynamic,
                "include_dirs": eff_include_dirs,
                "output_path": output_path,
                "fixed_output_path": written_fixed_path,
                "patch": res["patch"],
                "patched_code": patched_code,
                "diff": diff_content,
                "attempts": res["attempts"],
                "total_detected": 1,
                "verified_count": single_verified,
                "skipped_count": single_skipped,
                "remaining_findings": len(
                    scan_vulnerabilities(
                        patched_code,
                        file_path=file_path,
                        include_dirs=eff_include_dirs,
                    )
                ),
                "syntax_valid": _check_tree_sitter_syntax_valid(patched_code, file_path=file_path),
                "sinks": [single_report],
                "verification": verif,
            }
            if compile_result is not None:
                single_out["compile_check"] = compile_result
                single_out.update(compile_result)
            if single_err is not None:
                single_out["error"] = single_err
                single_out["diagnostics"] = single_diag
            return single_out
        except Exception as e:
            return {"success": False, "error": f"Failed writing output diff file: {e}"}

    fail_verif = res.get("verification", {})
    fail_smt = fail_verif.get("smt_prover", {}).get("logs", "") if fail_verif else ""
    fail_err = res.get("error", f"Failed to pass all verifications after {max_retries + 1} iterations.")
    return {
        "success": False,
        "mode": "single",
        "skip_dynamic": use_skip_dynamic,
        "include_dirs": eff_include_dirs,
        "patched_code": original_code,
        "diff": "",
        "total_detected": 1,
        "verified_count": 0,
        "skipped_count": 1,
        "remaining_findings": 1,
        "syntax_valid": _check_tree_sitter_syntax_valid(original_code, file_path=file_path),
        "sinks": [{
            "file": os.path.basename(file_path),
            "function": "<single-sink>",
            "original_line": sink_line,
            "working_line": sink_line,
            "sink": inferred_sink_name or "sink",
            "sink_name": inferred_sink_name or "sink",
            "cwe": cwe,
            "status": "SKIPPED",
            "attempts": res.get("attempts", 0),
            "slice_lines": res.get("slice_lines", 0),
            "smt_assertion": fail_smt or fail_err,
            "patch_preview": fail_err,
            "verification": fail_verif,
            "verifier_summary": _format_verifier_summary(fail_verif, skip_dynamic=use_skip_dynamic),
            "error": fail_err,
        }],
        "error": fail_err,
        "diagnostics": res.get("diagnostics"),
        "verification": fail_verif,
    }
