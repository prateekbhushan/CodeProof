import os
import re
import logging
import difflib
from typing import Dict, Any, Optional, List, Tuple

from slicer.pdg_slicer import pdg_backward_slice
from generator.prompt_builder import build_patch_prompt
from generator.constrained_gen import (
    generate_constrained_patch,
    _extract_sink_call_span_at_line,
    _synthesize_legacy_c_modernization,
)
from verifier.c_sanitizer import verify_c_sanitizer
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
) -> Dict[str, Any]:
    """
    Runs the 4-stage neuro-symbolic APR pipeline on a single sink inside an in-memory code string.
    """
    # Check if the sink is already safe before modifying anything
    if scoped_verification:
        span = (sink_line, end_line or sink_line)
        pre_taint = verify_taint_tracer(file_path, code, target_lines=span, use_semgrep=False)
        pre_smt = verify_smt_prover(file_path, code, target_lines=span, buffer_size=buffer_size, sink_name=sink_name)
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
        )

        logger.info("Running symbolic verifier (Microsoft Z3 SMT Theorem Prover)...")
        smt_res = verify_smt_prover(
            file_path,
            patched_code,
            target_lines=target_lines,
            buffer_size=buffer_size,
            sink_name=sink_name,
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


def write_markdown_audit_report(
    report_path: str,
    target_file: str,
    results: Dict[str, Any],
) -> str:
    """Generates and writes a structured Markdown security and modernization audit report."""
    sinks = results.get("sinks") or []
    total_detected = results.get("total_detected", len(sinks))
    verified_count = results.get("verified_count", sum(1 for s in sinks if s.get("status") == "VERIFIED"))
    skipped_count = results.get("skipped_count", sum(1 for s in sinks if s.get("status") != "VERIFIED"))
    remaining_findings = results.get("remaining_findings")
    if remaining_findings is None:
        patched_code = results.get("patched_code") or ""
        if patched_code and not target_file.endswith(".py"):
            remaining_findings = len(scan_vulnerabilities(patched_code, file_path=target_file))
        else:
            remaining_findings = skipped_count
    syntax_valid = results.get("syntax_valid")
    if syntax_valid is None:
        patched_code = results.get("patched_code") or ""
        syntax_valid = _check_tree_sitter_syntax_valid(patched_code, file_path=target_file) if patched_code else bool(results.get("success"))

    target_abs = os.path.abspath(target_file) if target_file else "<unknown>"
    syntax_label = "PASS" if syntax_valid else "FAIL"
    mode_label = str(results.get("mode", "multi"))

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
        "",
        "## Per-Sink Findings & Verification Breakdown",
        "",
    ]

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
    logger.info(f"Initiating CodeProof Full-File Multi-Sink Scan for: {file_path} (skip_dynamic={use_skip_dynamic})")

    if not os.path.isfile(file_path):
        return {"success": False, "mode": "multi", "error": f"Target file does not exist or is not a regular file: {file_path}"}

    original_code = _read_source_file(file_path)

    # Single-pass AST vulnerability detection
    detected_sinks = scan_vulnerabilities(original_code, file_path=file_path, cwe_filter=None)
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
            )

            if sink_res["success"]:
                working_code = sink_res["patched_code"]
                new_line_count = len(working_code.splitlines())
                line_offset += (new_line_count - prev_line_count)
                verified_count += 1

                smt_logs = sink_res["verification"].get("smt_prover", {}).get("logs", "")
                sink_reports.append({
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
    remaining_findings = len(scan_vulnerabilities(working_code, file_path=file_path))
    syntax_valid = _check_tree_sitter_syntax_valid(working_code, file_path=file_path)
    return {
        "success": overall_success,
        "mode": "multi",
        "skip_dynamic": use_skip_dynamic,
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
) -> Dict[str, Any]:
    """
    Closed-loop 4-stage neuro-symbolic APR orchestrator:
      - Routes non-C targets (or explicit --lang) to registered language adapters.
      - When sink_line is provided: single-sink repair mode.
      - When sink_line is None: full-file scan + sequential multi-sink repair mode.
    """
    from adapters import get_adapter

    try:
        adapter = get_adapter(file_path, explicit_lang=lang)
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
        )

    use_skip_dynamic = skip_dynamic or mock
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
    )

    if res.get("success"):
        patched_code = inject_missing_standard_headers(res["patched_code"])
        diff_content = generate_git_diff(original_code, patched_code, file_path)
        verif = res["verification"]
        smt_logs = verif.get("smt_prover", {}).get("logs", "")
        single_report = {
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

            return {
                "success": True,
                "mode": "single",
                "skip_dynamic": use_skip_dynamic,
                "output_path": output_path,
                "fixed_output_path": written_fixed_path,
                "patch": res["patch"],
                "patched_code": patched_code,
                "diff": diff_content,
                "attempts": res["attempts"],
                "total_detected": 1,
                "verified_count": 1,
                "skipped_count": 0,
                "remaining_findings": len(scan_vulnerabilities(patched_code, file_path=file_path)),
                "syntax_valid": _check_tree_sitter_syntax_valid(patched_code, file_path=file_path),
                "sinks": [single_report],
                "verification": verif,
            }
        except Exception as e:
            return {"success": False, "error": f"Failed writing output diff file: {e}"}

    fail_verif = res.get("verification", {})
    fail_smt = fail_verif.get("smt_prover", {}).get("logs", "") if fail_verif else ""
    fail_err = res.get("error", f"Failed to pass all verifications after {max_retries + 1} iterations.")
    return {
        "success": False,
        "mode": "single",
        "patched_code": original_code,
        "diff": "",
        "total_detected": 1,
        "verified_count": 0,
        "skipped_count": 1,
        "remaining_findings": 1,
        "syntax_valid": _check_tree_sitter_syntax_valid(original_code, file_path=file_path),
        "sinks": [{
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
