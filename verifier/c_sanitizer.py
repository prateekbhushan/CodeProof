import os
import re
import shutil
import subprocess
import tempfile
import logging
from typing import Dict, Any, List, Optional, Sequence, Tuple

from verifier.taint_tracer import scan_vulnerabilities, resolve_buffer_capacity_for_target

logger = logging.getLogger("CodeProof.Verifier.CSanitizer")

_DOCKER_AVAILABLE: Optional[bool] = None
_HOST_COMPILER_CHECKED: bool = False
_HOST_COMPILER: Optional[str] = None


def reset_sanitizer_cache() -> None:
    """Resets cached Docker and host compiler availability flags."""
    global _DOCKER_AVAILABLE, _HOST_COMPILER_CHECKED, _HOST_COMPILER
    _DOCKER_AVAILABLE = None
    _HOST_COMPILER_CHECKED = False
    _HOST_COMPILER = None


def is_docker_available() -> bool:
    """Checks if Docker CLI is available and daemon is running with a strict timeout (cached)."""
    global _DOCKER_AVAILABLE
    if _DOCKER_AVAILABLE is not None:
        return _DOCKER_AVAILABLE

    if shutil.which("docker") is None:
        _DOCKER_AVAILABLE = False
        return False
    try:
        res = subprocess.run(
            ["docker", "info"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            timeout=3.0,
        )
        _DOCKER_AVAILABLE = res.returncode == 0
    except Exception:
        _DOCKER_AVAILABLE = False
    return _DOCKER_AVAILABLE


def get_host_compiler() -> Optional[str]:
    """Finds clang or gcc on PATH (cached)."""
    global _HOST_COMPILER_CHECKED, _HOST_COMPILER
    if not _HOST_COMPILER_CHECKED:
        _HOST_COMPILER = shutil.which("clang") or shutil.which("gcc")
        _HOST_COMPILER_CHECKED = True
    return _HOST_COMPILER


def _build_include_flags(
    source_path: str = "",
    include_dirs: Optional[Sequence[str]] = None,
) -> List[str]:
    """Builds deduplicated -I flags for the source file's directory and extra include dirs."""
    flags: List[str] = []
    seen = set()
    candidates: List[str] = []
    if source_path:
        candidates.append(os.path.dirname(os.path.abspath(source_path)))
    for inc_d in (include_dirs or []):
        if inc_d:
            candidates.append(os.path.abspath(inc_d))
    for d in candidates:
        norm = os.path.normcase(os.path.realpath(d))
        if norm not in seen and os.path.isdir(d):
            seen.add(norm)
            flags.extend(["-I", d])
    return flags


def _parse_compiler_diagnostics(stderr_text: str, returncode: int) -> Tuple[int, int]:
    """Counts compiler error and warning diagnostics from clang/gcc stderr output."""
    err_matches = re.findall(r'(?im)(?:^|\n)[^\n]*:\s*(?:fatal\s+)?error:', stderr_text)
    warn_matches = re.findall(r'(?im)(?:^|\n)[^\n]*:\s*warning:', stderr_text)
    errors = len(err_matches)
    warnings = len(warn_matches)
    if returncode != 0 and errors == 0:
        errors = 1
    return errors, warnings


def _run_compiler_syntax_check_with_cc(
    cc: str,
    source_path: str,
    include_dirs: Optional[Sequence[str]] = None,
    extra_flags: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Runs `<cc> -fsyntax-only -Wall -Wextra` on `source_path` and returns parsed counts/logs."""
    abs_src = os.path.abspath(source_path)
    cmd = [
        cc,
        "-fsyntax-only",
        "-Wall",
        "-Wextra",
        *(list(extra_flags) if extra_flags else []),
        *_build_include_flags(abs_src, include_dirs=include_dirs),
        abs_src,
    ]
    try:
        res = run_cmd(cmd, timeout=15.0)
        stderr_text = (res.stderr or "") if (res.stderr or "").strip() else (res.stdout or "")
        errors, warnings = _parse_compiler_diagnostics(stderr_text, res.returncode)
        status = "PASSED" if (res.returncode == 0 and errors == 0) else "FAILED"
        return {
            "status": status,
            "compiler": cc,
            "errors": errors,
            "warnings": warnings,
            "diagnostics": stderr_text.strip(),
        }
    except (subprocess.TimeoutExpired, OSError, Exception) as e:
        return {
            "status": "FAILED",
            "compiler": cc,
            "errors": 1,
            "warnings": 0,
            "diagnostics": f"Compiler syntax check failed: {e}",
        }


def run_compiler_syntax_check(
    source_path: str,
    include_dirs: Optional[Sequence[str]] = None,
    compiler: Optional[str] = None,
    extra_flags: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """
    Runs a real compiler syntax & warning check (`-fsyntax-only -Wall -Wextra`).
    Probes `clang` then `gcc` via `shutil.which` unless `compiler` is explicitly specified.
    Returns `status="UNAVAILABLE"` cleanly if no compiler is installed.
    """
    if compiler is not None:
        cc = shutil.which(compiler)
    else:
        cc = shutil.which("clang") or shutil.which("gcc")

    if not cc:
        return {
            "status": "UNAVAILABLE",
            "compiler": None,
            "errors": 0,
            "warnings": 0,
            "diagnostics": "",
        }

    return _run_compiler_syntax_check_with_cc(
        cc,
        source_path,
        include_dirs=include_dirs,
        extra_flags=extra_flags,
    )


def compare_compiler_syntax(
    orig_path: str,
    patched_code: str,
    include_dirs: Optional[Sequence[str]] = None,
    compiler: Optional[str] = None,
    extra_flags: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """
    Compares compiler `-fsyntax-only -Wall -Wextra` results between `orig_path` and
    in-memory `patched_code` (written to a temporary file cleaned up in `finally`).

    Flags `COMPILE_FAILED` if the original compiled with 0 errors and the patched
    code introduces >= 1 error; otherwise `COMPILE_PASSED` (or `UNAVAILABLE`).
    """
    if compiler is not None:
        cc = shutil.which(compiler)
    else:
        cc = shutil.which("clang") or shutil.which("gcc")

    if not cc:
        return {
            "compile_status": "UNAVAILABLE",
            "compiler": None,
            "orig_errors": 0,
            "orig_warnings": 0,
            "patched_errors": 0,
            "patched_warnings": 0,
            "new_errors": 0,
            "new_warnings": 0,
            "compile_diagnostics": "",
        }

    orig_abs = os.path.abspath(orig_path)
    orig_dir = os.path.dirname(orig_abs)
    eff_inc_dirs: List[str] = [orig_dir, *(d for d in (include_dirs or []) if d)]

    orig_res = _run_compiler_syntax_check_with_cc(
        cc,
        orig_abs,
        include_dirs=eff_inc_dirs,
        extra_flags=extra_flags,
    )

    ext = os.path.splitext(orig_path)[1] or ".c"
    tmp_path: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=ext,
            prefix="codeproof_cc_",
            delete=False,
            encoding="utf-8",
        ) as tmp:
            tmp.write(patched_code)
            tmp_path = tmp.name

        patched_res = _run_compiler_syntax_check_with_cc(
            cc,
            tmp_path,
            include_dirs=eff_inc_dirs,
            extra_flags=extra_flags,
        )
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    orig_errors = int(orig_res["errors"])
    orig_warnings = int(orig_res["warnings"])
    patched_errors = int(patched_res["errors"])
    patched_warnings = int(patched_res["warnings"])
    new_errors = max(0, patched_errors - orig_errors)
    new_warnings = max(0, patched_warnings - orig_warnings)

    if orig_errors == 0 and patched_errors >= 1:
        compile_status = "COMPILE_FAILED"
    else:
        compile_status = "COMPILE_PASSED"

    return {
        "compile_status": compile_status,
        "compiler": cc,
        "orig_errors": orig_errors,
        "orig_warnings": orig_warnings,
        "patched_errors": patched_errors,
        "patched_warnings": patched_warnings,
        "new_errors": new_errors,
        "new_warnings": new_warnings,
        "compile_diagnostics": patched_res["diagnostics"] if patched_res["diagnostics"] else "",
    }


def run_cmd(cmd: list, timeout: float = 5.0) -> subprocess.CompletedProcess:
    """Executes a command with a strict timeout and DEVNULL stdin to prevent hangs."""
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        text=True,
        timeout=timeout,
    )


def dynamic_simulation_check(
    code: str,
    target_lines: Optional[Tuple[int, int]] = None,
    buffer_size: Optional[int] = None,
    sink_name: Optional[str] = None,
    file_path: str = "",
    include_dirs: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Fallback dynamic verification simulation when compilers/Docker are unavailable or timed out."""
    lines = code.splitlines()
    if target_lines is not None:
        start_l, end_l = target_lines
        scoped_code = "\n".join(lines[max(0, start_l - 1):min(len(lines), end_l)])
    else:
        scoped_code = code

    non_comment = [
        ln.strip()
        for ln in scoped_code.splitlines()
        if ln.strip() and not ln.strip().startswith(("//", "/*", "*"))
    ]
    if not non_comment:
        return {
            "success": False,
            "simulated": True,
            "logs": "[Simulated ASan/UBSan] ERROR: Empty or comment-only patch cannot remediate sink.",
            "error_type": "InvalidPatch",
        }

    findings = scan_vulnerabilities(code, file_path=file_path, target_lines=target_lines, include_dirs=include_dirs)
    if target_lines is not None:
        start_l, end_l = target_lines
        findings = [f for f in findings if start_l <= f["line"] <= end_l]

    if findings:
        first_msg = findings[0].get("message", "Unguarded buffer sink")
        return {
            "success": False,
            "simulated": True,
            "logs": f"[Simulated ASan/UBSan] ERROR: AddressSanitizer: buffer-overflow risk: {first_msg}",
            "error_type": "AddressSanitizerViolation",
        }

    eff_buf_size = None
    if sink_name not in ("malloc", "calloc"):
        eff_buf_size = buffer_size
        if eff_buf_size is None:
            eff_buf_size = resolve_buffer_capacity_for_target(
                code,
                target_lines=target_lines,
                file_path=file_path,
                include_dirs=include_dirs,
            )

    if eff_buf_size is not None:
        guard_m = re.search(r'if\s*\([^)]*?\b(<=|<)\s*(\d+)\s*\)', scoped_code)
        if guard_m:
            op, lim_s = guard_m.groups()
            lim = int(lim_s)
            is_raw_copy = sink_name in ("memcpy", "memmove") or ("memcpy(" in scoped_code or "memmove(" in scoped_code)
            if is_raw_copy:
                ok = (lim <= eff_buf_size) if op == "<=" else (lim <= eff_buf_size + 1)
            else:
                ok = (lim <= eff_buf_size) if op == "<" else (lim < eff_buf_size)
            if not ok:
                return {
                    "success": False,
                    "simulated": True,
                    "logs": f"[Simulated ASan/UBSan] ERROR: Guard bound {op} {lim} exceeds buffer capacity {eff_buf_size}.",
                    "error_type": "AddressSanitizerViolation",
                }

        bounded_m = re.search(
            r'\b(?:snprintf|vsnprintf|fgets)\s*\(\s*(?:\(\s*(?:(?:const|volatile|unsigned|signed)\s+)*(?:char|wchar_t|uint8_t|int8_t|byte|void)\s*\*+\s*\)\s*)*[A-Za-z_]\w*(?:\s*\[[^\[\]]+\])?(?:(?:->|\.)[A-Za-z_]\w*(?:\s*\[[^\[\]]+\])?)*\s*,\s*(\d+)\s*,',
            scoped_code,
        )
        if bounded_m:
            lim = int(bounded_m.group(1))
            if lim > eff_buf_size:
                return {
                    "success": False,
                    "simulated": True,
                    "logs": f"[Simulated ASan/UBSan] ERROR: Bounded call size {lim} exceeds buffer capacity {eff_buf_size}.",
                    "error_type": "AddressSanitizerViolation",
                }

    return {
        "success": True,
        "simulated": True,
        "logs": "[Simulated ASan/UBSan] Bounds check present: Memory access safe.",
        "error_type": None,
    }


def verify_c_sanitizer(
    file_path: str,
    code: str,
    skip_dynamic: bool = False,
    target_lines: Optional[Tuple[int, int]] = None,
    buffer_size: Optional[int] = None,
    sink_name: Optional[str] = None,
    function_name: Optional[str] = None,
    include_dirs: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """
    Executes Clang/GCC with AddressSanitizer and UndefinedBehaviorSanitizer (-fsanitize=address,undefined)
    inside Docker sandbox with host compiler fallback and simulation mode.
    """
    if skip_dynamic:
        logger.info("Dynamic compilation skipped (--skip-dynamic/--mock enabled). Running symbolic simulation verifier.")
        return dynamic_simulation_check(
            code,
            target_lines=target_lines,
            buffer_size=buffer_size,
            sink_name=sink_name,
            file_path=file_path,
            include_dirs=include_dirs,
        )

    logger.info("Starting Clang AddressSanitizer & UBSan verification (-fsanitize=address,undefined)...")

    has_docker = is_docker_available()
    compiler = get_host_compiler()

    if not has_docker and not compiler:
        logger.info("Executing dynamic sanitizer simulation check.")
        return dynamic_simulation_check(
            code,
            target_lines=target_lines,
            buffer_size=buffer_size,
            sink_name=sink_name,
            file_path=file_path,
            include_dirs=include_dirs,
        )

    has_main = bool(re.search(r'\bint\s+main\s*\(', code))

    with tempfile.TemporaryDirectory() as tmpdir:
        temp_c_file = os.path.join(tmpdir, "patched_main.c")
        with open(temp_c_file, "w", encoding="utf-8") as f:
            f.write(code)

        exe_name = "patched_main.exe" if os.name == "nt" else "patched_main"
        temp_exe = os.path.join(tmpdir, exe_name)

        if has_docker:
            logger.info("Docker daemon detected. Running Clang AddressSanitizer inside container...")
            try:
                compile_flags = ["-fsanitize=address,undefined", "-g", "patched_main.c"]
                if has_main:
                    compile_flags += ["-o", "patched_main"]
                else:
                    compile_flags += ["-c", "-o", "patched_main.o"]

                docker_compile = [
                    "docker", "run", "--rm",
                    "-v", f"{os.path.abspath(tmpdir)}:/workspace",
                    "-w", "/workspace",
                    "clang:latest",
                    "clang", *compile_flags,
                ]
                comp_res = run_cmd(docker_compile, timeout=5.0)
                if comp_res.returncode != 0:
                    return {
                        "success": False,
                        "simulated": False,
                        "logs": f"Docker Clang compilation error:\n{comp_res.stderr}",
                        "error_type": "CompilationError",
                    }

                if not has_main:
                    return dynamic_simulation_check(code, target_lines=target_lines, buffer_size=buffer_size, sink_name=sink_name, file_path=file_path, include_dirs=include_dirs)

                docker_run = [
                    "docker", "run", "--rm",
                    "-v", f"{os.path.abspath(tmpdir)}:/workspace",
                    "-w", "/workspace",
                    "clang:latest",
                    "./patched_main", "A" * 30,
                ]
                run_res = run_cmd(docker_run, timeout=5.0)
                all_output = run_res.stderr + run_res.stdout

                if "AddressSanitizer" in all_output or "undefined-behavior" in all_output or run_res.returncode != 0:
                    if target_lines is not None and function_name and function_name not in all_output:
                        return dynamic_simulation_check(code, target_lines=target_lines, buffer_size=buffer_size, sink_name=sink_name, file_path=file_path, include_dirs=include_dirs)
                    return {
                        "success": False,
                        "simulated": False,
                        "logs": all_output if all_output.strip() else f"Sanitizer crash detected (code {run_res.returncode})",
                        "error_type": "AddressSanitizerViolation",
                    }
                return {
                    "success": True,
                    "simulated": False,
                    "logs": f"Docker ASan/UBSan Verification Passed.\nOutput: {run_res.stdout}",
                    "error_type": None,
                }
            except (subprocess.TimeoutExpired, FileNotFoundError, OSError, Exception) as e:
                logger.warning(f"Docker execution timed out or failed ({e}). Falling back to host compiler / simulation.")

        if compiler:
            logger.info(f"Host compiler '{compiler}' found. Compiling with -fsanitize=address,undefined...")
            inc_flags = _build_include_flags(file_path, include_dirs=include_dirs)
            if has_main:
                compile_cmd = [compiler, "-fsanitize=address,undefined", "-g", *inc_flags, temp_c_file, "-o", temp_exe]
            else:
                compile_cmd = [compiler, "-fsanitize=address,undefined", "-g", *inc_flags, "-c", temp_c_file, "-o", temp_exe + ".o"]
            try:
                comp_res = run_cmd(compile_cmd, timeout=5.0)
                if comp_res.returncode != 0:
                    return {
                        "success": False,
                        "simulated": False,
                        "logs": comp_res.stderr,
                        "error_type": "CompilationError",
                    }

                if not has_main:
                    return dynamic_simulation_check(code, target_lines=target_lines, buffer_size=buffer_size, sink_name=sink_name, file_path=file_path, include_dirs=include_dirs)

                run_cmd_list = [temp_exe, "A" * 30]
                run_res = run_cmd(run_cmd_list, timeout=5.0)
                all_logs = run_res.stderr + run_res.stdout
                if "AddressSanitizer" in all_logs or "undefined-behavior" in all_logs or run_res.returncode != 0:
                    if target_lines is not None and function_name and function_name not in all_logs:
                        return dynamic_simulation_check(code, target_lines=target_lines, buffer_size=buffer_size, sink_name=sink_name, file_path=file_path, include_dirs=include_dirs)
                    return {
                        "success": False,
                        "simulated": False,
                        "logs": all_logs if all_logs.strip() else f"ASan process failed with code {run_res.returncode}",
                        "error_type": "AddressSanitizerViolation",
                    }
                return {
                    "success": True,
                    "simulated": False,
                    "logs": "Host Clang/GCC ASan & UBSan verification passed.",
                    "error_type": None,
                }
            except (subprocess.TimeoutExpired, FileNotFoundError, OSError, Exception) as e:
                logger.warning(f"Host compiler execution timed out or failed ({e}). Auto-falling back to simulation mode.")

        logger.info("Executing dynamic sanitizer simulation check.")
        return dynamic_simulation_check(code, target_lines=target_lines, buffer_size=buffer_size, sink_name=sink_name, file_path=file_path, include_dirs=include_dirs)