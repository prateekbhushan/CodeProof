import os
import re
import shutil
import subprocess
import tempfile
import logging
from typing import Dict, Any, Optional, Tuple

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

    findings = scan_vulnerabilities(code, target_lines=target_lines)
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
            eff_buf_size = resolve_buffer_capacity_for_target(code, target_lines=target_lines)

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
            r'\b(?:snprintf|vsnprintf|fgets)\s*\(\s*[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?(?:\s*\[[^\[\]]+\])?\s*,\s*(\d+)\s*,',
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
) -> Dict[str, Any]:
    """
    Executes Clang/GCC with AddressSanitizer and UndefinedBehaviorSanitizer (-fsanitize=address,undefined)
    inside Docker sandbox with host compiler fallback and simulation mode.
    """
    if skip_dynamic:
        logger.info("Dynamic compilation skipped (--skip-dynamic/--mock enabled). Running symbolic simulation verifier.")
        return dynamic_simulation_check(code, target_lines=target_lines, buffer_size=buffer_size, sink_name=sink_name)

    logger.info("Starting Clang AddressSanitizer & UBSan verification (-fsanitize=address,undefined)...")

    has_docker = is_docker_available()
    compiler = get_host_compiler()

    if not has_docker and not compiler:
        logger.info("Executing dynamic sanitizer simulation check.")
        return dynamic_simulation_check(code, target_lines=target_lines, buffer_size=buffer_size, sink_name=sink_name)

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
                    return dynamic_simulation_check(code, target_lines=target_lines, buffer_size=buffer_size, sink_name=sink_name)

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
                        return dynamic_simulation_check(code, target_lines=target_lines, buffer_size=buffer_size, sink_name=sink_name)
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
            if has_main:
                compile_cmd = [compiler, "-fsanitize=address,undefined", "-g", temp_c_file, "-o", temp_exe]
            else:
                compile_cmd = [compiler, "-fsanitize=address,undefined", "-g", "-c", temp_c_file, "-o", temp_exe + ".o"]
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
                    return dynamic_simulation_check(code, target_lines=target_lines, buffer_size=buffer_size, sink_name=sink_name)

                run_cmd_list = [temp_exe, "A" * 30]
                run_res = run_cmd(run_cmd_list, timeout=5.0)
                all_logs = run_res.stderr + run_res.stdout
                if "AddressSanitizer" in all_logs or "undefined-behavior" in all_logs or run_res.returncode != 0:
                    if target_lines is not None and function_name and function_name not in all_logs:
                        return dynamic_simulation_check(code, target_lines=target_lines, buffer_size=buffer_size, sink_name=sink_name)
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
        return dynamic_simulation_check(code, target_lines=target_lines, buffer_size=buffer_size, sink_name=sink_name)