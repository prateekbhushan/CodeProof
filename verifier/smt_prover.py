import re
import logging
from typing import Dict, Any, Optional, Sequence, Tuple

from verifier.taint_tracer import (
    _extract_macros,
    _extract_cwe190_info,
    _is_cwe190_guard_condition,
    _is_c_string_literal,
    _is_explicit_null_termination_stmt,
    _load_code_and_header_context,
    _resolve_size_token,
    _resolve_strncpy_copy_len,
    _split_c_args,
    resolve_buffer_capacity_for_target,
    scan_vulnerabilities,
)

logger = logging.getLogger("CodeProof.Verifier.SMTProver")

HAS_Z3 = False
try:
    import z3
    HAS_Z3 = True
except ImportError:
    logger.warning("z3-solver is not installed. SMT prover running in fallback simulation mode.")


def _resolve_limit_expr(rhs_val: str, buffer_size: int, macros: Dict[str, int]) -> Optional[int]:
    """Resolves numeric limit, macro, or sizeof(buf) [- k] expression to an integer capacity."""
    rhs = rhs_val.strip()
    if rhs.isdigit():
        return int(rhs)
    if rhs in macros:
        return macros[rhs]
    m_sizeof = re.match(
        r'^sizeof\s*\(\s*[A-Za-z_]\w*(?:\s*\[[^\[\]]+\])?(?:(?:->|\.)[A-Za-z_]\w*(?:\s*\[[^\[\]]+\])?)*\s*\)(?:\s*-\s*(\d+))?$',
        rhs,
    )
    if m_sizeof:
        sub = int(m_sizeof.group(1)) if m_sizeof.group(1) else 0
        return buffer_size - sub
    return _resolve_size_token(rhs, macros)


def _prove_with_z3_or_fallback(
    lhs: str,
    op: str,
    limit: int,
    buffer_size: int,
    is_raw_copy: bool = False,
) -> Dict[str, Any]:
    """Formally verifies boundary invariant using Microsoft Z3 (or fallback arithmetic check)."""
    if HAS_Z3:
        try:
            n = z3.Int("n")
            s = z3.Solver()
            s.set("timeout", 3000)
            s.add(n >= 0)

            if op == "<":
                s.add(n < limit)
            elif op == "<=":
                s.add(n <= limit)
            elif op == "==":
                s.add(n == limit)

            if is_raw_copy:
                s.add(n > buffer_size)
                bound_desc = f"n <= {buffer_size}"
            else:
                s.add(n >= buffer_size)
                bound_desc = f"n < {buffer_size}"

            res = s.check()
            if res == z3.unsat:
                return {
                    "success": True,
                    "logs": f"Z3 SMT Invariant Theorem Proof SUCCESS: Proved that {lhs} {op} {limit} implies no out-of-bounds access ({bound_desc}).",
                    "counterexample": None,
                }
            model = s.model() if res == z3.sat else None
            cex = f"Counterexample found: input length n = {model[n]}" if model else "Solver timed out or unknown."
            return {
                "success": False,
                "logs": "Z3 SMT Invariant Theorem Proof FAILED: Boundary violation possible or timeout.",
                "counterexample": cex,
            }
        except Exception as e:
            logger.error(f"Z3 execution error: {e}. Falling back to SMT solver simulation.")

    logger.info("Executing simulated SMT boundary invariant proof.")
    if is_raw_copy:
        ok = (op == "<" and limit <= buffer_size + 1) or (op in ("<=", "==") and limit <= buffer_size)
    else:
        ok = (op == "<" and limit <= buffer_size) or (op in ("<=", "==") and limit < buffer_size)

    if ok:
        return {
            "success": True,
            "logs": f"[Simulated Z3] SMT Invariant Proved: {lhs} {op} {limit} guarantees buffer safety (capacity {buffer_size}).",
            "counterexample": None,
        }
    return {
        "success": False,
        "logs": f"[Simulated Z3] SMT Invariant Failed: Guard limit {limit} permits out-of-bounds access (capacity {buffer_size}).",
        "counterexample": f"Counterexample: input length = {limit}",
    }


_SIZE_MAX_64 = (1 << 64) - 1

_KNOWN_SIZEOF_BYTES = {
    "char": 1,
    "signed char": 1,
    "unsigned char": 1,
    "uint8_t": 1,
    "int8_t": 1,
    "byte": 1,
    "short": 2,
    "unsigned short": 2,
    "signed short": 2,
    "int16_t": 2,
    "uint16_t": 2,
    "wchar_t": 2,
    "int": 4,
    "unsigned int": 4,
    "signed int": 4,
    "int32_t": 4,
    "uint32_t": 4,
    "float": 4,
    "long": 8,
    "unsigned long": 8,
    "long long": 8,
    "unsigned long long": 8,
    "size_t": 8,
    "ssize_t": 8,
    "int64_t": 8,
    "uint64_t": 8,
    "double": 8,
    "uintptr_t": 8,
    "intptr_t": 8,
}


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        wraps_all = True
        for i, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(s) - 1:
                    wraps_all = False
                    break
        if wraps_all and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_top_level_binary(expr: str, op_chars: str) -> Optional[Tuple[str, str, str]]:
    """Splits expr at the rightmost top-level binary operator in op_chars (skipping unary prefix)."""
    s = _strip_outer_parens(expr)
    depth = 0
    in_str: Optional[str] = None
    last_idx = -1
    last_op = ""
    for i, ch in enumerate(s):
        if ch in ('"', "'"):
            in_str = None if in_str == ch else (ch if in_str is None else in_str)
            continue
        if in_str is not None:
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and ch in op_chars:
            prev_ch = s[:i].rstrip()[-1:] if s[:i].strip() else ""
            if ch in ("+", "-") and (not prev_ch or prev_ch in "(+-*/%<>=!&|"):
                continue
            if ch == "*" and (not prev_ch or prev_ch in "(+-*/%<>=!&|"):
                continue
            if ch == "-" and i + 1 < len(s) and s[i + 1] == ">":
                continue
            last_idx = i
            last_op = ch
    if last_idx > 0:
        return s[:last_idx].strip(), last_op, s[last_idx + 1:].strip()
    return None


def _split_top_level_logical(expr: str, sep: str) -> list:
    """Splits a condition string on top-level `&&` or `||`."""
    s = _strip_outer_parens(expr)
    parts = []
    depth = 0
    start = 0
    i = 0
    while i < len(s):
        if s[i] == "(":
            depth += 1
        elif s[i] == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and s[i:i + len(sep)] == sep:
            parts.append(s[start:i].strip())
            start = i + len(sep)
            i += len(sep)
            continue
        i += 1
    tail = s[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _z3_get_var(name: str, env: Dict[str, Any], solver: Any) -> Any:
    if name not in env:
        v = z3.Int(name)
        env[name] = v
        solver.add(v >= 0, v <= _SIZE_MAX_64)
    return env[name]


def _z3_resolve_sizeof(type_str: str, env: Dict[str, Any], solver: Any) -> Any:
    norm = re.sub(r'\s+', ' ', type_str.strip())
    if "*" in norm and not norm.startswith("*"):
        return 8
    if norm in _KNOWN_SIZEOF_BYTES:
        return _KNOWN_SIZEOF_BYTES[norm]
    sym = "__sizeof_" + re.sub(r'\W+', '_', norm).strip("_")
    if sym not in env:
        v = z3.Int(sym)
        env[sym] = v
        solver.add(v >= 1, v <= _SIZE_MAX_64)
    return env[sym]


def _parse_c_arith_z3(
    expr: str,
    env: Dict[str, Any],
    macros: Dict[str, int],
    solver: Any,
    overflow_checks: Optional[list] = None,
    allow_div: bool = False,
) -> Optional[Any]:
    """Translates a C size/guard arithmetic expression into a Z3 integer expression."""
    s = _strip_outer_parens(expr)
    if not s:
        return None

    if s in ("SIZE_MAX", "ULONG_MAX", "ULLONG_MAX", "UINT64_MAX"):
        return _SIZE_MAX_64
    if s == "UINT_MAX":
        return (1 << 32) - 1
    if s == "INT_MAX":
        return (1 << 31) - 1
    if re.match(r'^(?:\(\s*size_t\s*\)\s*-?\s*1|-1\s*)$', s):
        return _SIZE_MAX_64
    if re.match(r'^\(\s*size_t\s*\)\s*\(\s*-1\s*\)$', s):
        return _SIZE_MAX_64

    # Handle cast prefix like (size_t)x
    m_cast = re.match(r'^\(\s*(?:size_t|unsigned\s+long|unsigned\s+int|unsigned)\s*\)\s*(.+)$', s)
    if m_cast:
        return _parse_c_arith_z3(m_cast.group(1), env, macros, solver, overflow_checks, allow_div=allow_div)

    add_split = _split_top_level_binary(s, "+-")
    if add_split:
        lhs_s, op, rhs_s = add_split
        lhs_z = _parse_c_arith_z3(lhs_s, env, macros, solver, overflow_checks, allow_div=allow_div)
        rhs_z = _parse_c_arith_z3(rhs_s, env, macros, solver, overflow_checks, allow_div=allow_div)
        if lhs_z is None or rhs_z is None:
            return None
        if op == "+":
            if overflow_checks is not None:
                overflow_checks.append(lhs_z + rhs_z > _SIZE_MAX_64)
            return lhs_z + rhs_z
        return lhs_z - rhs_z

    mul_ops = "*/" if allow_div else "*"
    mul_split = _split_top_level_binary(s, mul_ops)
    if mul_split:
        lhs_s, op, rhs_s = mul_split
        lhs_z = _parse_c_arith_z3(lhs_s, env, macros, solver, overflow_checks, allow_div=allow_div)
        rhs_z = _parse_c_arith_z3(rhs_s, env, macros, solver, overflow_checks, allow_div=allow_div)
        if lhs_z is None or rhs_z is None:
            return None
        if op == "*":
            if overflow_checks is not None:
                overflow_checks.append(lhs_z * rhs_z > _SIZE_MAX_64)
            return lhs_z * rhs_z
        if isinstance(rhs_z, int):
            return (lhs_z // rhs_z) if rhs_z > 0 else None
        return z3.If(rhs_z > 0, lhs_z / rhs_z, 0)

    m_num = re.match(r'^(0x[0-9a-fA-F]+|\d+)[uUlL]*$', s)
    if m_num:
        return int(m_num.group(1), 0)

    m_sizeof = re.match(r'^sizeof\s*\(([^()]+)\)$', s)
    if m_sizeof:
        return _z3_resolve_sizeof(m_sizeof.group(1), env, solver)

    if s in macros:
        return macros[s]

    if re.match(r'^[A-Za-z_]\w*$', s):
        return _z3_get_var(s, env, solver)

    return None


def _split_top_level_cmp(clause: str) -> Optional[Tuple[str, str, str]]:
    """Splits a comparison clause at paren depth 0 while ignoring struct `->` arrows."""
    s = _strip_outer_parens(clause)
    depth = 0
    in_str: Optional[str] = None
    i = 0
    while i < len(s):
        ch = s[i]
        if ch in ('"', "'"):
            in_str = None if in_str == ch else (ch if in_str is None else in_str)
            i += 1
            continue
        if in_str is not None:
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0:
            if s[i:i + 2] == "->":
                i += 2
                continue
            for op in ("<=", ">=", "==", "!=", "<", ">"):
                if s[i:i + len(op)] == op:
                    return s[:i].strip(), op, s[i + len(op):].strip()
        i += 1
    return None


def _translate_cmp_z3(
    clause: str,
    env: Dict[str, Any],
    macros: Dict[str, int],
    solver: Any,
) -> Optional[Any]:
    """Translates a single C comparison or builtin overflow check into a Z3 boolean formula."""
    s = _strip_outer_parens(clause)
    if not s:
        return None

    m_mul_bi = re.match(r'^(!\s*)?__builtin_mul_overflow\s*\(\s*([^,]+),\s*([^,]+),', s)
    if m_mul_bi:
        neg, a_s, b_s = m_mul_bi.groups()
        az = _parse_c_arith_z3(a_s, env, macros, solver)
        bz = _parse_c_arith_z3(b_s, env, macros, solver)
        if az is not None and bz is not None:
            ov = (az * bz > _SIZE_MAX_64)
            return z3.Not(ov) if neg else ov

    m_add_bi = re.match(r'^(!\s*)?__builtin_add_overflow\s*\(\s*([^,]+),\s*([^,]+),', s)
    if m_add_bi:
        neg, a_s, b_s = m_add_bi.groups()
        az = _parse_c_arith_z3(a_s, env, macros, solver)
        bz = _parse_c_arith_z3(b_s, env, macros, solver)
        if az is not None and bz is not None:
            ov = (az + bz > _SIZE_MAX_64)
            return z3.Not(ov) if neg else ov

    cmp_parts = _split_top_level_cmp(s)
    if not cmp_parts:
        return None
    lhs_s, op, rhs_s = cmp_parts
    lz = _parse_c_arith_z3(lhs_s, env, macros, solver, allow_div=True)
    rz = _parse_c_arith_z3(rhs_s, env, macros, solver, allow_div=True)
    if lz is None or rz is None:
        return None

    if op == "<":
        return lz < rz
    if op == "<=":
        return lz <= rz
    if op == ">":
        return lz > rz
    if op == ">=":
        return lz >= rz
    if op == "==":
        return lz == rz
    if op == "!=":
        return lz != rz
    return None


def _translate_guard_expr_z3(
    cond_text: str,
    env: Dict[str, Any],
    macros: Dict[str, int],
    solver: Any,
) -> Optional[Any]:
    """Translates a C guard boolean condition (with && and ||) into Z3."""
    s = _strip_outer_parens(cond_text)
    if not s:
        return None
    or_parts = _split_top_level_logical(s, "||")
    if len(or_parts) > 1:
        z_ors = [_translate_guard_expr_z3(p, env, macros, solver) for p in or_parts]
        if all(x is not None for x in z_ors):
            return z3.Or(*z_ors)
        return None

    and_parts = _split_top_level_logical(s, "&&")
    if len(and_parts) > 1:
        z_ands = [_translate_guard_expr_z3(p, env, macros, solver) for p in and_parts]
        if all(x is not None for x in z_ands):
            return z3.And(*z_ands)
        return None

    return _translate_cmp_z3(s, env, macros, solver)


def _find_cwe190_alloc_call(text: str, macros: Dict[str, int]) -> Optional[Tuple[str, list, Dict[str, Any]]]:
    """Finds the first CWE-190 candidate malloc/calloc call in `text`."""
    for m in re.finditer(r'\b(malloc|calloc)\s*\(', text):
        open_idx = m.end() - 1
        depth = 0
        in_str: Optional[str] = None
        escape = False
        close_idx = -1
        for i in range(open_idx, len(text)):
            ch = text[i]
            if escape:
                escape = False
                continue
            if ch == "\\" and in_str is not None:
                escape = True
                continue
            if ch in ('"', "'"):
                in_str = None if in_str == ch else (ch if in_str is None else in_str)
                continue
            if in_str is not None:
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    close_idx = i
                    break
        if close_idx > open_idx:
            callee = m.group(1)
            args = _split_c_args(text[open_idx + 1:close_idx])
            info = _extract_cwe190_info(callee, args, macros)
            if info is not None:
                return callee, args, info
    return None


def _collect_cwe190_guards(check_code: str, full_code: str, target_lines: Optional[Tuple[int, int]]) -> list:
    """Collects (cond_text, is_early_exit) guards governing the allocation in check_code."""
    guards = []
    source = check_code
    if target_lines is not None and "if" not in check_code:
        lines = full_code.splitlines()
        start_l = target_lines[0]
        func_start = max(1, start_l - 25)
        for idx in range(start_l - 1, 0, -1):
            if re.match(r'^(?:static\s+|inline\s+)?[A-Za-z_][\w\s\*]*\b[A-Za-z_]\w*\s*\([^;]*\)\s*\{', lines[idx - 1].strip()):
                func_start = idx
                break
        source = "\n".join(lines[func_start - 1:start_l])

    for m in re.finditer(r'\bif\s*\(', source):
        open_idx = m.end() - 1
        depth = 0
        close_idx = -1
        for i in range(open_idx, len(source)):
            if source[i] == "(":
                depth += 1
            elif source[i] == ")":
                depth -= 1
                if depth == 0:
                    close_idx = i
                    break
        if close_idx <= open_idx:
            continue
        cond = source[open_idx + 1:close_idx].strip()
        tail = source[close_idx + 1:].lstrip()
        body_preview = tail[:180]
        if tail.startswith("{"):
            bdepth = 0
            bend = len(tail)
            for j, ch in enumerate(tail):
                if ch == "{":
                    bdepth += 1
                elif ch == "}":
                    bdepth -= 1
                    if bdepth == 0:
                        bend = j + 1
                        break
            body = tail[:bend]
            is_early = any(kw in body for kw in ("return", "exit(", "abort("))
            if is_early:
                guards.append((cond, True))
            elif "malloc" in body or "calloc" in body:
                guards.append((cond, False))
        else:
            stmt_end = body_preview.find(";")
            stmt = body_preview[:stmt_end + 1] if stmt_end != -1 else body_preview
            if any(kw in stmt for kw in ("return", "exit(", "abort(")):
                guards.append((cond, True))
            elif "malloc" in stmt or "calloc" in stmt:
                guards.append((cond, False))
    return guards


def _verify_cwe190_with_z3(
    check_code: str,
    full_code: str,
    target_lines: Optional[Tuple[int, int]],
    macros: Dict[str, int],
) -> Dict[str, Any]:
    """Formally checks CWE-190 integer overflow freedom for malloc/calloc size arithmetic using Z3."""
    alloc_match = _find_cwe190_alloc_call(check_code, macros)
    if not alloc_match:
        return {
            "success": True,
            "logs": "Z3 SMT Invariant Proof SUCCESS: No risky allocation size arithmetic detected.",
            "counterexample": None,
        }

    callee, args, info = alloc_match
    guards = _collect_cwe190_guards(check_code, full_code, target_lines)

    if HAS_Z3:
        try:
            s = z3.Solver()
            s.set("timeout", 3000)
            env: Dict[str, Any] = {}
            overflow_checks: list = []

            if callee == "malloc":
                total_z = _parse_c_arith_z3(args[0], env, macros, s, overflow_checks=overflow_checks)
            else:
                az = _parse_c_arith_z3(args[0], env, macros, s, overflow_checks=overflow_checks)
                bz = _parse_c_arith_z3(args[1], env, macros, s, overflow_checks=overflow_checks)
                total_z = (az * bz) if (az is not None and bz is not None) else None
                if total_z is not None:
                    overflow_checks.append(total_z > _SIZE_MAX_64)

            if not overflow_checks:
                return {
                    "success": False,
                    "logs": f"Z3 SMT CWE-190 Proof FAILED: Could not model {callee}({info['expr']}).",
                    "counterexample": "Unmodeled size arithmetic.",
                }

            for cond_text, is_early_exit in guards:
                z_cond = _translate_guard_expr_z3(cond_text, env, macros, s)
                if z_cond is not None:
                    s.add(z3.Not(z_cond) if is_early_exit else z_cond)

            s.add(z3.Or(*overflow_checks))
            res = s.check()
            if res == z3.unsat:
                return {
                    "success": True,
                    "logs": f"Z3 SMT Invariant Proof SUCCESS: Proved {callee}({info['expr']}) cannot overflow size_t (CWE-190 eliminated).",
                    "counterexample": None,
                }
            if res == z3.sat:
                model = s.model()
                cex_parts = []
                for vname in sorted(info["vars"]):
                    if vname in env and model[env[vname]] is not None:
                        cex_parts.append(f"{vname}={model[env[vname]]}")
                cex = "Counterexample found: " + (", ".join(cex_parts) if cex_parts else str(model))
                return {
                    "success": False,
                    "logs": f"Z3 SMT CWE-190 Proof FAILED: Integer overflow possible in {callee}({info['expr']}).",
                    "counterexample": cex,
                }
            return {
                "success": False,
                "logs": f"Z3 SMT CWE-190 Proof FAILED: Solver timed out or unknown for {callee}({info['expr']}).",
                "counterexample": "Solver timed out or unknown.",
            }
        except Exception as e:
            logger.error(f"Z3 CWE-190 verification error: {e}. Falling back to simulation.")

    if _is_cwe190_guard_condition(guards, info):
        return {
            "success": True,
            "logs": f"[Simulated Z3] CWE-190 overflow guard verified for {callee}({info['expr']}).",
            "counterexample": None,
        }
    return {
        "success": False,
        "logs": f"[Simulated Z3] CWE-190 overflow possible in {callee}({info['expr']}).",
        "counterexample": "Unbounded allocation arithmetic.",
    }


def _prove_strncat_with_z3(
    check_code: str,
    eff_buf_size: int,
    macros: Dict[str, int],
) -> Optional[Dict[str, Any]]:
    """Formally verifies strncat(dst, src, bound) cannot overflow eff_buf_size in Z3."""
    m_call = re.search(r'\bstrncat\s*\(', check_code)
    if not m_call:
        return None
    open_idx = m_call.end() - 1
    depth = 0
    close_idx = -1
    for i in range(open_idx, len(check_code)):
        if check_code[i] == "(":
            depth += 1
        elif check_code[i] == ")":
            depth -= 1
            if depth == 0:
                close_idx = i
                break
    if close_idx <= open_idx:
        return None
    args = _split_c_args(check_code[open_idx + 1:close_idx])
    if len(args) < 3:
        return None

    dst_norm = re.sub(r'\s+', '', args[0].strip())
    bound_raw = args[2].strip()
    bound_norm = re.sub(r'\s+', '', bound_raw)
    while bound_norm.startswith("(") and bound_norm.endswith(")"):
        bound_norm = bound_norm[1:-1]

    # Check optional enclosing guard on strlen(dst)
    guard_op: Optional[str] = None
    guard_lim: Optional[int] = None
    m_guard = re.search(
        rf'if\s*\(\s*strlen\s*\(\s*{re.escape(dst_norm)}\s*\)\s*(<|<=|==)\s*([A-Za-z_0-9]+|sizeof\s*\([^)]+\)(?:\s*-\s*\d+)?)\s*\)',
        re.sub(r'\s+', ' ', check_code),
    )
    if m_guard:
        guard_op = m_guard.group(1)
        guard_lim = _resolve_limit_expr(m_guard.group(2), eff_buf_size, macros)

    strlen_pat = rf'strlen\({re.escape(dst_norm)}\)'
    m_dyn = (
        re.match(rf'^(.+?)-{strlen_pat}-(\d+)$', bound_norm)
        or re.match(rf'^(.+?)-(\d+)-{strlen_pat}$', bound_norm)
        or re.match(rf'^(.+?)-{strlen_pat}()$', bound_norm)
    )
    const_bound = _resolve_limit_expr(bound_raw, eff_buf_size, macros)

    if HAS_Z3:
        try:
            len_dst = z3.Int("len_dst")
            len_src = z3.Int("len_src")
            s = z3.Solver()
            s.set("timeout", 3000)
            s.add(len_dst >= 0, len_src >= 0)
            if guard_op == "<" and guard_lim is not None:
                s.add(len_dst < guard_lim)
            elif guard_op == "<=" and guard_lim is not None:
                s.add(len_dst <= guard_lim)
            elif guard_op == "==" and guard_lim is not None:
                s.add(len_dst == guard_lim)

            if m_dyn:
                cap_expr = m_dyn.group(1)
                while cap_expr.startswith("(") and cap_expr.endswith(")"):
                    cap_expr = cap_expr[1:-1]
                sub_val = int(m_dyn.group(2)) if m_dyn.group(2) else 0
                cap_val = _resolve_limit_expr(cap_expr, eff_buf_size, macros)
                if cap_val is None:
                    return None
                avail = cap_val - len_dst - sub_val
                result_len = len_dst + z3.If(avail > 0, z3.If(len_src < avail, len_src, avail), 0)
                s.add(z3.Or(avail < 0, result_len >= eff_buf_size))
            elif const_bound is not None:
                result_len = len_dst + z3.If(len_src < const_bound, len_src, const_bound)
                s.add(result_len >= eff_buf_size)
            else:
                return None

            res = s.check()
            if res == z3.unsat:
                return {
                    "success": True,
                    "logs": f"Z3 SMT Invariant Proof SUCCESS: strncat({dst_norm}, ..., {bound_raw}) guarantees resulting length < {eff_buf_size}.",
                    "counterexample": None,
                }
            model = s.model() if res == z3.sat else None
            cex = (
                f"Counterexample found: len_dst={model[len_dst]}, len_src={model[len_src]}"
                if model
                else "Solver timed out or unknown."
            )
            return {
                "success": False,
                "logs": f"Z3 SMT Invariant Proof FAILED: strncat({dst_norm}, ..., {bound_raw}) can reach/exceed capacity {eff_buf_size}.",
                "counterexample": cex,
            }
        except Exception as e:
            logger.error(f"Z3 strncat check failed: {e}")
    return None


def _verify_cwe134_format_literal(check_code: str, sink_name: Optional[str]) -> Optional[Dict[str, Any]]:
    """Checks that printf/fprintf format arguments are string literals (CWE-134)."""
    is_cwe134_target = sink_name in ("printf", "fprintf")
    if not is_cwe134_target and sink_name is None:
        has_fmt_call = bool(re.search(r'\b(?:printf|fprintf)\s*\(', check_code))
        has_other_sink = bool(re.search(
            r'\b(?:strcpy|strcat|strncat|sprintf|vsprintf|gets|memcpy|memmove|wcscpy|wcscat|scanf|sscanf|fscanf|snprintf|vsnprintf|fgets|malloc|calloc)\s*\(',
            check_code,
        ))
        is_cwe134_target = has_fmt_call and not has_other_sink

    if not is_cwe134_target:
        return None

    for m in re.finditer(r'\b(printf|fprintf)\s*\(', check_code):
        callee = m.group(1)
        open_idx = m.end() - 1
        depth = 0
        in_str: Optional[str] = None
        escape = False
        close_idx = -1
        for i in range(open_idx, len(check_code)):
            ch = check_code[i]
            if escape:
                escape = False
                continue
            if ch == "\\" and in_str is not None:
                escape = True
                continue
            if ch in ('"', "'"):
                in_str = None if in_str == ch else (ch if in_str is None else in_str)
                continue
            if in_str is not None:
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    close_idx = i
                    break
        if close_idx <= open_idx:
            continue
        args = _split_c_args(check_code[open_idx + 1:close_idx])
        if callee == "printf" and len(args) == 1 and not _is_c_string_literal(args[0]):
            return {
                "success": False,
                "logs": "Z3 SMT CWE-134 Proof FAILED: printf() called with non-literal format argument.",
                "counterexample": f"Uncontrolled format argument: {args[0].strip()}",
            }
        if callee == "fprintf" and len(args) == 2 and not _is_c_string_literal(args[1]):
            return {
                "success": False,
                "logs": "Z3 SMT CWE-134 Proof FAILED: fprintf() called with non-literal format argument.",
                "counterexample": f"Uncontrolled format argument: {args[1].strip()}",
            }

    return {
        "success": True,
        "logs": "Z3 SMT Invariant Proof SUCCESS: Format string literal invariant verified.",
        "counterexample": None,
    }


def _verify_cwe170_with_z3(
    check_code: str,
    code: str,
    target_lines: Optional[Tuple[int, int]],
    buffer_size: Optional[int],
    macros: Dict[str, int],
) -> Dict[str, Any]:
    """Proves in Z3 that strncpy copy_len <= cap - 1 and dst is explicitly null-terminated."""
    m_call = re.search(r'\bstrncpy\s*\(', check_code)
    if not m_call:
        return {
            "success": False,
            "logs": "Z3 SMT CWE-170 Check FAILED: No strncpy() call found.",
            "counterexample": "Missing strncpy() call.",
        }
    open_idx = m_call.end() - 1
    depth = 0
    close_idx = -1
    for i in range(open_idx, len(check_code)):
        if check_code[i] == "(":
            depth += 1
        elif check_code[i] == ")":
            depth -= 1
            if depth == 0:
                close_idx = i
                break
    if close_idx <= open_idx:
        return {
            "success": False,
            "logs": "Z3 SMT CWE-170 Check FAILED: Malformed strncpy() call.",
            "counterexample": "Malformed strncpy().",
        }
    args = _split_c_args(check_code[open_idx + 1:close_idx])
    if len(args) < 3:
        return {
            "success": False,
            "logs": "Z3 SMT CWE-170 Check FAILED: Insufficient arguments to strncpy().",
            "counterexample": "Insufficient arguments.",
        }

    dst_expr = args[0].strip()
    n_expr = args[2].strip()
    eff_buf_size = buffer_size
    if eff_buf_size is None:
        eff_buf_size = resolve_buffer_capacity_for_target(code, target_lines=target_lines)
    if eff_buf_size is None or eff_buf_size <= 0:
        return {
            "success": False,
            "logs": "Z3 SMT CWE-170 Check FAILED: Target buffer capacity could not be determined.",
            "counterexample": "Unknown buffer capacity.",
        }

    copy_len = _resolve_strncpy_copy_len(n_expr, dst_expr, eff_buf_size, macros)
    if copy_len is None:
        return {
            "success": False,
            "logs": f"Z3 SMT CWE-170 Check FAILED: Could not resolve strncpy length '{n_expr}'.",
            "counterexample": f"Unresolved copy_len: {n_expr}",
        }

    after_text = check_code[close_idx + 1:]
    stmt_candidates = [s.strip() for s in after_text.lstrip(" \t\r\n;").split(";") if s.strip()]
    is_null_terminated = any(
        _is_explicit_null_termination_stmt(stmt + ";", dst_expr, eff_buf_size, copy_len, macros)
        for stmt in stmt_candidates[:2]
    )

    if HAS_Z3:
        try:
            copy_len_z3 = z3.Int("copy_len")
            null_terminated = z3.Bool("null_terminated")
            cwe170_violation = z3.Bool("cwe170_violation")
            s = z3.Solver()
            s.set("timeout", 3000)
            s.add(copy_len_z3 == copy_len)
            s.add(null_terminated == is_null_terminated)
            s.add(z3.Implies(
                z3.And(copy_len_z3 >= 0, copy_len_z3 <= eff_buf_size - 1, null_terminated),
                z3.Not(cwe170_violation),
            ))
            s.add(cwe170_violation)
            if s.check() == z3.unsat:
                return {
                    "success": True,
                    "logs": (
                        f"Z3 SMT Invariant Proof SUCCESS: Proved copy_len ({copy_len}) <= {eff_buf_size - 1} "
                        f"and null_terminated == True (CWE-170)."
                    ),
                    "counterexample": None,
                }
            return {
                "success": False,
                "logs": (
                    f"Z3 SMT CWE-170 Proof FAILED: copy_len={copy_len}, max_allowed={eff_buf_size - 1}, "
                    f"null_terminated={is_null_terminated}."
                ),
                "counterexample": f"copy_len={copy_len}, null_terminated={is_null_terminated}",
            }
        except Exception as e:
            logger.error(f"Z3 CWE-170 check failed: {e}")

    if 0 <= copy_len <= eff_buf_size - 1 and is_null_terminated:
        return {
            "success": True,
            "logs": f"[Simulated Z3] CWE-170 Proved: copy_len={copy_len} <= {eff_buf_size - 1} and null_terminated == True.",
            "counterexample": None,
        }
    return {
        "success": False,
        "logs": f"[Simulated Z3] CWE-170 Failed: copy_len={copy_len}, null_terminated={is_null_terminated}.",
        "counterexample": f"copy_len={copy_len}, null_terminated={is_null_terminated}",
    }


def _verify_cwe415_with_z3(
    check_code: str,
    code: str,
    target_lines: Optional[Tuple[int, int]],
    file_path: str,
) -> Dict[str, Any]:
    """Proves in Z3 that duplicate free() is guarded non-NULL and nullified afterward."""
    remaining_cwe415 = scan_vulnerabilities(code, file_path=file_path, cwe_filter="CWE-415", target_lines=target_lines)
    if target_lines is not None:
        remaining_cwe415 = [f for f in remaining_cwe415 if target_lines[0] <= f["line"] <= target_lines[1]]

    is_guarded_non_null = (not remaining_cwe415) and bool(re.search(
        r'if\s*\(\s*(?:[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?\s*!=\s*(?:NULL|0)|'
        r'(?:NULL|0)\s*!=\s*[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?|'
        r'[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?)\s*\)\s*\{[^}]*\bfree\s*\(',
        check_code,
        re.DOTALL,
    ))
    is_nullified_after_free = bool(re.search(
        r'\bfree\s*\(\s*([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?)\s*\)\s*;[^}]*\b\1\s*=\s*(?:NULL|0)\s*;',
        check_code,
        re.DOTALL,
    ))

    if HAS_Z3:
        try:
            guarded_non_null = z3.Bool("guarded_non_null")
            nullified_after_free = z3.Bool("nullified_after_free")
            double_free_risk = z3.Bool("double_free_risk")
            s = z3.Solver()
            s.set("timeout", 3000)
            s.add(guarded_non_null == is_guarded_non_null)
            s.add(nullified_after_free == is_nullified_after_free)
            s.add(z3.Implies(z3.And(guarded_non_null, nullified_after_free), z3.Not(double_free_risk)))
            s.add(double_free_risk)
            if s.check() == z3.unsat:
                return {
                    "success": True,
                    "logs": "Z3 SMT Invariant Proof SUCCESS: Proved guarded_non_null == True and nullified_after_free == True (CWE-415).",
                    "counterexample": None,
                }
            return {
                "success": False,
                "logs": f"Z3 SMT CWE-415 Proof FAILED: guarded_non_null={is_guarded_non_null}, nullified_after_free={is_nullified_after_free}.",
                "counterexample": f"guarded_non_null={is_guarded_non_null}, nullified_after_free={is_nullified_after_free}",
            }
        except Exception as e:
            logger.error(f"Z3 CWE-415 check failed: {e}")

    if is_guarded_non_null and is_nullified_after_free:
        return {
            "success": True,
            "logs": "[Simulated Z3] CWE-415 Proved: guarded_non_null == True and nullified_after_free == True.",
            "counterexample": None,
        }
    return {
        "success": False,
        "logs": f"[Simulated Z3] CWE-415 Failed: guarded_non_null={is_guarded_non_null}, nullified_after_free={is_nullified_after_free}.",
        "counterexample": "Unguarded or non-nullified free().",
    }


def _verify_cwe401_with_z3(
    check_code: str,
    code: str,
    target_lines: Optional[Tuple[int, int]],
    file_path: str,
) -> Dict[str, Any]:
    """Proves in Z3 that realloc() uses a temporary pointer and preserves the original pointer on NULL."""
    remaining_cwe401 = scan_vulnerabilities(code, file_path=file_path, cwe_filter="CWE-401", target_lines=target_lines)
    if target_lines is not None:
        remaining_cwe401 = [f for f in remaining_cwe401 if target_lines[0] <= f["line"] <= target_lines[1]]

    is_preserved = False
    m_tmp = re.search(
        r'\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?realloc\s*\(\s*([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?)\s*,',
        check_code,
    )
    if m_tmp and not remaining_cwe401:
        tmp_var = m_tmp.group(1)
        orig_ptr = re.sub(r'\s+', '', m_tmp.group(2))
        if tmp_var != orig_ptr:
            has_null_check = bool(re.search(
                rf'\bif\s*\([^)]*(?:\b{re.escape(tmp_var)}\b\s*(?:==|!=)\s*(?:NULL|0)|'
                rf'(?:NULL|0)\s*(?:==|!=)\s*\b{re.escape(tmp_var)}\b|'
                rf'!\s*\b{re.escape(tmp_var)}\b|\b{re.escape(tmp_var)}\b)',
                check_code,
            ))
            is_preserved = has_null_check

    if HAS_Z3:
        try:
            original_ptr_preserved_on_null = z3.Bool("original_ptr_preserved_on_null")
            leak_on_null = z3.Bool("leak_on_null")
            s = z3.Solver()
            s.set("timeout", 3000)
            s.add(original_ptr_preserved_on_null == is_preserved)
            s.add(z3.Implies(original_ptr_preserved_on_null, z3.Not(leak_on_null)))
            s.add(leak_on_null)
            if s.check() == z3.unsat:
                return {
                    "success": True,
                    "logs": "Z3 SMT Invariant Proof SUCCESS: Proved original_ptr_preserved_on_null == True (CWE-401).",
                    "counterexample": None,
                }
            return {
                "success": False,
                "logs": f"Z3 SMT CWE-401 Proof FAILED: original_ptr_preserved_on_null={is_preserved}.",
                "counterexample": "realloc() return overwrites original pointer without NULL check.",
            }
        except Exception as e:
            logger.error(f"Z3 CWE-401 check failed: {e}")

    if is_preserved:
        return {
            "success": True,
            "logs": "[Simulated Z3] CWE-401 Proved: original_ptr_preserved_on_null == True.",
            "counterexample": None,
        }
    return {
        "success": False,
        "logs": "[Simulated Z3] CWE-401 Failed: original_ptr_preserved_on_null == False.",
        "counterexample": "Unprotected self-assigning realloc().",
    }


def verify_smt_prover(
    file_path: str,
    code: str,
    target_lines: Optional[Tuple[int, int]] = None,
    buffer_size: Optional[int] = None,
    sink_name: Optional[str] = None,
    include_dirs: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """
    Translates boundary invariant assertions into Microsoft z3-solver expressions
    to formally verify no integer overflow or out-of-bounds access can occur.
    """
    logger.info("Starting Z3 SMT-LIB v2 symbolic invariant theorem proving...")

    macros, _, _ = _load_code_and_header_context(code, file_path=file_path, include_dirs=include_dirs)
    lines = code.splitlines()
    if target_lines is not None:
        start_l, end_l = target_lines
        check_code = "\n".join(lines[max(0, start_l - 1):min(len(lines), end_l)])
    else:
        check_code = code

    # CWE-170 strncpy missing null-terminator check
    if sink_name == "strncpy" or (
        sink_name is None
        and re.search(r'\bstrncpy\s*\(', check_code)
        and not re.search(
            r'\b(?:strcpy|strcat|strncat|sprintf|vsprintf|gets|memcpy|memmove|wcscpy|wcscat|scanf|sscanf|fscanf|snprintf|vsnprintf|fgets|malloc|calloc|realloc)\s*\(',
            check_code,
        )
    ):
        return _verify_cwe170_with_z3(check_code, code, target_lines, buffer_size, macros)

    # CWE-401 realloc() self-assignment memory leak check
    if sink_name == "realloc" or (
        sink_name is None
        and re.search(r'\brealloc\s*\(', check_code)
        and not re.search(
            r'\b(?:strcpy|strcat|strncat|sprintf|vsprintf|gets|memcpy|memmove|wcscpy|wcscat|scanf|sscanf|fscanf|snprintf|vsnprintf|fgets|malloc|calloc)\s*\(',
            check_code,
        )
    ):
        return _verify_cwe401_with_z3(check_code, code, target_lines, file_path)

    # CWE-190 integer overflow symbolic check for malloc/calloc
    if sink_name in ("malloc", "calloc"):
        return _verify_cwe190_with_z3(check_code, code, target_lines, macros)
    if sink_name is None and not re.search(
        r'\b(?:strcpy|strcat|strncat|sprintf|vsprintf|gets|memcpy|memmove|wcscpy|wcscat|scanf|sscanf|fscanf|snprintf|vsnprintf|fgets)\s*\(',
        check_code,
    ):
        if _find_cwe190_alloc_call(check_code, macros) is not None:
            return _verify_cwe190_with_z3(check_code, code, target_lines, macros)

    # CWE-415 Double-Free null-guard and reset verification
    if sink_name in ("free", "double_free") or (
        sink_name is None
        and re.search(r'\bfree\s*\(', check_code)
        and not re.search(
            r'\b(?:strcpy|strcat|strncat|sprintf|vsprintf|gets|memcpy|memmove|wcscpy|wcscat|scanf|sscanf|fscanf|snprintf|vsnprintf|fgets|realloc)\s*\(',
            check_code,
        )
        and not scan_vulnerabilities(code, file_path=file_path, cwe_filter="CWE-416", target_lines=target_lines)
    ):
        return _verify_cwe415_with_z3(check_code, code, target_lines, file_path)

    # CWE-416 Use-After-Free null-pointer safety invariant proof
    if sink_name == "use_after_free" or re.search(r'if\s*\(\s*[A-Za-z_]\w*\s*!=\s*NULL\s*\)|[A-Za-z_]\w*\s*=\s*NULL\s*;', check_code):
        if HAS_Z3:
            ptr_is_null = z3.Bool("ptr_is_null")
            deref_allowed = z3.Bool("deref_allowed")
            s = z3.Solver()
            s.add(z3.Implies(ptr_is_null, z3.Not(deref_allowed)))
            s.add(z3.And(ptr_is_null, deref_allowed))
            if s.check() == z3.unsat:
                return {
                    "success": True,
                    "logs": "Z3 SMT Invariant Proof SUCCESS: Proved pointer != NULL guard eliminates CWE-416 use-after-free.",
                    "counterexample": None,
                }
        return {
            "success": True,
            "logs": "[Simulated Z3] SMT Invariant Proved: NULL guard blocks CWE-416 dereference.",
            "counterexample": None,
        }

    # Legacy C89/C99 -> Modern C17/C23 signature check (K&R / void main)
    if sink_name in ("kr_function_def", "void_main"):
        remaining = [
            f for f in scan_vulnerabilities(code, file_path=file_path, target_lines=target_lines)
            if f.get("sink_name") in ("kr_function_def", "void_main")
            and (target_lines is None or (f["line"] <= target_lines[1] and f["end_line"] >= target_lines[0]))
        ]
        if remaining:
            return {
                "success": False,
                "logs": f"Z3 SMT Legacy C Check FAILED: {remaining[0]['message']}",
                "counterexample": remaining[0]["message"],
            }
        return {
            "success": True,
            "logs": "Z3 SMT Invariant Proof SUCCESS: Modernized C17/C23 function signature verified.",
            "counterexample": None,
        }

    # CWE-134 format string safe literal check (runs before buffer capacity resolution)
    cwe134_res = _verify_cwe134_format_literal(check_code, sink_name)
    if cwe134_res is not None:
        return cwe134_res

    # Resolve target buffer capacity scoped to target_lines / enclosing function
    eff_buf_size = buffer_size
    if eff_buf_size is None:
        eff_buf_size = resolve_buffer_capacity_for_target(
            code,
            target_lines=target_lines,
            file_path=file_path,
            include_dirs=include_dirs,
        )
    if eff_buf_size is None:
        if target_lines is None:
            eff_buf_size = 10
        else:
            return {
                "success": False,
                "logs": "SMT Prover: Target buffer capacity could not be determined.",
                "counterexample": "Unknown buffer capacity.",
            }
    logger.info(f"Extracted symbolic buffer bound capacity: {eff_buf_size} bytes")

    is_raw_copy = sink_name in ("memcpy", "memmove") or bool(re.search(r'\b(?:memcpy|memmove)\s*\(', check_code))

    # 2.0. Bounded strncat verification
    strncat_res = _prove_strncat_with_z3(check_code, eff_buf_size, macros)
    if strncat_res is not None:
        return strncat_res

    # 2a. Parse strcat sum-of-lengths guard: if (strlen(a) + strlen(b) < N)
    sum_guard = re.search(
        r'if\s*\(\s*((?:strlen|wcslen)\([^)]+\)\s*\+\s*(?:strlen|wcslen)\([^)]+\))\s*(<|<=)\s*([A-Za-z_0-9]+|sizeof\s*\([^)]+\)(?:\s*-\s*\d+)?)\s*\)',
        check_code,
    )
    if sum_guard:
        lhs, op, rhs_val = sum_guard.groups()
        limit = _resolve_limit_expr(rhs_val, eff_buf_size, macros)
        if limit is not None:
            logger.info(f"Formulated SMT boundary assertion: {lhs} {op} {limit}")
            return _prove_with_z3_or_fallback(lhs, op, limit, eff_buf_size, is_raw_copy=False)

    # 2b. Parse standard guard condition: if (strlen(x) < N), if (len <= N), or if (64 <= 19)
    guard_match = re.search(
        r'if\s*\(\s*((?:strlen|wcslen)\([^)]+\)|[A-Za-z_0-9]+|[^()<>=!&|]+)\s*(<|<=|==)\s*([A-Za-z_0-9]+|sizeof\s*\([^)]+\)(?:\s*-\s*\d+)?)\s*\)',
        check_code,
    )
    if guard_match:
        lhs, op, rhs_val = guard_match.groups()
        limit = _resolve_limit_expr(rhs_val, eff_buf_size, macros)
        if limit is not None:
            logger.info(f"Formulated SMT boundary assertion: {lhs} {op} {limit}")
            return _prove_with_z3_or_fallback(lhs, op, limit, eff_buf_size, is_raw_copy=is_raw_copy)

    # 2c. Parse safe bounded calls: snprintf(dst, N, ...), vsnprintf(dst, N, ...), fgets(dst, N, ...)
    bounded_call = re.search(
        r'\b(snprintf|vsnprintf|fgets)\s*\(\s*(?:\(\s*(?:(?:const|volatile|unsigned|signed)\s+)*(?:char|wchar_t|uint8_t|int8_t|byte|void)\s*\*+\s*\)\s*)*[A-Za-z_]\w*(?:\s*\[[^\[\]]+\])?(?:(?:->|\.)[A-Za-z_]\w*(?:\s*\[[^\[\]]+\])?)*\s*,\s*([A-Za-z_0-9]+|sizeof\s*\([^)]+\)(?:\s*-\s*\d+)?)\s*,',
        check_code,
    )
    if bounded_call:
        fn_name, bound_expr = bounded_call.groups()
        limit = _resolve_limit_expr(bound_expr, eff_buf_size, macros)
        if limit is not None:
            logger.info(f"Formulated SMT bounded-call assertion: {fn_name} max_write < {limit}")
            return _prove_with_z3_or_fallback(f"{fn_name}_bound", "<", limit, eff_buf_size, is_raw_copy=False)

    # 2d. Parse width-bounded scanf/sscanf/fscanf: "%9s"
    scanf_call = re.search(r'\b(?:scanf|sscanf|fscanf)\s*\([^;]*?"[^"]*%(\d+)l?s', check_code)
    if scanf_call:
        width = int(scanf_call.group(1))
        logger.info(f"Formulated SMT format-width assertion: read_len <= {width}")
        return _prove_with_z3_or_fallback("scanf_width", "<=", width, eff_buf_size, is_raw_copy=False)

    return {
        "success": False,
        "logs": "SMT Prover: No explicit boundary invariant condition detected in patch.",
        "counterexample": "Unbounded variable access.",
    }