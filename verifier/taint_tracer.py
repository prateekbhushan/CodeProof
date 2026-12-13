import os
import re
import shutil
import subprocess
import tempfile
import json
import logging
from typing import Dict, Any, List, Optional, Tuple

from slicer.ast_parser import ASTNode, parse_code

logger = logging.getLogger("CodeProof.Verifier.TaintTracer")

_SEMGREP_STATE: Optional[str] = None

UNSAFE_CWE120_SINKS = {
    "strcpy",
    "strcat",
    "sprintf",
    "vsprintf",
    "gets",
    "memcpy",
    "memmove",
    "wcscpy",
    "wcscat",
    "scanf",
    "sscanf",
    "fscanf",
}

SEMGREP_CWE120_TAINT_RULE = """
rules:
  - id: insecure-cwe120-buffer-sink
    patterns:
      - pattern-either:
          - pattern: strcpy($BUFF, $SRC)
          - pattern: strcat($BUFF, $SRC)
          - pattern: sprintf($BUFF, ...)
          - pattern: vsprintf($BUFF, ...)
          - pattern: gets($BUFF)
          - pattern: memcpy($BUFF, $SRC, $N)
          - pattern: memmove($BUFF, $SRC, $N)
      - pattern-not-inside: |
          if (...) {
            ...
          }
    message: "Found potential CWE-120 buffer overflow sink without bounds checking guard."
    languages: [c]
    severity: WARNING
"""


def reset_semgrep_cache() -> None:
    """Resets cached Semgrep availability/timeout state."""
    global _SEMGREP_STATE
    _SEMGREP_STATE = None


def is_semgrep_available() -> bool:
    return shutil.which("semgrep") is not None


def _split_c_args(arg_text: str) -> List[str]:
    """Splits a C argument list string at top-level commas (respecting nested parens/quotes)."""
    args: List[str] = []
    current: List[str] = []
    depth = 0
    in_str: Optional[str] = None
    escape = False

    for ch in arg_text:
        if escape:
            current.append(ch)
            escape = False
            continue
        if ch == "\\" and in_str:
            current.append(ch)
            escape = True
            continue
        if ch in ('"', "'"):
            if in_str == ch:
                in_str = None
            elif in_str is None:
                in_str = ch
            current.append(ch)
            continue
        if in_str is not None:
            current.append(ch)
            continue
        if ch in ("(", "[", "{"):
            depth += 1
            current.append(ch)
        elif ch in (")", "]", "}"):
            depth = max(0, depth - 1)
            current.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(current).strip()
            if item:
                args.append(item)
            current = []
        else:
            current.append(ch)

    tail = "".join(current).strip()
    if tail:
        args.append(tail)
    return args


def _extract_macros(code: str) -> Dict[str, int]:
    """Extracts integer #define constants from C source code."""
    macros: Dict[str, int] = {}
    for m in re.finditer(r'^\s*#define\s+([A-Za-z_]\w*)\s+(\d+)\b', code, re.MULTILINE):
        macros[m.group(1)] = int(m.group(2))
    return macros


_ALIAS_IGNORED_TARGETS = {"NULL", "nullptr", "stdin", "stdout", "stderr"}

_C_NON_VAR_TOKENS = {
    "__SIZEOF__", "sizeof", "SIZE_MAX", "UINT_MAX", "INT_MAX",
    "ULONG_MAX", "ULLONG_MAX", "UINT64_MAX", "PTRDIFF_MAX", "NULL",
    "size_t", "unsigned", "signed", "int", "long", "char", "short",
    "void", "uint8_t", "int8_t", "uint16_t", "int16_t", "uint32_t",
    "int32_t", "uint64_t", "int64_t", "const", "volatile", "struct",
    "float", "double", "wchar_t", "byte",
}


def _strip_sizeof(expr: str) -> str:
    """Replaces sizeof(...) subexpressions with __SIZEOF__ while respecting balanced parens."""
    out: List[str] = []
    i = 0
    n = len(expr)
    while i < n:
        m = re.match(r'\bsizeof\s*\(', expr[i:])
        if m:
            open_idx = i + m.end() - 1
            depth = 0
            j = open_idx
            while j < n:
                if expr[j] == "(":
                    depth += 1
                elif expr[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            out.append(" __SIZEOF__ ")
            i = j + 1
            continue
        out.append(expr[i])
        i += 1
    return "".join(out)


def _is_sizeof_byte_type(expr: str) -> bool:
    """Returns True when expr is sizeof(char / byte / int8_t / uint8_t)."""
    return bool(re.match(
        r'^sizeof\s*\(\s*(?:(?:unsigned|signed)\s+)?(?:char|uint8_t|int8_t|byte)\s*\)$',
        expr.strip(),
    ))


def _resolve_alias_target(var: str, aliases: Dict[str, str]) -> str:
    """Resolves a local pointer alias chain within a function scope."""
    curr = var
    visited = set()
    while curr in aliases and curr not in visited:
        visited.add(curr)
        curr = aliases[curr]
    return curr


def _extract_alias_rhs_target(rhs: str) -> Optional[str]:
    """Extracts a simple underlying buffer/pointer identifier from a local alias RHS."""
    cleaned = re.sub(r'//.*', '', rhs).strip()
    cleaned = re.sub(r'^(?:\(\s*[A-Za-z_][\w\s\*]*\)\s*)+', '', cleaned).strip()
    while cleaned.startswith("(") and cleaned.endswith(")"):
        inner = cleaned[1:-1].strip()
        if not inner:
            break
        cleaned = inner

    m_elem = re.match(r'^&\s*([A-Za-z_]\w*)\s*\[\s*0\s*\]$', cleaned)
    if m_elem:
        return m_elem.group(1)

    m_addr = re.match(r'^&\s*([A-Za-z_]\w*)$', cleaned)
    if m_addr:
        ident = m_addr.group(1)
        return None if ident in _ALIAS_IGNORED_TARGETS else ident

    m_ident = re.match(r'^([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?)$', cleaned)
    if m_ident:
        ident = m_ident.group(1)
        if ident in _ALIAS_IGNORED_TARGETS or ident.isdigit():
            return None
        return ident
    return None


def _extract_function_buffers_and_aliases(
    text: str,
    macros: Dict[str, int],
    base_buffers: Optional[Dict[str, int]] = None,
    max_rel_line: Optional[int] = None,
) -> Tuple[Dict[str, int], Dict[str, str]]:
    """
    Sequentially extracts buffer capacities and local pointer aliases within a single function scope.
    Stops at max_rel_line (1-indexed relative to `text`) if provided.
    """
    buffers: Dict[str, int] = dict(base_buffers or {})
    aliases: Dict[str, str] = {}
    in_block_comment = False

    stack_re = re.compile(
        r'\b(?:unsigned\s+|signed\s+)?(?:char|wchar_t|uint8_t|int8_t|byte)\s+([A-Za-z_]\w*)\s*\[\s*([A-Za-z_0-9]+)\s*\]'
    )
    malloc_re = re.compile(
        r'\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|realloc)\s*\(([^;]+?)\)\s*;'
    )
    calloc_re = re.compile(
        r'\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?calloc\s*\(\s*([^,]+?)\s*,\s*([^)]+?)\s*\)\s*;'
    )
    ptr_decl_re = re.compile(
        r'^\s*(?:(?:const|volatile|restrict|static|register|unsigned|signed)\s+)*'
        r'(?:char|wchar_t|uint8_t|int8_t|byte|void)\s*\*+\s*'
        r'(?:(?:const|volatile|restrict)\s+)*([A-Za-z_]\w*)\s*=\s*([^;]+?)\s*;'
    )
    assign_re = re.compile(
        r'^\s*([A-Za-z_]\w*)\s*(?<![=!<>+\-*/%&|^])=\s*([^=;][^;]*?)\s*;'
    )

    for idx, line in enumerate(text.splitlines(), 1):
        if max_rel_line is not None and idx > max_rel_line:
            break
        stripped = line.strip()
        if in_block_comment:
            if "*/" in stripped:
                in_block_comment = False
            continue
        if stripped.startswith("/*"):
            if "*/" not in stripped:
                in_block_comment = True
            continue
        if not stripped or stripped.startswith("//") or stripped.startswith("#"):
            continue

        clean = re.sub(r'//.*', '', stripped).strip()
        matched_alloc_or_stack = False

        for m in stack_re.finditer(clean):
            val = _resolve_size_token(m.group(2), macros)
            name = m.group(1)
            if val is not None:
                buffers[name] = val
            else:
                buffers.pop(name, None)
            aliases.pop(name, None)
            matched_alloc_or_stack = True

        for m in malloc_re.finditer(clean):
            name, arg_s = m.group(1), m.group(2).split(",")[-1]
            val = _resolve_size_token(arg_s, macros)
            if val is not None:
                buffers[name] = val
            else:
                buffers.pop(name, None)
            aliases.pop(name, None)
            matched_alloc_or_stack = True

        for m in calloc_re.finditer(clean):
            name = m.group(1)
            cnt = _resolve_size_token(m.group(2), macros)
            sz = 1 if _is_sizeof_byte_type(m.group(3)) else _resolve_size_token(m.group(3), macros)
            if cnt is not None and sz is not None:
                buffers[name] = cnt * sz
            else:
                buffers.pop(name, None)
            aliases.pop(name, None)
            matched_alloc_or_stack = True

        if matched_alloc_or_stack:
            continue

        m_decl = ptr_decl_re.match(clean)
        if m_decl:
            lhs, rhs = m_decl.group(1), m_decl.group(2)
            target = _extract_alias_rhs_target(rhs)
            if target and target != lhs:
                root_target = _resolve_alias_target(target, aliases)
                if root_target != lhs:
                    aliases[lhs] = root_target
                    buffers.pop(lhs, None)
                    continue
            aliases.pop(lhs, None)
            buffers.pop(lhs, None)
            continue

        m_assign = assign_re.match(clean)
        if m_assign:
            lhs, rhs = m_assign.group(1), m_assign.group(2)
            if lhs in ("return", "if", "while", "for", "switch"):
                continue
            target = _extract_alias_rhs_target(rhs)
            if target and target != lhs:
                root_target = _resolve_alias_target(target, aliases)
                if root_target != lhs:
                    aliases[lhs] = root_target
                    buffers.pop(lhs, None)
                    continue
            aliases.pop(lhs, None)
            buffers.pop(lhs, None)

    return buffers, aliases


def _resolve_size_token(tok: str, macros: Dict[str, int]) -> Optional[int]:
    tok = tok.strip()
    if tok.isdigit():
        return int(tok)
    if tok in macros:
        return macros[tok]
    m1 = re.match(r'^([A-Za-z_0-9]+)\s*\*\s*sizeof\s*\(\s*(?:char|uint8_t|int8_t|byte)\s*\)$', tok)
    if m1:
        return _resolve_size_token(m1.group(1), macros)
    m2 = re.match(r'^sizeof\s*\(\s*(?:char|uint8_t|int8_t|byte)\s*\)\s*\*\s*([A-Za-z_0-9]+)$', tok)
    if m2:
        return _resolve_size_token(m2.group(1), macros)
    return None


def _extract_buffer_sizes(text: str, macros: Dict[str, int]) -> Dict[str, int]:
    """Extracts static stack array sizes and dynamic heap allocation capacities (malloc/calloc/realloc)."""
    buffers: Dict[str, int] = {}
    for m in re.finditer(r'\b(?:unsigned\s+|signed\s+)?(?:char|wchar_t|uint8_t|int8_t|byte)\s+([A-Za-z_]\w*)\s*\[\s*([A-Za-z_0-9]+)\s*\]', text):
        val = _resolve_size_token(m.group(2), macros)
        if val is not None:
            buffers[m.group(1)] = val

    for m in re.finditer(r'\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?(?:malloc|realloc)\s*\(([^;]+?)\)\s*;', text):
        name, arg_s = m.group(1), m.group(2).split(",")[-1]
        val = _resolve_size_token(arg_s, macros)
        if val is not None:
            buffers[name] = val

    for m in re.finditer(r'\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?calloc\s*\(\s*([^,]+?)\s*,\s*([^)]+?)\s*\)\s*;', text):
        cnt = _resolve_size_token(m.group(2), macros)
        sz = (
            1
            if re.match(r'^sizeof\s*\(\s*(?:char|uint8_t|int8_t|byte)\s*\)$', m.group(3).strip())
            else _resolve_size_token(m.group(3), macros)
        )
        if cnt is not None and sz is not None:
            buffers[m.group(1)] = cnt * sz

    return buffers


def _extract_struct_field_sizes(code: str, macros: Dict[str, int]) -> Dict[str, int]:
    """Extracts char/byte array capacities declared inside C struct definitions."""
    field_sizes: Dict[str, int] = {}
    for struct_m in re.finditer(r'\bstruct\b[^{;]*\{([^}]*)\}', code, re.DOTALL):
        field_sizes.update(_extract_buffer_sizes(struct_m.group(1), macros))
    return field_sizes


def _get_scanf_target_var(callee: str, args: List[str]) -> Optional[str]:
    """Finds the destination variable or struct field for the first unbounded %s in scanf/sscanf/fscanf."""
    fmt_idx = 0 if callee == "scanf" else 1
    if len(args) <= fmt_idx + 1:
        return None
    conv_idx = 0
    for sm in re.finditer(r'%(%|\*?[0-9]*[hlLzjt]*[diuoxXfFeEgGaAcspn\[\]])', args[fmt_idx]):
        sp = sm.group(1)
        if sp == "%" or sp.startswith("*"):
            continue
        if sp in ("s", "ls"):
            pos = fmt_idx + 1 + conv_idx
            if pos < len(args):
                cleaned = re.sub(r'^&\s*', '', args[pos].strip())
                m_id = re.match(r'^([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?)', cleaned)
                return m_id.group(1) if m_id else None
        conv_idx += 1
    return None


def resolve_buffer_capacity_for_target(
    code: str,
    target_lines: Optional[Tuple[int, int]] = None,
) -> Optional[int]:
    """Resolves the exact destination buffer capacity referenced within target_lines (or enclosing function)."""
    macros = _extract_macros(code)
    global_buffers = _extract_buffer_sizes(code, macros)
    struct_fields = _extract_struct_field_sizes(code, macros)

    if target_lines is None:
        return next(iter(global_buffers.values())) if global_buffers else None

    start_l, end_l = target_lines
    lines = code.splitlines()
    scoped_text = "\n".join(lines[max(0, start_l - 1):min(len(lines), end_l)])

    # Narrow to enclosing function if available
    func_buffers = dict(global_buffers)
    func_aliases: Dict[str, str] = {}
    try:
        root = parse_code(code)
        for child in root.children:
            if child.type_name == "function_definition" and child.start_line <= start_l <= child.end_line:
                rel_line = max(1, start_l - child.start_line + 1)
                func_buffers, func_aliases = _extract_function_buffers_and_aliases(
                    child.text,
                    macros,
                    base_buffers=global_buffers,
                    max_rel_line=rel_line,
                )
                break
    except Exception:
        pass

    sink_names = sorted(UNSAFE_CWE120_SINKS | {"snprintf", "vsnprintf", "fgets", "strncpy"})
    call_m = re.search(r'\b(' + "|".join(sink_names) + r')\s*\(([^;]*)\)', scoped_text)
    if call_m:
        callee = call_m.group(1)
        args = _split_c_args(call_m.group(2))
        dest_expr = None
        if callee in ("scanf", "sscanf", "fscanf"):
            dest_expr = _get_scanf_target_var(callee, args)
        elif args:
            dest_expr = re.sub(r'^&\s*', '', args[0].strip())

        if dest_expr:
            _, resolved_cap = _lookup_dest_buffer(dest_expr, func_buffers, struct_fields, func_aliases)
            if resolved_cap is not None:
                return resolved_cap

    return next(iter(func_buffers.values())) if func_buffers else None


def _extract_function_name(func_node: ASTNode) -> str:
    """Extracts the function identifier name from a tree-sitter or fallback function_definition node."""
    def _find_func_decl(node: ASTNode) -> Optional[str]:
        if node.type_name == "function_declarator":
            for child in node.children:
                if child.type_name == "identifier":
                    return child.text.strip()
                if child.type_name == "parenthesized_declarator":
                    res = _find_func_decl(child)
                    if res:
                        return res
        for child in node.children:
            res = _find_func_decl(child)
            if res:
                return res
        return None

    name = _find_func_decl(func_node)
    if name:
        return name

    first_line = func_node.text.splitlines()[0] if func_node.text else ""
    m = re.search(r'([A-Za-z_]\w*)\s*\(', first_line)
    if m and m.group(1) not in {"if", "for", "while", "switch"}:
        return m.group(1)
    return "<unknown>"


def _extract_call_info(call_node: ASTNode) -> Tuple[Optional[str], List[str]]:
    """Extracts callee name and argument strings from a call_expression AST node."""
    callee: Optional[str] = None
    args: List[str] = []
    for child in call_node.children:
        if child.type_name == "identifier" and callee is None:
            callee = child.text.strip()
        elif child.type_name == "argument_list":
            raw = child.text.strip()
            if raw.startswith("(") and raw.endswith(")"):
                raw = raw[1:-1]
            args = _split_c_args(raw)
    if callee is None and call_node.text:
        m = re.match(r'\s*([A-Za-z_]\w*)\s*\((.*)\)\s*;?\s*$', call_node.text, re.DOTALL)
        if m:
            callee = m.group(1)
            args = _split_c_args(m.group(2))
    return callee, args


def _is_guard_condition(cond_text: str, args: List[str], sink_name: str) -> bool:
    """Checks whether an enclosing or preceding if-condition provides a bounds check for the sink."""
    if not cond_text:
        return False
    has_bounds_op = any(op in cond_text for op in ("<", "<=", ">", ">="))
    if not has_bounds_op:
        return False

    has_size_fn = any(
        k in cond_text
        for k in ("strlen", "strnlen", "wcslen", "sizeof", "len", "size", "cap", "limit", "max", "count")
    )
    if has_size_fn:
        return True

    if sink_name in ("memcpy", "memmove") and len(args) >= 3:
        count_arg = args[2].strip()
        if count_arg and (count_arg in cond_text or re.search(r'\b\d+\b', cond_text)):
            return True

    arg_idents = set()
    for a in args:
        for ident in re.findall(r'\b[A-Za-z_]\w*\b', a):
            if ident not in {"sizeof", "NULL", "stdin"}:
                arg_idents.add(ident)

    if any(re.search(rf'\b{re.escape(ident)}\b', cond_text) for ident in arg_idents):
        return True

    return False


def _is_literal_safe_sink(sink_name: str, args: List[str], buf_size: Optional[int]) -> bool:
    """Determines if a sink call is provably safe due to constant bounds or literal arguments."""
    if sink_name in ("memcpy", "memmove") and len(args) >= 3:
        size_arg = args[2].strip()
        if buf_size is not None and size_arg.isdigit() and int(size_arg) <= buf_size:
            return True
        if args[0].strip():
            dest_name = re.sub(r'[^A-Za-z0-9_].*', '', args[0].strip())
            if dest_name and re.match(rf'^sizeof\s*\(\s*{re.escape(dest_name)}\s*\)(?:\s*-\s*\d+)?$', size_arg):
                return True
    if sink_name == "strcpy" and len(args) >= 2 and buf_size is not None:
        src_arg = args[1].strip()
        if len(src_arg) >= 2 and src_arg.startswith('"') and src_arg.endswith('"'):
            lit_len = len(src_arg[1:-1].encode("utf-8").decode("unicode_escape", errors="ignore"))
            if lit_len < buf_size:
                return True
    return False


def _lookup_dest_buffer(
    dest_expr: Optional[str],
    func_buffers: Dict[str, int],
    struct_fields: Dict[str, int],
    func_aliases: Optional[Dict[str, str]] = None,
) -> Tuple[Optional[str], Optional[int]]:
    if not dest_expr:
        return None, None
    cleaned = re.sub(r'^&\s*', '', dest_expr.strip())
    m_plain = re.match(r'^([A-Za-z_]\w*)$', cleaned)
    if m_plain:
        var = m_plain.group(1)
        if var in func_buffers:
            return var, func_buffers[var]
        if func_aliases and var in func_aliases:
            root_var = _resolve_alias_target(var, func_aliases)
            if root_var in func_buffers:
                return var, func_buffers[root_var]
            m_alias_field = re.match(r'^[A-Za-z_]\w*(?:->|\.)([A-Za-z_]\w*)$', root_var)
            if m_alias_field:
                return var, struct_fields.get(m_alias_field.group(1))
        return var, None
    m_field = re.match(r'^([A-Za-z_]\w*(?:->|\.)([A-Za-z_]\w*))$', cleaned)
    if m_field:
        return m_field.group(1), struct_fields.get(m_field.group(2))
    return cleaned, None


def _extract_cwe190_info(
    callee: str,
    args: List[str],
    macros: Dict[str, int],
) -> Optional[Dict[str, Any]]:
    """Checks whether a malloc/calloc call contains symbolic multiplication or addition that may overflow."""
    if callee == "malloc" and len(args) == 1:
        expr = args[0].strip()
        stripped = _strip_sizeof(expr)
        has_mul = bool(re.search(r'[A-Za-z_0-9\)\]]\s*\*', stripped))
        has_add = bool(re.search(r'[A-Za-z_0-9\)\]]\s*\+', stripped))
        if not (has_mul or has_add):
            return None
        vars_found = {
            tok
            for tok in re.findall(r'\b[A-Za-z_]\w*\b', stripped)
            if tok not in _C_NON_VAR_TOKENS and tok not in macros
        }
        if not vars_found:
            return None
        if has_mul and not has_add and (
            re.match(
                r'^(?:\(\s*)?[A-Za-z_]\w*(?:\s*\))?\s*\*\s*sizeof\s*\(\s*(?:(?:unsigned|signed)\s+)?(?:char|uint8_t|int8_t|byte)\s*\)$',
                expr,
            )
            or re.match(
                r'^sizeof\s*\(\s*(?:(?:unsigned|signed)\s+)?(?:char|uint8_t|int8_t|byte)\s*\)\s*\*\s*(?:\(\s*)?[A-Za-z_]\w*(?:\s*\))?$',
                expr,
            )
        ):
            return None
        return {
            "callee": "malloc",
            "expr": expr,
            "vars": vars_found,
            "has_mul": has_mul,
            "has_add": has_add,
        }

    if callee == "calloc" and len(args) == 2:
        a, b = args[0].strip(), args[1].strip()
        sa, sb = _strip_sizeof(a), _strip_sizeof(b)
        vars_a = {
            tok
            for tok in re.findall(r'\b[A-Za-z_]\w*\b', sa)
            if tok not in _C_NON_VAR_TOKENS and tok not in macros
        }
        vars_b = {
            tok
            for tok in re.findall(r'\b[A-Za-z_]\w*\b', sb)
            if tok not in _C_NON_VAR_TOKENS and tok not in macros
        }
        vars_found = vars_a | vars_b
        if not vars_found:
            return None
        has_add = bool(
            re.search(r'[A-Za-z_0-9\)\]]\s*\+', sa)
            or re.search(r'[A-Za-z_0-9\)\]]\s*\+', sb)
        )
        if not has_add and (_is_sizeof_byte_type(a) or _is_sizeof_byte_type(b) or a == "1" or b == "1"):
            return None
        return {
            "callee": "calloc",
            "expr": f"{a}, {b}",
            "vars": vars_found,
            "has_mul": True,
            "has_add": has_add,
        }

    return None


def _is_cwe190_guard_condition(
    cwe190_guards: List[Tuple[str, bool]],
    info: Dict[str, Any],
) -> bool:
    """Checks whether enclosing or preceding early-exit guards prevent CWE-190 integer overflow."""
    if not cwe190_guards:
        return False

    vars_found = info["vars"]
    has_mul = info["has_mul"]
    has_add = info["has_add"]
    upper_bounded_vars: set = set()
    mul_guarded = not has_mul
    add_guarded = not has_add

    sentinel_re = re.compile(
        r'\b(?:SIZE_MAX|UINT_MAX|INT_MAX|ULONG_MAX|ULLONG_MAX|UINT64_MAX|PTRDIFF_MAX)\b|\bsize_t\s*\)\s*-\s*1\b'
    )

    for cond_text, is_early_exit in cwe190_guards:
        if not cond_text:
            continue
        referenced = {v for v in vars_found if re.search(rf'\b{re.escape(v)}\b', cond_text)}
        if not referenced:
            continue

        if has_mul and "__builtin_mul_overflow" in cond_text:
            mul_guarded = True
        if has_add and "__builtin_add_overflow" in cond_text:
            add_guarded = True

        if sentinel_re.search(cond_text):
            if is_early_exit:
                has_valid_cmp = any(op in cond_text for op in (">", ">=", "<"))
            else:
                has_valid_cmp = any(op in cond_text for op in ("<=", "<"))
            if has_valid_cmp:
                if has_mul and "/" in cond_text:
                    mul_guarded = True
                if has_add and ("-" in cond_text or "+" in cond_text):
                    add_guarded = True

        for v in referenced:
            if is_early_exit:
                m_up = re.search(rf'\b{re.escape(v)}\b\s*(>|>=)\s*(\d+)\b|\b(\d+)\b\s*(<|<=)\s*\b{re.escape(v)}\b', cond_text)
            else:
                m_up = re.search(rf'\b{re.escape(v)}\b\s*(<|<=)\s*(\d+)\b|\b(\d+)\b\s*(>|>=)\s*\b{re.escape(v)}\b', cond_text)
            if m_up:
                num_s = m_up.group(2) or m_up.group(3)
                if num_s and int(num_s) <= (1 << 30):
                    upper_bounded_vars.add(v)

    if mul_guarded and add_guarded:
        return True
    if vars_found and vars_found.issubset(upper_bounded_vars):
        return True
    return False


def _scan_ast_tree_sitter(
    root: ASTNode,
    code: str,
    cwe_filter: Optional[str],
    target_lines: Optional[Tuple[int, int]] = None,
) -> List[Dict[str, Any]]:
    """Single-pass tree-sitter AST scanner for vulnerable sinks."""
    macros = _extract_macros(code)
    global_buffers = _extract_buffer_sizes(
        "\n".join(c.text for c in root.children if c.type_name == "declaration"),
        macros,
    )
    struct_fields = _extract_struct_field_sizes(code, macros)
    findings: List[Dict[str, Any]] = []
    seen_lines: set = set()

    def walk(
        node: ASTNode,
        func_name: str,
        func_buffers: Dict[str, int],
        guard_conds: List[str],
        cwe190_guards: List[Tuple[str, bool]],
        func_start_line: int,
        func_text: str,
    ) -> None:
        curr_func = func_name
        curr_buffers = func_buffers
        curr_func_start = func_start_line
        curr_func_text = func_text

        if node.type_name == "function_definition":
            if target_lines is not None and (node.end_line < target_lines[0] or node.start_line > target_lines[1]):
                return
            curr_func = _extract_function_name(node)
            curr_func_start = node.start_line
            curr_func_text = node.text
            curr_buffers, _ = _extract_function_buffers_and_aliases(node.text, macros, base_buffers=global_buffers)

        if node.type_name == "if_statement":
            cond_node = None
            consequence_node = None
            alternative_node = None
            for child in node.children:
                if child.type_name == "parenthesized_expression" and cond_node is None:
                    cond_node = child
                elif child.type_name == "else_clause":
                    alternative_node = child
                elif child.type_name not in ("if", "else") and cond_node is not None and consequence_node is None:
                    consequence_node = child

            cond_text = cond_node.text if cond_node else ""
            if cond_node is not None:
                walk(cond_node, curr_func, curr_buffers, guard_conds, cwe190_guards, curr_func_start, curr_func_text)
            if consequence_node is not None:
                walk(
                    consequence_node,
                    curr_func,
                    curr_buffers,
                    guard_conds + ([cond_text] if cond_text else []),
                    cwe190_guards + ([(cond_text, False)] if cond_text else []),
                    curr_func_start,
                    curr_func_text,
                )
            if alternative_node is not None:
                walk(alternative_node, curr_func, curr_buffers, guard_conds, cwe190_guards, curr_func_start, curr_func_text)
            return

        if node.type_name == "call_expression":
            callee, args = _extract_call_info(node)
            if callee in UNSAFE_CWE120_SINKS:
                if callee in ("scanf", "sscanf", "fscanf"):
                    fmt_idx = 0 if callee == "scanf" else 1
                    if len(args) <= fmt_idx or not re.search(r'%(?!\d)l?s', args[fmt_idx]):
                        for child in node.children:
                            walk(child, curr_func, curr_buffers, guard_conds, cwe190_guards, curr_func_start, curr_func_text)
                        return
                    raw_target = _get_scanf_target_var(callee, args)
                else:
                    raw_target = args[0] if args else None

                if curr_func_text:
                    rel_line = max(1, node.start_line - curr_func_start + 1)
                    scoped_buffers, scoped_aliases = _extract_function_buffers_and_aliases(
                        curr_func_text,
                        macros,
                        base_buffers=global_buffers,
                        max_rel_line=rel_line,
                    )
                else:
                    scoped_buffers, scoped_aliases = curr_buffers, {}

                dest_ident, buf_size = _lookup_dest_buffer(raw_target, scoped_buffers, struct_fields, scoped_aliases)

                is_guarded = any(_is_guard_condition(g, args, callee) for g in guard_conds)
                if not is_guarded and not _is_literal_safe_sink(callee, args, buf_size):
                    cwe = "CWE-120"
                    if not cwe_filter or cwe_filter.upper() in (cwe, "ALL"):
                        if node.start_line not in seen_lines:
                            seen_lines.add(node.start_line)
                            findings.append({
                                "line": node.start_line,
                                "end_line": node.end_line,
                                "function": curr_func,
                                "sink_name": callee,
                                "cwe": cwe,
                                "code": node.text.strip(),
                                "args": args,
                                "buffer_var": dest_ident,
                                "buffer_size": buf_size,
                                "message": f"Unguarded {callee}() call without bounds check ({cwe}).",
                            })
            elif callee in ("malloc", "calloc"):
                cwe190_info = _extract_cwe190_info(callee, args, macros)
                if cwe190_info and not _is_cwe190_guard_condition(cwe190_guards, cwe190_info):
                    cwe = "CWE-190"
                    if not cwe_filter or cwe_filter.upper() in (cwe, "ALL"):
                        if node.start_line not in seen_lines:
                            seen_lines.add(node.start_line)
                            findings.append({
                                "line": node.start_line,
                                "end_line": node.end_line,
                                "function": curr_func,
                                "sink_name": callee,
                                "cwe": cwe,
                                "code": node.text.strip(),
                                "args": args,
                                "buffer_var": None,
                                "buffer_size": None,
                                "message": f"Potential CWE-190 integer overflow in {callee}({cwe190_info['expr']}) without overflow guard.",
                            })
            elif callee == "printf" and len(args) == 1:
                arg0 = args[0].strip()
                if not (arg0.startswith('"') and arg0.endswith('"')):
                    cwe = "CWE-134"
                    if not cwe_filter or cwe_filter.upper() in (cwe, "ALL"):
                        if node.start_line not in seen_lines:
                            seen_lines.add(node.start_line)
                            findings.append({
                                "line": node.start_line,
                                "end_line": node.end_line,
                                "function": curr_func,
                                "sink_name": "printf",
                                "cwe": cwe,
                                "code": node.text.strip(),
                                "args": args,
                                "buffer_var": None,
                                "buffer_size": None,
                                "message": "Potential CWE-134 uncontrolled format string in printf().",
                            })

        if node.type_name == "compound_statement":
            block_guards = list(guard_conds)
            block_cwe190_guards = list(cwe190_guards)
            for child in node.children:
                walk(child, curr_func, curr_buffers, block_guards, block_cwe190_guards, curr_func_start, curr_func_text)
                if child.type_name == "if_statement":
                    has_early_exit = any(kw in child.text for kw in ("return", "exit(", "abort("))
                    if has_early_exit:
                        cond_child = next((c for c in child.children if c.type_name == "parenthesized_expression"), None)
                        if cond_child:
                            block_guards.append(cond_child.text)
                            block_cwe190_guards.append((cond_child.text, True))
            return

        for child in node.children:
            walk(child, curr_func, curr_buffers, guard_conds, cwe190_guards, curr_func_start, curr_func_text)

    walk(root, "<global>", dict(global_buffers), [], [], 1, "")
    findings.sort(key=lambda item: item["line"])
    return findings


def _scan_fallback_lines(code: str, cwe_filter: Optional[str]) -> List[Dict[str, Any]]:
    """Single-pass regex fallback scanner when tree-sitter is unavailable."""
    macros = _extract_macros(code)
    struct_fields = _extract_struct_field_sizes(code, macros)
    lines = code.splitlines()
    findings: List[Dict[str, Any]] = []
    curr_func = "<global>"
    brace_depth = 0
    func_buffers: Dict[str, int] = {}
    func_lines: List[str] = []
    sink_pattern = re.compile(r'\b(' + "|".join(sorted(UNSAFE_CWE120_SINKS | {"malloc", "calloc"})) + r')\s*\(([^;]*)\)')

    in_block_comment = False
    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if in_block_comment:
            if "*/" in stripped:
                in_block_comment = False
            continue
        if stripped.startswith("/*"):
            if "*/" not in stripped:
                in_block_comment = True
            continue
        if not stripped or stripped.startswith("//") or stripped.startswith("#"):
            continue

        if brace_depth == 0:
            fm = re.match(r'^(?:static\s+|inline\s+)?[A-Za-z_][\w\s\*]*\b([A-Za-z_]\w*)\s*\([^;]*\)\s*\{?', stripped)
            if fm and fm.group(1) not in {"if", "for", "while", "switch"}:
                curr_func = fm.group(1)
                func_buffers = {}
                func_lines = []

        brace_depth = max(0, brace_depth + stripped.count("{") - stripped.count("}"))
        func_lines.append(stripped)
        func_buffers, func_aliases = _extract_function_buffers_and_aliases("\n".join(func_lines), macros)

        clean_line = re.sub(r'//.*', '', stripped)
        m = sink_pattern.search(clean_line)
        if m:
            callee = m.group(1)
            args = _split_c_args(m.group(2))
            if callee in ("malloc", "calloc"):
                cwe190_info = _extract_cwe190_info(callee, args, macros)
                if cwe190_info:
                    lookback = "\n".join(lines[max(0, idx - 5):idx])
                    lb_guards: List[Tuple[str, bool]] = []
                    for gm in re.finditer(r'if\s*\(([^)]*)\)\s*(?:return|exit|abort|\{[^}]*(?:return|exit|abort))', lookback):
                        lb_guards.append((gm.group(1), True))
                    if not _is_cwe190_guard_condition(lb_guards, cwe190_info):
                        cwe = "CWE-190"
                        if not cwe_filter or cwe_filter.upper() in (cwe, "ALL"):
                            findings.append({
                                "line": idx,
                                "end_line": idx,
                                "function": curr_func,
                                "sink_name": callee,
                                "cwe": cwe,
                                "code": clean_line,
                                "args": args,
                                "buffer_var": None,
                                "buffer_size": None,
                                "message": f"Potential CWE-190 integer overflow in {callee}({cwe190_info['expr']}) without overflow guard.",
                            })
            else:
                if callee in ("scanf", "sscanf", "fscanf"):
                    fmt_idx = 0 if callee == "scanf" else 1
                    if len(args) <= fmt_idx or not re.search(r'%(?!\d)l?s', args[fmt_idx]):
                        continue
                    raw_target = _get_scanf_target_var(callee, args)
                else:
                    raw_target = args[0] if args else None

                dest_ident, buf_size = _lookup_dest_buffer(raw_target, func_buffers, struct_fields, func_aliases)

                lookback = "\n".join(lines[max(0, idx - 4):idx])
                is_guarded = bool(re.search(r'\bif\s*\([^)]*(?:strlen|sizeof|len|size|count)[^)]*\)', lookback))
                if not is_guarded and not _is_literal_safe_sink(callee, args, buf_size):
                    cwe = "CWE-120"
                    if not cwe_filter or cwe_filter.upper() in (cwe, "ALL"):
                        findings.append({
                            "line": idx,
                            "end_line": idx,
                            "function": curr_func,
                            "sink_name": callee,
                            "cwe": cwe,
                            "code": clean_line,
                            "args": args,
                            "buffer_var": dest_ident,
                            "buffer_size": buf_size,
                            "message": f"Unguarded {callee}() call without bounds check ({cwe}).",
                        })

        if brace_depth == 0 and "}" in stripped:
            curr_func = "<global>"
            func_buffers = {}
            func_lines = []

    return findings


def _scan_cwe416_use_after_free(
    code: str,
    cwe_filter: Optional[str],
    target_lines: Optional[Tuple[int, int]] = None,
) -> List[Dict[str, Any]]:
    """Detects CWE-416 Use-After-Free where a freed pointer is dereferenced without NULL reset or guard."""
    if cwe_filter and cwe_filter.upper() not in ("CWE-416", "ALL"):
        return []
    findings: List[Dict[str, Any]] = []
    lines = code.splitlines()
    freed_vars: set = set()
    curr_func = "<global>"
    brace_depth = 0

    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*", "#")):
            continue
        if brace_depth == 0:
            fm = re.match(r'^(?:static\s+|inline\s+)?[A-Za-z_][\w\s\*]*\b([A-Za-z_]\w*)\s*\([^;]*\)\s*\{?', stripped)
            if fm and fm.group(1) not in {"if", "for", "while", "switch"}:
                curr_func = fm.group(1)
                freed_vars.clear()
        brace_depth = max(0, brace_depth + stripped.count("{") - stripped.count("}"))

        m_free = re.match(r'^free\s*\(\s*([A-Za-z_]\w*)\s*\)\s*;', stripped)
        if m_free:
            freed_vars.add(m_free.group(1))
            continue

        for var in list(freed_vars):
            if re.match(rf'^{re.escape(var)}\s*=\s*(?:NULL|0|malloc|calloc|realloc)\b', stripped):
                freed_vars.discard(var)
                continue
            if re.search(rf'\bif\s*\(\s*(?:{re.escape(var)}\s*!=\s*NULL|{re.escape(var)})\s*\)', stripped):
                freed_vars.discard(var)
                continue
            lookback = "\n".join(lines[max(0, idx - 3):idx])
            if re.search(rf'\bif\s*\(\s*{re.escape(var)}\s*!=\s*NULL\s*\)', lookback):
                continue
            if re.search(
                rf'(?:\*\s*{re.escape(var)}\b|\b{re.escape(var)}\s*->|\b{re.escape(var)}\s*\[|\b(?:printf|fprintf|strcpy|memcpy|puts|strlen)\s*\([^;]*\b{re.escape(var)}\b)',
                stripped,
            ):
                if target_lines is None or (target_lines[0] <= idx <= target_lines[1]):
                    findings.append({
                        "line": idx,
                        "end_line": idx,
                        "function": curr_func,
                        "sink_name": "use_after_free",
                        "cwe": "CWE-416",
                        "code": stripped,
                        "args": [var],
                        "buffer_var": var,
                        "buffer_size": None,
                        "message": f"Potential CWE-416 use-after-free on pointer '{var}' after free().",
                    })
                freed_vars.discard(var)
    return findings


def scan_vulnerabilities(
    code: str,
    file_path: str = "",
    cwe_filter: Optional[str] = None,
    target_lines: Optional[Tuple[int, int]] = None,
) -> List[Dict[str, Any]]:
    """
    Single-pass AST/TaintTracer scanner across the entire file.
    Detects vulnerable sink lines, enclosing functions, CWE classifications,
    and destination buffer capacities (stack, heap, and struct fields).
    """
    uaf_findings = _scan_cwe416_use_after_free(code, cwe_filter, target_lines=target_lines)
    try:
        root = parse_code(code, file_path=file_path or None)
        if root.children and any(c.type_name == "function_definition" for c in root.children):
            res = _scan_ast_tree_sitter(root, code, cwe_filter, target_lines=target_lines) + uaf_findings
            res.sort(key=lambda item: item["line"])
            return res
        ast_findings = _scan_ast_tree_sitter(root, code, cwe_filter, target_lines=target_lines)
        if ast_findings or uaf_findings:
            res = ast_findings + uaf_findings
            res.sort(key=lambda item: item["line"])
            return res
    except Exception as e:
        logger.warning(f"AST scan failed ({e}), falling back to line scanner.")

    findings = _scan_fallback_lines(code, cwe_filter) + uaf_findings
    findings.sort(key=lambda item: item["line"])
    if target_lines is not None:
        return [f for f in findings if target_lines[0] <= f["line"] <= target_lines[1]]
    return findings


def verify_taint_tracer(
    file_path: str,
    code: str,
    target_lines: Optional[Tuple[int, int]] = None,
    use_semgrep: bool = True,
) -> Dict[str, Any]:
    """
    AST taint-reachability verifier.
    Uses Semgrep when available and responsive, falling back to the single-pass AST taint tracer.
    """
    global _SEMGREP_STATE
    logger.info("Starting AST taint-reachability analysis...")

    should_try_semgrep = (
        use_semgrep
        and target_lines is None
        and _SEMGREP_STATE not in ("unavailable", "timed_out")
        and is_semgrep_available()
    )

    if should_try_semgrep:
        with tempfile.TemporaryDirectory() as tmpdir:
            temp_c = os.path.join(tmpdir, "code.c")
            temp_rule = os.path.join(tmpdir, "rule.yaml")

            with open(temp_c, "w", encoding="utf-8") as f:
                f.write(code)
            with open(temp_rule, "w", encoding="utf-8") as f:
                f.write(SEMGREP_CWE120_TAINT_RULE)

            semgrep_bin = shutil.which("semgrep") or "semgrep"
            cmd = [semgrep_bin, "--config", temp_rule, temp_c, "--json", "--metrics=off", "--disable-version-check"]

            env = os.environ.copy()
            env["PYTHONUTF8"] = "1"
            env["PYTHONIOENCODING"] = "utf-8"

            try:
                res = subprocess.run(
                    cmd,
                    capture_output=True,
                    timeout=5,
                    shell=False,
                    env=env,
                )
                stdout_text = (res.stdout or b"").decode("utf-8", errors="replace").strip()

                if res.returncode in (0, 1) and stdout_text:
                    try:
                        data = json.loads(stdout_text)
                        _SEMGREP_STATE = "ok"
                        results = data.get("results", [])
                        if results:
                            findings = [
                                {
                                    "message": r.get("extra", {}).get("message", "Insecure buffer sink"),
                                    "line": r.get("start", {}).get("line", 0),
                                }
                                for r in results
                            ]
                            return {
                                "success": False,
                                "logs": f"Semgrep AST taint tracer detected {len(findings)} unmitigated vulnerability paths.",
                                "findings": findings,
                            }
                        else:
                            return {
                                "success": True,
                                "logs": "Semgrep AST taint analysis passed: Taint reachability blocked.",
                                "findings": [],
                            }
                    except json.JSONDecodeError:
                        _SEMGREP_STATE = "unavailable"
                        logger.warning("Failed parsing Semgrep JSON output. Caching fallback to built-in AST tracer.")
            except subprocess.TimeoutExpired:
                _SEMGREP_STATE = "timed_out"
                logger.warning("Semgrep execution timed out (>5s). Caching timeout and using internal AST taint tracer.")
            except Exception as e:
                _SEMGREP_STATE = "unavailable"
                logger.warning(f"Semgrep execution failed: {e}. Caching fallback to internal AST taint tracer.")

    all_findings = scan_vulnerabilities(code, file_path=file_path, target_lines=target_lines)
    if target_lines is not None:
        start_l, end_l = target_lines
        findings = [f for f in all_findings if start_l <= f["line"] <= end_l]
    else:
        findings = all_findings

    if findings:
        return {
            "success": False,
            "logs": f"Taint tracer failed: {len(findings)} unmitigated taint paths reaching buffer sink.",
            "findings": findings,
        }

    return {
        "success": True,
        "logs": "Taint reachability analysis passed: Input sink guarded.",
        "findings": [],
    }