import ast
import os
import re
import shutil
import subprocess
import tempfile
import json
import logging
from typing import Dict, Any, List, Optional, Sequence, Set, Tuple

from slicer.ast_parser import ASTNode, parse_code

logger = logging.getLogger("CodeProof.Verifier.TaintTracer")

_SEMGREP_STATE: Optional[str] = None

UNSAFE_CWE120_SINKS = {
    "strcpy",
    "strcat",
    "strncat",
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


def _eval_c_int_ast(node: ast.AST, macros: Dict[str, int]) -> Optional[int]:
    """Safely evaluates a constant integer arithmetic AST with optional macro identifiers."""
    if isinstance(node, ast.Expression):
        return _eval_c_int_ast(node.body, macros)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, int) and not isinstance(node.value, bool):
            return int(node.value)
        return None
    if isinstance(node, ast.Name):
        return macros.get(node.id)
    if isinstance(node, ast.UnaryOp):
        val = _eval_c_int_ast(node.operand, macros)
        if val is None:
            return None
        if isinstance(node.op, ast.UAdd):
            return +val
        if isinstance(node.op, ast.USub):
            return -val
        if isinstance(node.op, ast.Invert):
            return ~val
        return None
    if isinstance(node, ast.BinOp):
        lv = _eval_c_int_ast(node.left, macros)
        rv = _eval_c_int_ast(node.right, macros)
        if lv is None or rv is None:
            return None
        if isinstance(node.op, ast.Add):
            return lv + rv
        if isinstance(node.op, ast.Sub):
            return lv - rv
        if isinstance(node.op, ast.Mult):
            return lv * rv
        if isinstance(node.op, (ast.Div, ast.FloorDiv)):
            return (lv // rv) if rv != 0 else None
        if isinstance(node.op, ast.Mod):
            return (lv % rv) if rv != 0 else None
        if isinstance(node.op, ast.LShift):
            return (lv << rv) if 0 <= rv <= 64 else None
        if isinstance(node.op, ast.RShift):
            return (lv >> rv) if 0 <= rv <= 64 else None
        if isinstance(node.op, ast.BitOr):
            return lv | rv
        if isinstance(node.op, ast.BitAnd):
            return lv & rv
        if isinstance(node.op, ast.BitXor):
            return lv ^ rv
    return None


def _eval_c_int_expr(expr: str, macros: Dict[str, int]) -> Optional[int]:
    """Evaluates simple C constant integer expressions (e.g., `256`, `(128 * 2)`, `MAX_BUF + 1`)."""
    cleaned = re.sub(r'/\*.*?\*/', '', expr, flags=re.DOTALL)
    cleaned = re.sub(r'//.*', '', cleaned).strip()
    if not cleaned:
        return None
    if cleaned.isdigit():
        return int(cleaned)
    if cleaned in macros:
        return macros[cleaned]
    # Strip C integer suffixes like 128U, 256UL, 0x40ULL
    norm = re.sub(r'\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]+\b', r'\1', cleaned)
    try:
        tree = ast.parse(norm, mode="eval")
    except SyntaxError:
        return None
    return _eval_c_int_ast(tree, macros)


def _extract_macros(code: str, base_macros: Optional[Dict[str, int]] = None) -> Dict[str, int]:
    """Extracts integer #define constants and simple parenthesized constant expressions."""
    macros: Dict[str, int] = dict(base_macros) if base_macros else {}
    # Join backslash-continued #define directives
    joined = re.sub(r'\\\r?\n', ' ', code)
    for line in joined.splitlines():
        m = re.match(r'^\s*#\s*define\s+([A-Za-z_]\w*)([ \t]+)(.+)$', line)
        if not m:
            continue
        name, _, raw_rhs = m.groups()
        val = _eval_c_int_expr(raw_rhs, macros)
        if val is not None:
            macros[name] = val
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


_STACK_DECL_PREFIX_RE = re.compile(
    r'^\s*(?:(?:static|const|volatile|register|auto|extern)\s+)*'
    r'(?:(?:unsigned|signed)\s+)?(?:char|wchar_t|uint8_t|int8_t|byte)\s+(.+?)\s*;?\s*$'
)
_DECL_ARRAY_2D_RE = re.compile(r'^([A-Za-z_]\w*)\s*\[\s*([^\[\];]*?)\s*\]\s*\[\s*([^\[\];]+?)\s*\](?:\s*=.*)?$')
_DECL_ARRAY_1D_RE = re.compile(r'^([A-Za-z_]\w*)\s*\[\s*([^\[\];]+?)\s*\](?:\s*=.*)?$')


def _extract_stack_array_decls(clean: str, macros: Dict[str, int]) -> List[Tuple[str, Optional[int], bool]]:
    """
    Extracts all 1D/2D stack char/byte array declarators from a single declaration statement,
    including multi-variable declarations like `char a[16], b[32];` or `char a[16], *p = a, b[4][8];`.
    Returns list of `(name, capacity_or_None, is_2d)`.
    """
    results: List[Tuple[str, Optional[int], bool]] = []
    # Match statements after any leading block brace or semicolon on the line
    for stmt in re.split(r'[;{}]', clean):
        m = _STACK_DECL_PREFIX_RE.match(stmt)
        if not m:
            continue
        rhs = m.group(1).strip()
        if not rhs or rhs.startswith("("):
            continue
        for item in _split_c_args(rhs):
            part = item.strip()
            if not part or part.startswith("*"):
                continue
            m2 = _DECL_ARRAY_2D_RE.match(part)
            if m2:
                name, rows_expr, cols_expr = m2.group(1), m2.group(2).strip(), m2.group(3).strip()
                rows_ok = (not rows_expr) or ((_resolve_size_token(rows_expr, macros) or 0) > 0)
                cols_val = _resolve_size_token(cols_expr, macros)
                cap = cols_val if (rows_ok and cols_val is not None and cols_val > 0) else None
                results.append((name, cap, True))
                continue
            m1 = _DECL_ARRAY_1D_RE.match(part)
            if m1:
                name, sz_expr = m1.group(1), m1.group(2).strip()
                cap = _resolve_size_token(sz_expr, macros)
                results.append((name, cap, False))
    return results


def _extract_function_buffers_and_aliases(
    text: str,
    macros: Dict[str, int],
    base_buffers: Optional[Dict[str, int]] = None,
    max_rel_line: Optional[int] = None,
    include_heap: bool = True,
) -> Tuple[Dict[str, int], Dict[str, str]]:
    """
    Sequentially extracts buffer capacities and local pointer aliases within a single function scope.
    Stops at max_rel_line (1-indexed relative to `text`) if provided.
    """
    buffers: Dict[str, int] = dict(base_buffers or {})
    aliases: Dict[str, str] = {}
    in_block_comment = False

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

        for name, cap, is_2d in _extract_stack_array_decls(clean, macros):
            if is_2d:
                buffers.pop(name, None)
                aliases.pop(name, None)
                if cap is not None:
                    buffers[f"{name}[]"] = cap
                else:
                    buffers.pop(f"{name}[]", None)
            else:
                buffers.pop(f"{name}[]", None)
                if cap is not None:
                    buffers[name] = cap
                else:
                    buffers.pop(name, None)
                aliases.pop(name, None)
            matched_alloc_or_stack = True

        if include_heap:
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
    if not tok:
        return None
    if tok.isdigit():
        return int(tok)
    if tok in macros:
        return macros[tok]
    m1 = re.match(r'^(.+?)\s*\*\s*sizeof\s*\(\s*(?:(?:unsigned|signed)\s+)?(?:char|uint8_t|int8_t|byte)\s*\)$', tok)
    if m1:
        return _resolve_size_token(m1.group(1), macros)
    m2 = re.match(r'^sizeof\s*\(\s*(?:(?:unsigned|signed)\s+)?(?:char|uint8_t|int8_t|byte)\s*\)\s*\*\s*(.+)$', tok)
    if m2:
        return _resolve_size_token(m2.group(1), macros)
    return _eval_c_int_expr(tok, macros)


def _extract_buffer_sizes(text: str, macros: Dict[str, int]) -> Dict[str, int]:
    """Extracts static stack array sizes (1D, 2D, and multi-declarator) and dynamic heap allocation capacities."""
    buffers: Dict[str, int] = {}
    for line in text.splitlines():
        clean = re.sub(r'//.*', '', line).strip()
        for name, cap, is_2d in _extract_stack_array_decls(clean, macros):
            if cap is not None:
                buffers[f"{name}[]" if is_2d else name] = cap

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


def _strip_brace_blocks(text: str) -> str:
    """Removes `{ ... }` block bodies so struct/function members do not pollute file-scope declarations."""
    out: List[str] = []
    depth = 0
    in_str: Optional[str] = None
    escape = False
    for ch in text:
        if escape:
            if depth == 0:
                out.append(ch)
            escape = False
            continue
        if ch == "\\" and in_str is not None:
            if depth == 0:
                out.append(ch)
            escape = True
            continue
        if ch in ('"', "'"):
            in_str = None if in_str == ch else (ch if in_str is None else in_str)
            if depth == 0:
                out.append(ch)
            continue
        if in_str is not None:
            if depth == 0:
                out.append(ch)
            continue
        if ch == "{":
            depth += 1
            if depth == 1:
                out.append(" ; ")
            continue
        if ch == "}":
            depth = max(0, depth - 1)
            continue
        if depth == 0:
            out.append(ch)
    return "".join(out)


def _extract_global_buffer_sizes(
    code: str,
    macros: Dict[str, int],
    root: Optional[ASTNode] = None,
) -> Dict[str, int]:
    """Extracts file-scope global fixed array capacities (outside functions and struct bodies)."""
    if root is not None and root.type_name == "translation_unit" and any(c.type_name == "function_definition" for c in root.children):
        global_chunks = [
            _strip_brace_blocks(c.text)
            for c in root.children
            if c.type_name != "function_definition"
        ]
        return _extract_buffer_sizes("\n".join(global_chunks), macros)
    return _extract_buffer_sizes(_strip_brace_blocks(code), macros)


def _extract_struct_nested_refs(code: str) -> Dict[str, List[Tuple[str, str]]]:
    """Extracts embedded struct member references: `{StructName: [(member_name, NestedTypeName)]}`."""
    refs: Dict[str, List[Tuple[str, str]]] = {}
    pattern = re.compile(r'(typedef\s+)?\bstruct(?:\s+([A-Za-z_]\w*))?\s*\{([^}]*)\}\s*([A-Za-z_]\w*)?\s*;', re.DOTALL)
    field_re = re.compile(
        r'^\s*(?:const\s+|volatile\s+)?(?:struct\s+)?([A-Za-z_]\w*)\s+([A-Za-z_]\w*)(?:\s*\[[^\[\]]*\])?\s*$'
    )
    skip_types = {
        "char", "wchar_t", "uint8_t", "int8_t", "byte", "int", "short", "long",
        "unsigned", "signed", "float", "double", "void", "size_t", "ssize_t",
        "uint16_t", "int16_t", "uint32_t", "int32_t", "uint64_t", "int64_t",
        "bool", "_Bool",
    }
    for m in pattern.finditer(code):
        is_typedef, tag_name, body, trailing_name = m.groups()
        member_pairs: List[Tuple[str, str]] = []
        for stmt in body.split(";"):
            clean_stmt = re.sub(r'//.*', '', stmt)
            clean_stmt = re.sub(r'/\*.*?\*/', '', clean_stmt, flags=re.DOTALL).strip()
            if not clean_stmt or "*" in clean_stmt:
                continue
            fm = field_re.match(clean_stmt)
            if fm:
                ftype, fname = fm.groups()
                if ftype not in skip_types:
                    member_pairs.append((fname, ftype))
        if not member_pairs:
            continue
        if tag_name:
            refs.setdefault(tag_name, []).extend(member_pairs)
        if is_typedef and trailing_name:
            refs.setdefault(trailing_name, []).extend(member_pairs)
    return refs


def _flatten_nested_struct_fields(
    by_type: Dict[str, Dict[str, int]],
    flat: Dict[str, int],
    nested_refs: Dict[str, List[Tuple[str, str]]],
    max_depth: int = 4,
) -> Tuple[Dict[str, Dict[str, int]], Dict[str, int]]:
    """Expands embedded struct member chains (e.g. `Context.cfg.name -> 36`) with cycle/depth safety."""
    if not nested_refs:
        return by_type, flat
    out_by_type: Dict[str, Dict[str, int]] = {k: dict(v) for k, v in by_type.items()}
    out_flat: Dict[str, int] = dict(flat)
    for _ in range(max_depth):
        changed = False
        for owner_type, pairs in nested_refs.items():
            owner_map = out_by_type.setdefault(owner_type, {})
            for member_name, nested_type in pairs:
                if nested_type == owner_type:
                    continue
                nested_map = out_by_type.get(nested_type)
                if not nested_map:
                    continue
                for sub_field, cap in list(nested_map.items()):
                    if sub_field.count(".") >= max_depth:
                        continue
                    chained = f"{member_name}.{sub_field}"
                    if chained not in owner_map:
                        owner_map[chained] = cap
                        out_flat.setdefault(chained, cap)
                        changed = True
        if not changed:
            break
    # Drop empty placeholder dicts so non-buffer structs don't pollute struct_types
    out_by_type = {k: v for k, v in out_by_type.items() if v}
    return out_by_type, out_flat


def _extract_typed_struct_fields(
    code: str,
    macros: Dict[str, int],
) -> Tuple[Dict[str, Dict[str, int]], Dict[str, int]]:
    """Extracts `{struct_name: {field: size}}` and flat `{field: size}` from same-file struct definitions."""
    by_type: Dict[str, Dict[str, int]] = {}
    flat: Dict[str, int] = {}
    pattern = re.compile(r'(typedef\s+)?\bstruct(?:\s+([A-Za-z_]\w*))?\s*\{([^}]*)\}\s*([A-Za-z_]\w*)?\s*;', re.DOTALL)
    for m in pattern.finditer(code):
        is_typedef, tag_name, body, trailing_name = m.groups()
        fields = _extract_buffer_sizes(body, macros)
        if not fields:
            continue
        flat.update(fields)
        if tag_name:
            by_type.setdefault(tag_name, {}).update(fields)
        if is_typedef and trailing_name:
            by_type.setdefault(trailing_name, {}).update(fields)
    # Fallback for struct definitions without a trailing semicolon in partial snippets
    if not flat:
        for struct_m in re.finditer(r'\bstruct(?:\s+([A-Za-z_]\w*))?[^{;]*\{([^}]*)\}', code, re.DOTALL):
            tag_name, body = struct_m.groups()
            fields = _extract_buffer_sizes(body, macros)
            flat.update(fields)
            if tag_name and fields:
                by_type.setdefault(tag_name, {}).update(fields)
    nested_refs = _extract_struct_nested_refs(code)
    return _flatten_nested_struct_fields(by_type, flat, nested_refs)


def _extract_struct_field_sizes(code: str, macros: Dict[str, int]) -> Dict[str, int]:
    """Extracts char/byte array capacities declared inside C struct definitions."""
    _, flat = _extract_typed_struct_fields(code, macros)
    return flat


_LOCAL_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*"([^"]+)"')
_C_COMMENT_OR_STRING_RE = re.compile(
    r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')|(/\*.*?\*/|//[^\r\n]*)',
    re.DOTALL,
)


def _strip_c_comments_keep_strings(code: str) -> str:
    """Removes C line and block comments while preserving quoted strings (e.g. #include \"...\")."""
    return _C_COMMENT_OR_STRING_RE.sub(
        lambda m: m.group(1) if m.group(1) is not None else " ",
        code,
    )


def _merge_struct_fields(
    base_by_type: Dict[str, Dict[str, int]],
    base_flat: Dict[str, int],
    override_by_type: Dict[str, Dict[str, int]],
    override_flat: Dict[str, int],
) -> Tuple[Dict[str, Dict[str, int]], Dict[str, int]]:
    """Merges struct field capacity maps without mutating caller dicts."""
    merged_by_type: Dict[str, Dict[str, int]] = {
        tname: dict(fields) for tname, fields in base_by_type.items()
    }
    for tname, fields in override_by_type.items():
        merged_by_type.setdefault(tname, {}).update(fields)
    merged_flat: Dict[str, int] = dict(base_flat)
    merged_flat.update(override_flat)
    return merged_by_type, merged_flat


def _canonical_path(path: str) -> str:
    """Returns a normalized canonical path key safe for cycle detection on Windows/POSIX."""
    return os.path.normcase(os.path.realpath(os.path.abspath(path)))


def _resolve_local_header_path(
    include_name: str,
    current_dir: Optional[str],
    root_dir: Optional[str],
    include_dirs: Sequence[str],
) -> Optional[str]:
    """Resolves a quoted local header path relative to current/root dirs and -I include dirs."""
    search_dirs: List[str] = []
    seen_dirs: Set[str] = set()
    for d in [current_dir, root_dir, *include_dirs]:
        if not d:
            continue
        norm_d = _canonical_path(d)
        if norm_d not in seen_dirs:
            seen_dirs.add(norm_d)
            search_dirs.append(d)

    for base_dir in search_dirs:
        candidate = os.path.normpath(os.path.join(base_dir, include_name))
        if os.path.isfile(candidate):
            return os.path.realpath(os.path.abspath(candidate))
    return None


def extract_local_header_context(
    code: str,
    file_path: str = "",
    include_dirs: Optional[Sequence[str]] = None,
    max_depth: int = 3,
) -> Tuple[Dict[str, int], Dict[str, Dict[str, int]], Dict[str, int]]:
    """
    Recursively extracts integer `#define` macros and `struct` / `typedef struct`
    fixed-size char/byte array declarations (1D and 2D) from quoted local `#include "..."`
    headers only (never `<...>` system headers).

    Includes cycle protection via canonical visited paths and a recursion depth cap.
    Returns `(header_macros, header_struct_fields_by_type, header_struct_fields_flat)`.
    """
    if not code or "#include" not in code or '"' not in code:
        return {}, {}, {}

    eff_include_dirs: List[str] = [d for d in (include_dirs or []) if d]
    root_dir: Optional[str] = None
    visited: Set[str] = set()
    if file_path:
        abs_fp = os.path.abspath(file_path)
        root_dir = os.path.dirname(abs_fp)
        if os.path.isfile(abs_fp):
            visited.add(_canonical_path(abs_fp))

    if not root_dir and not eff_include_dirs:
        return {}, {}, {}

    # Fast check to avoid walking files when only system <...> includes are present
    if not re.search(r'^\s*#\s*include\s*"', code, re.MULTILINE):
        return {}, {}, {}

    header_contents: List[str] = []

    def _collect_from_source(source_text: str, current_dir: Optional[str], depth: int) -> None:
        if depth >= max_depth:
            return
        cleaned = _strip_c_comments_keep_strings(source_text)
        for line in cleaned.splitlines():
            m = _LOCAL_INCLUDE_RE.match(line)
            if not m:
                continue
            inc_name = m.group(1).strip()
            if not inc_name:
                continue
            resolved = _resolve_local_header_path(inc_name, current_dir, root_dir, eff_include_dirs)
            if not resolved:
                continue
            canon = _canonical_path(resolved)
            if canon in visited:
                continue
            visited.add(canon)
            try:
                with open(resolved, "r", encoding="utf-8", errors="replace") as hf:
                    hdr_text = hf.read()
            except OSError:
                continue

            _collect_from_source(hdr_text, os.path.dirname(resolved), depth + 1)
            header_contents.append(_strip_c_comments_keep_strings(hdr_text))

    _collect_from_source(code, root_dir, 0)
    if not header_contents:
        return {}, {}, {}

    # Post-order macro extraction with fixed-point retry for cross-header dependencies
    hdr_macros: Dict[str, int] = {}
    for hdr_text in header_contents:
        hdr_macros = _extract_macros(hdr_text, base_macros=hdr_macros)
    for _ in range(2):
        prev_count = len(hdr_macros)
        for hdr_text in header_contents:
            evaluated = _extract_macros(hdr_text, base_macros=hdr_macros)
            for k, v in evaluated.items():
                if k not in hdr_macros:
                    hdr_macros[k] = v
        if len(hdr_macros) == prev_count:
            break

    hdr_by_type: Dict[str, Dict[str, int]] = {}
    hdr_flat: Dict[str, int] = {}
    hdr_nested_refs: Dict[str, List[Tuple[str, str]]] = {}
    for hdr_text in header_contents:
        s_by_type, s_flat = _extract_typed_struct_fields(hdr_text, hdr_macros)
        hdr_by_type, hdr_flat = _merge_struct_fields(hdr_by_type, hdr_flat, s_by_type, s_flat)
        for owner, pairs in _extract_struct_nested_refs(hdr_text).items():
            hdr_nested_refs.setdefault(owner, []).extend(pairs)
    hdr_by_type, hdr_flat = _flatten_nested_struct_fields(hdr_by_type, hdr_flat, hdr_nested_refs)

    return hdr_macros, hdr_by_type, hdr_flat


def _load_code_and_header_context(
    code: str,
    file_path: str = "",
    include_dirs: Optional[Sequence[str]] = None,
    max_depth: int = 3,
) -> Tuple[Dict[str, int], Dict[str, Dict[str, int]], Dict[str, int]]:
    """Loads merged macro and struct field capacities from local headers plus the target C file."""
    hdr_macros, hdr_by_type, hdr_flat = extract_local_header_context(
        code,
        file_path=file_path,
        include_dirs=include_dirs,
        max_depth=max_depth,
    )
    eff_macros = _extract_macros(code, base_macros=hdr_macros)
    local_by_type, local_flat = _extract_typed_struct_fields(code, eff_macros)
    eff_by_type, eff_flat = _merge_struct_fields(hdr_by_type, hdr_flat, local_by_type, local_flat)
    local_nested_refs = _extract_struct_nested_refs(code)
    if local_nested_refs:
        eff_by_type, eff_flat = _flatten_nested_struct_fields(eff_by_type, eff_flat, local_nested_refs)
    return eff_macros, eff_by_type, eff_flat


def _extract_struct_var_types(text: str, struct_types: Set[str]) -> Dict[str, str]:
    """Maps variable/parameter names in `text` to known struct/typedef names."""
    if not struct_types:
        return {}
    type_alt = "|".join(re.escape(t) for t in sorted(struct_types, key=len, reverse=True))
    var_types: Dict[str, str] = {}
    decl_re = re.compile(
        rf'\b(?:const\s+|volatile\s+|static\s+|extern\s+)*(?:struct\s+)?({type_alt})\b(?:\s*\*+\s*|\s+)([A-Za-z_]\w*)\b'
    )
    for m in decl_re.finditer(text):
        tname, vname = m.groups()
        var_types[vname] = tname
    return var_types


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
                m_id = re.match(r'^([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?(?:\s*\[\s*[^\[\]]+\s*\])?)', cleaned)
                return m_id.group(1) if m_id else None
        conv_idx += 1
    return None


_PARAM_DECL_TYPES = (
    "identifier",
    "pointer_declarator",
    "array_declarator",
    "function_declarator",
    "parenthesized_declarator",
)

_WRAPPER_CONTAINER_TYPES = (
    "preproc_ifdef",
    "preproc_if",
    "preproc_else",
    "preproc_elif",
    "linkage_specification",
)


def _find_enclosing_function_node(root: ASTNode, line_num: int) -> Optional[ASTNode]:
    """Finds the function_definition AST node enclosing `line_num`."""
    for child in root.children:
        if child.type_name == "function_definition" and child.start_line <= line_num <= child.end_line:
            return child
        if child.type_name in _WRAPPER_CONTAINER_TYPES:
            found = _find_enclosing_function_node(child, line_num)
            if found is not None:
                return found
    return None


def _is_pointer_or_unsized_array_declarator(node: ASTNode) -> bool:
    """Returns True if a parameter declarator represents a pointer or unsized array parameter."""
    if node.type_name == "pointer_declarator":
        return True
    if node.type_name == "array_declarator":
        has_size = any(
            c.type_name not in ("identifier", "[", "]", "type_qualifier")
            for c in node.children[1:]
        )
        return not has_size
    if node.type_name == "parenthesized_declarator":
        for child in node.children:
            if _is_pointer_or_unsized_array_declarator(child):
                return True
    return False


def build_same_file_call_graph(root: ASTNode) -> Dict[str, Any]:
    """
    Builds a lightweight same-file call graph from a parsed translation unit AST:
      - func_params: func_name -> ordered parameter names
      - func_pointer_params: func_name -> set of pointer parameter names
      - call_sites: callee_name -> list of {caller, caller_node, args, line}
    """
    func_params: Dict[str, List[str]] = {}
    func_pointer_params: Dict[str, Set[str]] = {}
    duplicate_funcs: Set[str] = set()
    call_sites: Dict[str, List[Dict[str, Any]]] = {}

    def _index_func_params(func_node: ASTNode, func_name: str) -> None:
        if func_name in func_params:
            duplicate_funcs.add(func_name)
            return
        func_decl, _ = _find_function_declarator_node(func_node)
        ordered: List[str] = []
        ptr_params: Set[str] = set()
        if func_decl is not None:
            param_list = next((c for c in func_decl.children if c.type_name == "parameter_list"), None)
            if param_list is not None:
                param_decls = [c for c in param_list.children if c.type_name == "parameter_declaration"]
                if param_decls:
                    for pdecl in param_decls:
                        dnode = next((c for c in pdecl.children if c.type_name in _PARAM_DECL_TYPES), None)
                        if dnode is None:
                            continue
                        pname = _extract_declarator_ident(dnode)
                        if pname:
                            ordered.append(pname)
                            if _is_pointer_or_unsized_array_declarator(dnode):
                                ptr_params.add(pname)
                else:
                    kr_idents = [c.text.strip() for c in param_list.children if c.type_name == "identifier"]
                    if kr_idents:
                        ordered.extend(kr_idents)
                        body_node = next((c for c in func_node.children if c.type_name == "compound_statement"), None)
                        body_start_byte = body_node.start_byte if body_node is not None else float("inf")
                        for decl in func_node.children:
                            if decl.type_name == "declaration" and decl.start_byte < body_start_byte:
                                for dchild in decl.children:
                                    if dchild.type_name in _PARAM_DECL_TYPES:
                                        pname = _extract_declarator_ident(dchild)
                                        if pname in ordered and _is_pointer_or_unsized_array_declarator(dchild):
                                            ptr_params.add(pname)
        func_params[func_name] = ordered
        func_pointer_params[func_name] = ptr_params

    def _collect_calls(node: ASTNode, caller_name: str, caller_node: Optional[ASTNode]) -> None:
        if node.type_name == "call_expression":
            callee_name, args = _extract_call_info(node)
            if callee_name:
                call_sites.setdefault(callee_name, []).append({
                    "caller": caller_name,
                    "caller_node": caller_node,
                    "args": args,
                    "line": node.start_line,
                })
        for child in node.children:
            _collect_calls(child, caller_name, caller_node)

    def _walk_top(node: ASTNode) -> None:
        if node.type_name == "function_definition":
            fname = _extract_function_name(node)
            _index_func_params(node, fname)
            _collect_calls(node, fname, node)
            return
        for child in node.children:
            _walk_top(child)

    _walk_top(root)
    return {
        "func_params": func_params,
        "func_pointer_params": func_pointer_params,
        "duplicate_funcs": duplicate_funcs,
        "call_sites": call_sites,
    }


def _clean_interproc_arg_expr(arg_expr: str) -> Optional[str]:
    """Normalizes a caller argument expression to a local/global/struct buffer reference, rejecting pointer arithmetic."""
    s = arg_expr.strip()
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

    m_cast = re.match(r'^\(\s*[A-Za-z_][\w\s\*]*\*\s*\)\s*(.+)$', s)
    if m_cast:
        s = m_cast.group(1).strip()
        while s.startswith("(") and s.endswith(")"):
            s = s[1:-1].strip()

    m_elem_2d = re.match(r'^&\s*([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?\s*\[\s*[^\[\]]+\s*\])\s*\[\s*0\s*\]$', s)
    if m_elem_2d:
        s = m_elem_2d.group(1)
    else:
        m_elem = re.match(r'^&\s*([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?)\s*\[\s*0\s*\]$', s)
        if m_elem:
            s = m_elem.group(1)

    if not s or s in ("NULL", "stdin", "stdout", "stderr") or s.isdigit():
        return None
    if re.match(r'^[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?(?:\s*\[\s*[^\[\]]+\s*\])?$', s):
        return s
    return None


def _is_var_reassigned_before_line(func_text: str, var_name: str, max_rel_line: Optional[int]) -> bool:
    """Returns True if `var_name` itself is reassigned or pointer-incremented before max_rel_line."""
    if not func_text or not var_name:
        return False
    in_block_comment = False
    assign_pat = re.compile(rf'(?:^|[;{{}}])\s*(?:[A-Za-z_][\w\s\*]*\s+)?\b{re.escape(var_name)}\s*(?:\+=|-=|=(?!=))')
    inc_pat = re.compile(rf'(?:\+\+|--)\s*\b{re.escape(var_name)}\b|\b{re.escape(var_name)}\s*(?:\+\+|--)')
    for idx, line in enumerate(func_text.splitlines(), 1):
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
        if assign_pat.search(clean) or inc_pat.search(clean):
            return True
    return False


def _resolve_interproc_param_capacity(
    func_name: str,
    param_name: str,
    call_graph: Dict[str, Any],
    macros: Dict[str, int],
    global_buffers: Dict[str, int],
    struct_fields_by_type: Dict[str, Dict[str, int]],
    struct_fields: Dict[str, int],
    global_var_types: Dict[str, str],
) -> Optional[int]:
    """
    Sound same-file interprocedural parameter capacity resolution.
    Returns min(cap_i) iff `func_name` has >= 1 call site in the file AND every
    call site's argument at `param_name`'s index resolves to a positive capacity.
    """
    if not func_name or func_name in call_graph.get("duplicate_funcs", set()):
        return None
    params = call_graph.get("func_params", {}).get(func_name)
    if not params or param_name not in params:
        return None
    if param_name not in call_graph.get("func_pointer_params", {}).get(func_name, set()):
        return None

    param_idx = params.index(param_name)
    sites = call_graph.get("call_sites", {}).get(func_name, [])
    if not sites:
        return None

    struct_types = set(struct_fields_by_type.keys())
    func_ptr_params = call_graph.get("func_pointer_params", {})
    caps: List[int] = []

    for site in sites:
        args = site.get("args", [])
        if param_idx >= len(args):
            return None
        cleaned_arg = _clean_interproc_arg_expr(args[param_idx])
        if not cleaned_arg:
            return None

        caller_node = site.get("caller_node")
        caller_name = site.get("caller", "<global>")
        base_globals = dict(global_buffers)
        for p_shadow in func_ptr_params.get(caller_name, set()):
            base_globals.pop(p_shadow, None)

        if caller_node is not None:
            rel_line = max(1, site["line"] - caller_node.start_line + 1)
            caller_buffers, _ = _extract_function_buffers_and_aliases(
                caller_node.text,
                macros,
                base_buffers=base_globals,
                max_rel_line=rel_line,
                include_heap=False,
            )
            caller_var_types = dict(global_var_types)
            caller_var_types.update(_extract_struct_var_types(caller_node.text, struct_types))
        else:
            caller_buffers = base_globals
            caller_var_types = dict(global_var_types)

        _, cap = _lookup_dest_buffer(
            cleaned_arg,
            caller_buffers,
            struct_fields,
            func_aliases=None,
            struct_fields_by_type=struct_fields_by_type,
            struct_var_types=caller_var_types,
        )
        if cap is None or cap <= 0:
            return None
        caps.append(cap)

    return min(caps) if caps else None


def resolve_buffer_capacity(
    dest_expr: Optional[str],
    code: str,
    func_name: Optional[str] = None,
    sink_line: Optional[int] = None,
    func_buffers: Optional[Dict[str, int]] = None,
    struct_fields: Optional[Dict[str, int]] = None,
    func_aliases: Optional[Dict[str, str]] = None,
    struct_fields_by_type: Optional[Dict[str, Dict[str, int]]] = None,
    struct_var_types: Optional[Dict[str, str]] = None,
    macros: Optional[Dict[str, int]] = None,
    global_buffers: Optional[Dict[str, int]] = None,
    global_var_types: Optional[Dict[str, str]] = None,
    call_graph: Optional[Dict[str, Any]] = None,
    root: Optional[ASTNode] = None,
    func_text: Optional[str] = None,
    func_start_line: Optional[int] = None,
    file_path: str = "",
    include_dirs: Optional[Sequence[str]] = None,
) -> Tuple[Optional[str], Optional[int]]:
    """
    Shared buffer capacity lookup across taint_tracer, constrained_gen, and smt_prover.
    Resolves local arrays/heap allocations, local aliases, struct fields (including local headers),
    file-scope globals, and sound same-file interprocedural pointer-parameter bounds (min across all callers).
    """
    if not dest_expr:
        return None, None

    hdr_macros: Dict[str, int] = {}
    hdr_by_type: Dict[str, Dict[str, int]] = {}
    hdr_flat: Dict[str, int] = {}
    if macros is None or struct_fields_by_type is None or struct_fields is None:
        hdr_macros, hdr_by_type, hdr_flat = extract_local_header_context(
            code,
            file_path=file_path,
            include_dirs=include_dirs,
        )

    eff_macros = macros if macros is not None else _extract_macros(code, base_macros=hdr_macros)
    if struct_fields_by_type is None or struct_fields is None:
        local_by_type, local_flat = _extract_typed_struct_fields(code, eff_macros)
        s_by_type, s_flat = _merge_struct_fields(hdr_by_type, hdr_flat, local_by_type, local_flat)
        struct_fields_by_type = s_by_type if struct_fields_by_type is None else struct_fields_by_type
        struct_fields = s_flat if struct_fields is None else struct_fields
    struct_types = set(struct_fields_by_type.keys())

    eff_root = root
    if eff_root is None and (func_buffers is None or global_buffers is None or global_var_types is None or call_graph is None):
        try:
            eff_root = parse_code(code)
        except Exception:
            eff_root = None

    eff_global_buffers = (
        global_buffers
        if global_buffers is not None
        else _extract_global_buffer_sizes(code, eff_macros, root=eff_root)
    )

    if global_var_types is None:
        if eff_root is not None and eff_root.type_name == "translation_unit":
            g_text = "\n".join(c.text for c in eff_root.children if c.type_name != "function_definition")
        else:
            g_text = _strip_brace_blocks(code)
        eff_global_var_types = _extract_struct_var_types(re.sub(r'\{[^{}]*\}', ' ', g_text), struct_types)
    else:
        eff_global_var_types = global_var_types

    enclosing_node: Optional[ASTNode] = None
    if eff_root is not None and sink_line is not None and (func_name is None or func_buffers is None or func_text is None):
        enclosing_node = _find_enclosing_function_node(eff_root, sink_line)

    eff_func_name = func_name
    if (not eff_func_name or eff_func_name == "<global>") and enclosing_node is not None:
        eff_func_name = _extract_function_name(enclosing_node)

    eff_func_text = func_text if func_text is not None else (enclosing_node.text if enclosing_node is not None else None)
    eff_func_start = func_start_line if func_start_line is not None else (enclosing_node.start_line if enclosing_node is not None else None)

    eff_func_buffers = func_buffers
    eff_func_aliases = func_aliases
    eff_var_types = dict(eff_global_var_types)
    if struct_var_types is not None:
        eff_var_types.update(struct_var_types)
    elif eff_func_text:
        eff_var_types.update(_extract_struct_var_types(eff_func_text, struct_types))

    if eff_func_buffers is None:
        if eff_func_text is not None:
            rel_line = max(1, sink_line - eff_func_start + 1) if (sink_line is not None and eff_func_start is not None) else None
            eff_func_buffers, local_aliases = _extract_function_buffers_and_aliases(
                eff_func_text,
                eff_macros,
                base_buffers=eff_global_buffers,
                max_rel_line=rel_line,
            )
            if eff_func_aliases is None:
                eff_func_aliases = local_aliases
        else:
            eff_func_buffers = dict(eff_global_buffers)

    dest_ident, local_cap = _lookup_dest_buffer(
        dest_expr,
        eff_func_buffers,
        struct_fields,
        eff_func_aliases,
        struct_fields_by_type=struct_fields_by_type,
        struct_var_types=eff_var_types,
    )
    if local_cap is not None:
        return dest_ident, local_cap

    # Interprocedural pointer-parameter resolution across same-file call sites
    if eff_func_name and dest_ident and re.match(r'^[A-Za-z_]\w*$', dest_ident):
        eff_cg = call_graph
        if eff_cg is None and eff_root is not None:
            eff_cg = build_same_file_call_graph(eff_root)
        if eff_cg is not None:
            rel_line = (
                max(1, sink_line - eff_func_start + 1)
                if (sink_line is not None and eff_func_start is not None)
                else None
            )
            # Exclude parameter declaration line from reassignment check by starting after header
            if eff_func_text and rel_line is not None:
                body_idx = eff_func_text.find("{")
                if body_idx != -1:
                    header_lines = eff_func_text[:body_idx].count("\n")
                    body_rel = rel_line - header_lines
                    body_text = eff_func_text[body_idx:]
                    if body_rel > 0 and _is_var_reassigned_before_line(body_text, dest_ident, body_rel):
                        return dest_ident, None

            inter_cap = _resolve_interproc_param_capacity(
                eff_func_name,
                dest_ident,
                eff_cg,
                eff_macros,
                eff_global_buffers,
                struct_fields_by_type,
                struct_fields,
                eff_global_var_types,
            )
            if inter_cap is not None:
                return dest_ident, inter_cap

    return dest_ident, None


def resolve_buffer_capacity_for_target(
    code: str,
    target_lines: Optional[Tuple[int, int]] = None,
    file_path: str = "",
    include_dirs: Optional[Sequence[str]] = None,
) -> Optional[int]:
    """Resolves the exact destination buffer capacity referenced within target_lines (or enclosing function)."""
    macros, struct_fields_by_type, struct_fields = _load_code_and_header_context(
        code,
        file_path=file_path,
        include_dirs=include_dirs,
    )

    root: Optional[ASTNode] = None
    try:
        root = parse_code(code)
    except Exception:
        root = None

    global_buffers = _extract_global_buffer_sizes(code, macros, root=root)
    struct_types = set(struct_fields_by_type.keys())
    global_text = (
        "\n".join(c.text for c in root.children if c.type_name != "function_definition")
        if (root is not None and root.type_name == "translation_unit")
        else _strip_brace_blocks(code)
    )
    global_var_types = _extract_struct_var_types(re.sub(r'\{[^{}]*\}', ' ', global_text), struct_types)
    sink_names = sorted(UNSAFE_CWE120_SINKS | {"snprintf", "vsnprintf", "fgets", "strncpy"})
    call_pat = re.compile(r'\b(' + "|".join(sink_names) + r')\s*\(([^;]*)\)')

    if target_lines is None:
        if root is not None:
            call_graph: Optional[Dict[str, Any]] = None

            def _find_first_sink_cap(node: ASTNode, func_node: Optional[ASTNode]) -> Optional[int]:
                nonlocal call_graph
                curr_fn = node if node.type_name == "function_definition" else func_node
                if node.type_name == "call_expression" and curr_fn is not None:
                    callee, args = _extract_call_info(node)
                    if callee in sink_names:
                        dest_expr = None
                        if callee in ("scanf", "sscanf", "fscanf"):
                            dest_expr = _get_scanf_target_var(callee, args)
                        elif args:
                            dest_expr = re.sub(r'^&\s*', '', args[0].strip())
                        if dest_expr:
                            if call_graph is None:
                                call_graph = build_same_file_call_graph(root)
                            _, cap = resolve_buffer_capacity(
                                dest_expr,
                                code,
                                func_name=_extract_function_name(curr_fn),
                                sink_line=node.start_line,
                                struct_fields=struct_fields,
                                struct_fields_by_type=struct_fields_by_type,
                                macros=macros,
                                global_buffers=global_buffers,
                                global_var_types=global_var_types,
                                call_graph=call_graph,
                                root=root,
                                func_text=curr_fn.text,
                                func_start_line=curr_fn.start_line,
                                file_path=file_path,
                                include_dirs=include_dirs,
                            )
                            if cap is not None:
                                return cap
                for child in node.children:
                    res = _find_first_sink_cap(child, curr_fn)
                    if res is not None:
                        return res
                return None

            first_cap = _find_first_sink_cap(root, None)
            if first_cap is not None:
                return first_cap

        all_buffers = _extract_buffer_sizes(code, macros)
        if all_buffers:
            return next(iter(all_buffers.values()))
        return next(iter(struct_fields.values())) if struct_fields else None

    start_l, end_l = target_lines
    lines = code.splitlines()
    scoped_text = "\n".join(lines[max(0, start_l - 1):min(len(lines), end_l)])

    var_types = dict(global_var_types)
    func_buffers = dict(global_buffers)
    func_aliases: Dict[str, str] = {}
    enclosing = _find_enclosing_function_node(root, start_l) if root is not None else None
    enclosing_name = _extract_function_name(enclosing) if enclosing is not None else None

    if enclosing is not None:
        rel_line = max(1, start_l - enclosing.start_line + 1)
        func_buffers, func_aliases = _extract_function_buffers_and_aliases(
            enclosing.text,
            macros,
            base_buffers=global_buffers,
            max_rel_line=rel_line,
        )
        var_types.update(_extract_struct_var_types(enclosing.text, struct_types))

    call_m = call_pat.search(scoped_text)
    if call_m:
        callee = call_m.group(1)
        args = _split_c_args(call_m.group(2))
        dest_expr = None
        if callee in ("scanf", "sscanf", "fscanf"):
            dest_expr = _get_scanf_target_var(callee, args)
        elif args:
            dest_expr = re.sub(r'^&\s*', '', args[0].strip())

        if dest_expr:
            dest_ident, resolved_cap = resolve_buffer_capacity(
                dest_expr,
                code,
                func_name=enclosing_name,
                sink_line=start_l,
                func_buffers=func_buffers,
                struct_fields=struct_fields,
                func_aliases=func_aliases,
                struct_fields_by_type=struct_fields_by_type,
                struct_var_types=var_types,
                macros=macros,
                global_buffers=global_buffers,
                global_var_types=global_var_types,
                root=root,
                func_text=enclosing.text if enclosing is not None else None,
                func_start_line=enclosing.start_line if enclosing is not None else None,
                file_path=file_path,
                include_dirs=include_dirs,
            )
            if resolved_cap is not None:
                return resolved_cap
            # Do not fall back to unrelated global buffers if dest_ident is a pointer parameter
            if root is not None and enclosing_name and dest_ident:
                cg = build_same_file_call_graph(root)
                if dest_ident in cg.get("func_pointer_params", {}).get(enclosing_name, set()):
                    return None

    return next(iter(func_buffers.values())) if func_buffers else None


def _extract_declarator_ident(node: ASTNode) -> Optional[str]:
    """Extracts the declared variable/function identifier from a C declarator AST node."""
    if node.type_name == "identifier":
        return node.text.strip()
    if node.type_name in ("pointer_declarator", "array_declarator", "function_declarator", "parenthesized_declarator"):
        for child in node.children:
            res = _extract_declarator_ident(child)
            if res:
                return res
    for child in node.children:
        res = _extract_declarator_ident(child)
        if res:
            return res
    return None


def _find_function_declarator_node(func_node: ASTNode) -> Tuple[Optional[ASTNode], bool]:
    """Finds the function_declarator inside a function_definition and whether it returns a pointer."""
    def _search(node: ASTNode, under_ptr: bool) -> Tuple[Optional[ASTNode], bool]:
        if node.type_name == "function_declarator":
            return node, under_ptr
        next_ptr = under_ptr or (node.type_name == "pointer_declarator")
        for child in node.children:
            if child.type_name in ("function_declarator", "pointer_declarator", "parenthesized_declarator"):
                found, ptr = _search(child, next_ptr)
                if found is not None:
                    return found, ptr
        return None, False

    for child in func_node.children:
        if child.type_name in ("function_declarator", "pointer_declarator", "parenthesized_declarator"):
            found, ptr = _search(child, False)
            if found is not None:
                return found, ptr
    return None, False


def inspect_legacy_c_signature(func_node: ASTNode, code: str) -> Optional[Dict[str, Any]]:
    """
    Detects C89 K&R old-style function definitions or non-standard `void main(...)`
    in a tree-sitter `function_definition` node and builds its modernized C17/C23 header.
    """
    body_node = next((c for c in func_node.children if c.type_name == "compound_statement"), None)
    if body_node is None:
        return None

    func_decl, returns_ptr = _find_function_declarator_node(func_node)
    if func_decl is None:
        return None

    param_list = next((c for c in func_decl.children if c.type_name == "parameter_list"), None)
    if param_list is None:
        return None

    func_name = _extract_function_name(func_node)
    code_bytes = code.encode("utf-8", errors="replace")
    lines = code.splitlines()
    if not (1 <= body_node.start_line <= len(lines)):
        return None
    tail_from_brace = lines[body_node.start_line - 1][body_node.start_col:]

    # 1. K&R old-style function definition: bare identifier parameters + declaration(s) before `{`
    kr_param_idents = [c.text.strip() for c in param_list.children if c.type_name == "identifier"]
    has_typed_params = any(c.type_name == "parameter_declaration" for c in param_list.children)
    kr_decls = [
        c for c in func_node.children
        if c.type_name == "declaration" and c.start_byte < body_node.start_byte
    ]

    if kr_param_idents and not has_typed_params and kr_decls:
        param_types: Dict[str, str] = {}
        decl_types = (
            "identifier",
            "pointer_declarator",
            "array_declarator",
            "function_declarator",
            "parenthesized_declarator",
        )
        for decl in kr_decls:
            dnodes = [c for c in decl.children if c.type_name in decl_types]
            if len(dnodes) == 1:
                pname = _extract_declarator_ident(dnodes[0])
                if pname:
                    param_types[pname] = re.sub(r'\s+', ' ', decl.text.rstrip().rstrip(';')).strip()
            elif len(dnodes) > 1:
                base_type = re.sub(
                    r'\s+',
                    ' ',
                    code_bytes[decl.start_byte:dnodes[0].start_byte].decode("utf-8", errors="replace"),
                ).strip()
                for dn in dnodes:
                    pname = _extract_declarator_ident(dn)
                    dtext = re.sub(r'\s+', ' ', dn.text).strip()
                    if pname:
                        param_types[pname] = f"{base_type} {dtext}".strip()

        typed_params = [param_types.get(p, f"int {p}") for p in kr_param_idents]
        func_prefix = re.sub(
            r'\s+',
            ' ',
            code_bytes[func_node.start_byte:param_list.start_byte].decode("utf-8", errors="replace"),
        ).strip()
        if func_name == "main" and not returns_ptr:
            ret_part = code_bytes[func_node.start_byte:func_decl.start_byte].decode("utf-8", errors="replace")
            if re.search(r'\bvoid\b', ret_part):
                func_prefix = re.sub(r'\bvoid\b', 'int', func_prefix, count=1)

        modern_header = f"{func_prefix}({', '.join(typed_params)}) {tail_from_brace}".rstrip()
        return {
            "kind": "kr_function_def",
            "cwe": "C23-KR",
            "function": func_name,
            "line": func_node.start_line,
            "end_line": body_node.start_line,
            "modern_header": modern_header,
            "message": f"Legacy C89 K&R function definition '{func_name}()' removed in C23 (C23-KR).",
        }

    # 2. Non-standard `void main(...)` -> standard `int main(...)`
    if func_name == "main" and not returns_ptr:
        ret_prefix = code_bytes[func_node.start_byte:func_decl.start_byte].decode("utf-8", errors="replace")
        if re.search(r'\bvoid\b', ret_prefix) and "*" not in ret_prefix:
            if not has_typed_params:
                param_str = "void"
            else:
                inner = param_list.text.strip()
                if inner.startswith("(") and inner.endswith(")"):
                    inner = inner[1:-1]
                param_str = re.sub(r'\s+', ' ', inner).strip() or "void"
            new_ret = re.sub(r'\bvoid\b', 'int', re.sub(r'\s+', ' ', ret_prefix).strip(), count=1)
            modern_header = f"{new_ret} main({param_str}) {tail_from_brace}".rstrip()
            return {
                "kind": "void_main",
                "cwe": "C23-MAIN",
                "function": "main",
                "line": func_node.start_line,
                "end_line": body_node.start_line,
                "modern_header": modern_header,
                "message": "Non-standard 'void main()' signature should return 'int' (C23-MAIN).",
            }

    return None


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


def _is_c_string_literal(expr: str) -> bool:
    """Returns True if `expr` is a C string literal (including adjacent concatenated literals)."""
    s = expr.strip()
    return bool(re.match(
        r'^(?:L|u8|u|U)?"(?:\\.|[^"\\])*"(?:\s+(?:L|u8|u|U)?"(?:\\.|[^"\\])*")*$',
        s,
    ))


def _is_safe_strncat(
    args: List[str],
    buf_size: Optional[int],
    macros: Dict[str, int],
) -> bool:
    """Returns True when strncat(dst, src, bound) enforces bound <= cap - strlen(dst) - 1."""
    if len(args) < 3:
        return False
    dst_norm = re.sub(r'\s+', '', args[0].strip())
    bound_norm = re.sub(r'\s+', '', args[2].strip())
    while bound_norm.startswith("(") and bound_norm.endswith(")"):
        bound_norm = bound_norm[1:-1]

    strlen_pat = rf'strlen\({re.escape(dst_norm)}\)'
    m1 = re.match(rf'^(.+?)-{strlen_pat}-(\d+)$', bound_norm)
    m2 = re.match(rf'^(.+?)-(\d+)-{strlen_pat}$', bound_norm)
    m = m1 or m2
    if not m:
        return False

    cap_expr = m.group(1)
    while cap_expr.startswith("(") and cap_expr.endswith(")"):
        cap_expr = cap_expr[1:-1]
    sub_const = int(m.group(2))
    if sub_const < 1:
        return False

    m_sizeof = re.match(r'^sizeof\((.+)\)$', cap_expr)
    if m_sizeof:
        target = m_sizeof.group(1)
        return target == dst_norm

    cap_val = _resolve_size_token(cap_expr, macros)
    if cap_val is not None and buf_size is not None:
        return cap_val <= buf_size
    return False


def _resolve_memcpy_guard_limit(
    expr: str,
    dest_norm: str,
    buf_size: Optional[int],
    macros: Dict[str, int],
) -> Optional[int]:
    s = expr.strip()
    m_sizeof = re.match(r'^sizeof\s*\(\s*([^()]+)\s*\)(?:\s*-\s*(\d+))?$', s)
    if m_sizeof:
        target = re.sub(r'\s+', '', m_sizeof.group(1))
        sub = int(m_sizeof.group(2)) if m_sizeof.group(2) else 0
        if target == dest_norm and buf_size is not None:
            return buf_size - sub
        if target == dest_norm:
            return 0  # Signals exact sizeof(dest) match even when buf_size is unknown
        return None
    return _resolve_size_token(s, macros)


def _is_memcpy_upper_bounded(
    cond_text: str,
    args: List[str],
    buf_size: Optional[int],
    macros: Dict[str, int],
    is_early_exit: bool = False,
) -> bool:
    """Checks whether a guard upper-bounds memcpy/memmove copy count to <= buf_size (or sizeof(dst))."""
    if len(args) < 3:
        return False
    count_norm = re.sub(r'\s+', '', args[2].strip())
    dest_norm = re.sub(r'\s+', '', re.sub(r'^&\s*', '', args[0].strip()))

    cleaned = cond_text.strip()
    while cleaned.startswith("(") and cleaned.endswith(")"):
        cleaned = cleaned[1:-1].strip()

    for part in re.split(r'\s*&&\s*', cleaned):
        clause = part.strip()
        while clause.startswith("(") and clause.endswith(")"):
            clause = clause[1:-1].strip()
        m_cmp = re.match(r'^(.+?)\s*(<=|>=|<|>)\s*(.+)$', clause)
        if not m_cmp:
            continue
        lhs_raw, op, rhs_raw = m_cmp.groups()
        lhs_norm = re.sub(r'\s+', '', lhs_raw)
        rhs_norm = re.sub(r'\s+', '', rhs_raw)

        limit_expr = None
        eff_op = op
        if lhs_norm == count_norm:
            limit_expr = rhs_raw
        elif rhs_norm == count_norm:
            limit_expr = lhs_raw
            flip = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}
            eff_op = flip[op]
        else:
            continue

        # Check exact sizeof(dest) special case first
        is_sizeof_dest = bool(re.match(rf'^sizeof\s*\(\s*{re.escape(dest_norm)}\s*\)$', limit_expr.strip()))
        limit_val = _resolve_memcpy_guard_limit(limit_expr, dest_norm, buf_size, macros)
        if is_sizeof_dest and buf_size is None:
            if (not is_early_exit and eff_op in ("<=", "<")) or (is_early_exit and eff_op in (">", ">=")):
                return True
            continue

        if limit_val is None or buf_size is None:
            continue

        if not is_early_exit:
            if eff_op == "<=" and limit_val <= buf_size:
                return True
            if eff_op == "<" and limit_val <= buf_size + 1:
                return True
        else:
            if eff_op == ">" and limit_val <= buf_size:
                return True
            if eff_op == ">=" and limit_val <= buf_size + 1:
                return True

    return False


def _is_guard_condition(
    cond_text: str,
    args: List[str],
    sink_name: str,
    buf_size: Optional[int] = None,
    macros: Optional[Dict[str, int]] = None,
    is_early_exit: bool = False,
) -> bool:
    """Checks whether an enclosing or preceding if-condition provides a bounds check for the sink."""
    if not cond_text:
        return False
    has_bounds_op = any(op in cond_text for op in ("<", "<=", ">", ">="))
    if not has_bounds_op:
        return False

    if sink_name in ("memcpy", "memmove") and len(args) >= 3:
        return _is_memcpy_upper_bounded(
            cond_text,
            args,
            buf_size=buf_size,
            macros=macros or {},
            is_early_exit=is_early_exit,
        )

    has_size_fn = any(
        k in cond_text
        for k in ("strlen", "strnlen", "wcslen", "sizeof", "len", "size", "cap", "limit", "max", "count")
    )
    if has_size_fn:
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
            dest_clean = re.sub(r'\s+', '', re.sub(r'^&\s*', '', args[0].strip()))
            if dest_clean and re.match(rf'^sizeof\s*\(\s*{re.escape(dest_clean)}\s*\)(?:\s*-\s*\d+)?$', re.sub(r'\s+', '', size_arg)):
                return True
    if sink_name == "strcpy" and len(args) >= 2 and buf_size is not None:
        src_arg = args[1].strip()
        if len(src_arg) >= 2 and src_arg.startswith('"') and src_arg.endswith('"'):
            lit_len = len(src_arg[1:-1].encode("utf-8").decode("unicode_escape", errors="ignore"))
            if lit_len < buf_size:
                return True
    return False


def _lookup_struct_field_cap(
    base_var: str,
    field_name: str,
    struct_fields: Dict[str, int],
    func_aliases: Optional[Dict[str, str]] = None,
    struct_fields_by_type: Optional[Dict[str, Dict[str, int]]] = None,
    struct_var_types: Optional[Dict[str, str]] = None,
) -> Optional[int]:
    if struct_fields_by_type and struct_var_types:
        root_base = _resolve_alias_target(base_var, func_aliases or {})
        type_name = struct_var_types.get(root_base) or struct_var_types.get(base_var)
        if type_name and type_name in struct_fields_by_type:
            if field_name in struct_fields_by_type[type_name]:
                return struct_fields_by_type[type_name][field_name]
    return struct_fields.get(field_name)


_SIMPLE_PTR_CAST_RE = re.compile(
    r'^(?:\(\s*(?:(?:const|volatile|unsigned|signed)\s+)*(?:char|wchar_t|uint8_t|int8_t|byte|void)\s*\*+\s*\)\s*)+'
)


def _strip_simple_ptr_cast(expr: str) -> str:
    """Strips leading C pointer casts such as `(char *)`, `(unsigned char *)`, or `(void *)`."""
    s = expr.strip()
    while True:
        m = _SIMPLE_PTR_CAST_RE.match(s)
        if not m:
            break
        s = s[m.end():].strip()
    return s


def _lookup_dest_buffer(
    dest_expr: Optional[str],
    func_buffers: Dict[str, int],
    struct_fields: Dict[str, int],
    func_aliases: Optional[Dict[str, str]] = None,
    struct_fields_by_type: Optional[Dict[str, Dict[str, int]]] = None,
    struct_var_types: Optional[Dict[str, str]] = None,
) -> Tuple[Optional[str], Optional[int]]:
    if not dest_expr:
        return None, None
    cleaned = _strip_simple_ptr_cast(re.sub(r'^&\s*', '', dest_expr.strip()))
    while cleaned.startswith("(") and cleaned.endswith(")"):
        inner = cleaned[1:-1].strip()
        if not inner:
            break
        cleaned = _strip_simple_ptr_cast(inner)
    m_plain = re.match(r'^([A-Za-z_]\w*)$', cleaned)
    if m_plain:
        var = m_plain.group(1)
        if var in func_buffers:
            return var, func_buffers[var]
        if func_aliases and var in func_aliases:
            root_var = _resolve_alias_target(var, func_aliases)
            if root_var in func_buffers:
                return var, func_buffers[root_var]
            m_alias_field = re.match(r'^([A-Za-z_]\w*)(?:->|\.)([A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*)*)$', root_var)
            if m_alias_field:
                field_chain = re.sub(r'->', '.', m_alias_field.group(2))
                cap = _lookup_struct_field_cap(
                    m_alias_field.group(1),
                    field_chain,
                    struct_fields,
                    func_aliases=func_aliases,
                    struct_fields_by_type=struct_fields_by_type,
                    struct_var_types=struct_var_types,
                )
                return var, cap
        return var, None
    m_chain = re.match(
        r'^([A-Za-z_]\w*)(?:\s*\[\s*[^\[\]]+\s*\])?((?:(?:->|\.)[A-Za-z_]\w*(?:\s*\[\s*[^\[\]]+\s*\])?)+)$',
        cleaned,
    )
    if m_chain:
        base_var = m_chain.group(1)
        tail = m_chain.group(2)
        ends_with_idx = bool(re.search(r'\[\s*[^\[\]]+\s*\]$', tail))
        norm_segments = re.findall(r'(?:->|\.)([A-Za-z_]\w*)', tail)
        if norm_segments:
            chain_key = ".".join(norm_segments) + ("[]" if ends_with_idx else "")
            cap = _lookup_struct_field_cap(
                base_var,
                chain_key,
                struct_fields,
                func_aliases=func_aliases,
                struct_fields_by_type=struct_fields_by_type,
                struct_var_types=struct_var_types,
            )
            return cleaned, cap
    m_row = re.match(r'^([A-Za-z_]\w*)\s*\[\s*[^\[\]]+\s*\]$', cleaned)
    if m_row:
        arr_name = m_row.group(1)
        row_key = f"{arr_name}[]"
        if row_key in func_buffers:
            return cleaned, func_buffers[row_key]
        if func_aliases and arr_name in func_aliases:
            root_arr = _resolve_alias_target(arr_name, func_aliases)
            if f"{root_arr}[]" in func_buffers:
                return cleaned, func_buffers[f"{root_arr}[]"]
        return cleaned, None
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


def _resolve_strncpy_copy_len(
    n_expr: str,
    dst_expr: str,
    buf_size: int,
    macros: Dict[str, int],
) -> Optional[int]:
    """Resolves strncpy's 3rd argument (copy length) to a positive integer."""
    dst_norm = re.sub(r'\s+', '', re.sub(r'^&\s*', '', dst_expr.strip()))
    n_raw = n_expr.strip()
    n_norm = re.sub(r'\s+', '', n_raw)
    while n_norm.startswith("(") and n_norm.endswith(")"):
        n_norm = n_norm[1:-1]
    m_sizeof = re.match(rf'^sizeof\({re.escape(dst_norm)}\)(?:-(\d+))?$', n_norm)
    if m_sizeof:
        sub = int(m_sizeof.group(1)) if m_sizeof.group(1) else 0
        val = buf_size - sub
        return val if val > 0 else None
    val = _resolve_size_token(n_raw, macros)
    return val if (val is not None and val > 0) else None


def _is_explicit_null_termination_stmt(
    stmt_text: str,
    dst_expr: str,
    cap: int,
    copy_len: int,
    macros: Dict[str, int],
) -> bool:
    """Returns True if stmt_text explicitly null-terminates dst_expr within [0, cap - 1]."""
    clean = re.sub(r'//.*', '', stmt_text)
    clean = re.sub(r'/\*.*?\*/', '', clean, flags=re.DOTALL)
    compact = re.sub(r'\s+', '', clean)
    dst_norm = re.sub(r'\s+', '', re.sub(r'^&\s*', '', dst_expr.strip()))
    m = re.match(rf'^{re.escape(dst_norm)}\[(.+?)\]=(?:0|\'\\0\'|\'\\x00\');?$', compact)
    if not m:
        return False
    idx_norm = m.group(1)
    while idx_norm.startswith("(") and idx_norm.endswith(")"):
        idx_norm = idx_norm[1:-1]
    m_sizeof = re.match(rf'^sizeof\({re.escape(dst_norm)}\)(?:-(\d+))?$', idx_norm)
    if m_sizeof:
        sub = int(m_sizeof.group(1)) if m_sizeof.group(1) else 0
        idx_val: Optional[int] = cap - sub
    else:
        idx_val = _resolve_size_token(idx_norm, macros)
    if idx_val is None:
        return False
    return 0 <= idx_val < cap and (idx_val <= copy_len or idx_val == cap - 1)


def _extract_non_null_guarded_ptrs(cond_text: str, is_early_exit: bool = False) -> Set[str]:
    """Extracts pointer expressions proved non-NULL by an if-condition (or early-exit negation)."""
    guarded: Set[str] = set()
    if not cond_text:
        return guarded
    cleaned = cond_text.strip()
    while cleaned.startswith("(") and cleaned.endswith(")"):
        cleaned = cleaned[1:-1].strip()
    sep = r'\s*\|\|\s*' if is_early_exit else r'\s*&&\s*'
    ptr_re = r'([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?)'
    for part in re.split(sep, cleaned):
        clause = part.strip()
        while clause.startswith("(") and clause.endswith(")"):
            clause = clause[1:-1].strip()
        if not is_early_exit:
            m = (
                re.match(rf'^{ptr_re}\s*!=\s*(?:NULL|0)$', clause)
                or re.match(rf'^(?:NULL|0)\s*!=\s*{ptr_re}$', clause)
                or re.match(rf'^{ptr_re}$', clause)
            )
            if m:
                p = re.sub(r'\s+', '', m.group(1))
                if p not in ("NULL", "0", "1", "true", "false"):
                    guarded.add(p)
        else:
            m = (
                re.match(rf'^{ptr_re}\s*==\s*(?:NULL|0)$', clause)
                or re.match(rf'^(?:NULL|0)\s*==\s*{ptr_re}$', clause)
                or re.match(rf'^!\s*{ptr_re}$', clause)
            )
            if m:
                p = re.sub(r'\s+', '', m.group(1))
                if p not in ("NULL", "0", "1", "true", "false"):
                    guarded.add(p)
    return guarded


def _branch_always_exits(branch_node: Optional[ASTNode]) -> bool:
    """Returns True if an if/else branch terminates control flow via return/exit/abort."""
    if branch_node is None:
        return False
    target = branch_node
    if target.type_name == "else_clause":
        stmts = [c for c in target.children if c.type_name != "else"]
        if not stmts:
            return False
        target = stmts[0]
    if target.type_name == "return_statement":
        return True
    if target.type_name == "compound_statement":
        stmts = [c for c in target.children if c.type_name not in ("{", "}", "comment")]
        if stmts and _branch_always_exits(stmts[-1]):
            return True
    if target.type_name == "expression_statement":
        return bool(re.search(r'\b(?:exit|abort)\s*\(', target.text))
    return False


def _extract_realloc_self_assign(assign_node: ASTNode) -> Optional[Tuple[str, List[str]]]:
    """Detects `ptr = realloc(ptr, new_size)` (including casts) and returns (ptr_expr, args)."""
    if assign_node.type_name != "assignment_expression" or len(assign_node.children) < 3:
        return None
    lhs_node = assign_node.children[0]
    op_node = assign_node.children[1]
    if op_node.text.strip() != "=":
        return None
    rhs_node = assign_node.children[2]

    def _find_call(n: ASTNode) -> Optional[ASTNode]:
        if n.type_name == "call_expression":
            return n
        if n.type_name in ("parenthesized_expression", "cast_expression"):
            for ch in n.children:
                found = _find_call(ch)
                if found is not None:
                    return found
        return None

    call_node = _find_call(rhs_node)
    if call_node is None:
        return None
    callee, args = _extract_call_info(call_node)
    if callee != "realloc" or len(args) < 2:
        return None

    lhs_raw = lhs_node.text.strip()
    lhs_norm = re.sub(r'\s+', '', lhs_raw)
    arg0_norm = re.sub(r'\s+', '', args[0].strip())
    if lhs_norm and lhs_norm == arg0_norm:
        return lhs_raw, args
    return None


def _scan_ast_tree_sitter(
    root: ASTNode,
    code: str,
    cwe_filter: Optional[str],
    target_lines: Optional[Tuple[int, int]] = None,
    file_path: str = "",
    include_dirs: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """Single-pass tree-sitter AST scanner for vulnerable sinks."""
    macros, struct_fields_by_type, struct_fields = _load_code_and_header_context(
        code,
        file_path=file_path,
        include_dirs=include_dirs,
    )
    global_buffers = _extract_global_buffer_sizes(code, macros, root=root)
    struct_types = set(struct_fields_by_type.keys())
    global_decl_text = "\n".join(c.text for c in root.children if c.type_name != "function_definition")
    global_var_types = _extract_struct_var_types(re.sub(r'\{[^{}]*\}', ' ', global_decl_text), struct_types)
    call_graph_cache: Optional[Dict[str, Any]] = None
    findings: List[Dict[str, Any]] = []
    seen_lines: set = set()
    guard_seq = [0]

    def _next_guard_id() -> int:
        guard_seq[0] += 1
        return guard_seq[0]

    def walk(
        node: ASTNode,
        func_name: str,
        func_buffers: Dict[str, int],
        guard_conds: List[Tuple[str, bool]],
        cwe190_guards: List[Tuple[str, bool]],
        func_start_line: int,
        func_text: str,
        func_var_types: Dict[str, str],
        freed_ptrs: Set[str],
        stmt_end_line: Optional[int] = None,
        following_stmts: Optional[List[ASTNode]] = None,
        guard_ids: Optional[List[int]] = None,
        stale_guards_by_ptr: Optional[Dict[str, Set[int]]] = None,
    ) -> None:
        nonlocal call_graph_cache
        curr_func = func_name
        curr_buffers = func_buffers
        curr_func_start = func_start_line
        curr_func_text = func_text
        curr_var_types = func_var_types
        curr_freed = freed_ptrs
        curr_guard_ids = guard_ids if guard_ids is not None else []
        curr_stale = stale_guards_by_ptr if stale_guards_by_ptr is not None else {}

        if node.type_name == "function_definition":
            if target_lines is not None and (node.end_line < target_lines[0] or node.start_line > target_lines[1]):
                return
            curr_func = _extract_function_name(node)
            curr_func_start = node.start_line
            curr_func_text = node.text
            curr_buffers, _ = _extract_function_buffers_and_aliases(node.text, macros, base_buffers=global_buffers)
            curr_var_types = dict(global_var_types)
            curr_var_types.update(_extract_struct_var_types(node.text, struct_types))
            curr_freed = set()
            curr_stale = {}

            legacy_info = inspect_legacy_c_signature(node, code)
            if legacy_info is not None:
                cwe = legacy_info["cwe"]
                if not cwe_filter or cwe_filter.upper() in (cwe, "ALL"):
                    if (
                        target_lines is None
                        or (legacy_info["line"] <= target_lines[1] and legacy_info["end_line"] >= target_lines[0])
                    ):
                        if legacy_info["line"] not in seen_lines:
                            seen_lines.add(legacy_info["line"])
                            findings.append({
                                "line": legacy_info["line"],
                                "end_line": legacy_info["end_line"],
                                "function": curr_func,
                                "sink_name": legacy_info["kind"],
                                "cwe": cwe,
                                "code": "\n".join(code.splitlines()[legacy_info["line"] - 1:legacy_info["end_line"]]).strip(),
                                "args": [],
                                "buffer_var": None,
                                "buffer_size": None,
                                "message": legacy_info["message"],
                            })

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
            freed_before = set(curr_freed)
            stale_before = {k: set(v) for k, v in curr_stale.items()}
            if cond_node is not None:
                walk(cond_node, curr_func, curr_buffers, guard_conds, cwe190_guards, curr_func_start, curr_func_text, curr_var_types, curr_freed, guard_ids=curr_guard_ids, stale_guards_by_ptr=curr_stale)
            cons_freed = set(freed_before)
            cons_stale = {k: set(v) for k, v in stale_before.items()}
            cons_gid = _next_guard_id() if cond_text else None
            if consequence_node is not None:
                walk(
                    consequence_node,
                    curr_func,
                    curr_buffers,
                    guard_conds + ([(cond_text, False)] if cond_text else []),
                    cwe190_guards + ([(cond_text, False)] if cond_text else []),
                    curr_func_start,
                    curr_func_text,
                    curr_var_types,
                    cons_freed,
                    guard_ids=curr_guard_ids + ([cons_gid] if cons_gid is not None else []),
                    stale_guards_by_ptr=cons_stale,
                )
            alt_freed = set(freed_before)
            alt_stale = {k: set(v) for k, v in stale_before.items()}
            if alternative_node is not None:
                walk(alternative_node, curr_func, curr_buffers, guard_conds, cwe190_guards, curr_func_start, curr_func_text, curr_var_types, alt_freed, guard_ids=curr_guard_ids, stale_guards_by_ptr=alt_stale)

            guarded_non_null = _extract_non_null_guarded_ptrs(cond_text, is_early_exit=False)
            if alternative_node is None:
                if not _branch_always_exits(consequence_node):
                    for gp in guarded_non_null:
                        if gp in curr_freed and gp not in cons_freed:
                            curr_freed.discard(gp)
                    curr_freed.update(cons_freed)
                    for k, v in cons_stale.items():
                        curr_stale.setdefault(k, set()).update(v)
            else:
                merged: Set[str] = set()
                merged_stale: Dict[str, Set[int]] = {}
                if not _branch_always_exits(consequence_node):
                    merged |= cons_freed
                    for k, v in cons_stale.items():
                        merged_stale.setdefault(k, set()).update(v)
                if not _branch_always_exits(alternative_node):
                    merged |= alt_freed
                    for k, v in alt_stale.items():
                        merged_stale.setdefault(k, set()).update(v)
                curr_freed.clear()
                curr_freed.update(merged)
                curr_stale.clear()
                curr_stale.update(merged_stale)
            return

        if node.type_name == "expression_statement":
            non_semi = [c for c in node.children if c.type_name != ";"]
            if len(non_semi) == 1 and non_semi[0].type_name in ("call_expression", "assignment_expression"):
                walk(
                    non_semi[0],
                    curr_func,
                    curr_buffers,
                    guard_conds,
                    cwe190_guards,
                    curr_func_start,
                    curr_func_text,
                    curr_var_types,
                    curr_freed,
                    stmt_end_line=node.end_line,
                    following_stmts=following_stmts,
                    guard_ids=curr_guard_ids,
                    stale_guards_by_ptr=curr_stale,
                )
                return

        if node.type_name == "assignment_expression":
            if node.children:
                lhs_norm = re.sub(r'\s+', '', node.children[0].text.strip())
                curr_freed.discard(lhs_norm)
                curr_stale.pop(lhs_norm, None)
            realloc_info = _extract_realloc_self_assign(node)
            if realloc_info is not None:
                ptr_expr, r_args = realloc_info
                cwe = "CWE-401"
                if not cwe_filter or cwe_filter.upper() in (cwe, "ALL"):
                    if node.start_line not in seen_lines:
                        seen_lines.add(node.start_line)
                        end_l = max(node.end_line, stmt_end_line) if stmt_end_line is not None else node.end_line
                        findings.append({
                            "line": node.start_line,
                            "end_line": end_l,
                            "start_col": node.start_col,
                            "end_col": node.end_col,
                            "function": curr_func,
                            "sink_name": "realloc",
                            "cwe": cwe,
                            "code": node.text.strip(),
                            "args": r_args,
                            "buffer_var": ptr_expr,
                            "buffer_size": None,
                            "message": f"Potential CWE-401 memory leak: self-assigning realloc() to '{ptr_expr}' loses pointer on NULL.",
                        })
                return

        if node.type_name == "declaration":
            for ch in node.children:
                if ch.type_name in _PARAM_DECL_TYPES or ch.type_name == "init_declarator":
                    ident = _extract_declarator_ident(ch)
                    if ident:
                        curr_freed.discard(ident)

        if node.type_name == "call_expression":
            callee, args = _extract_call_info(node)
            call_end_line = max(node.end_line, stmt_end_line) if stmt_end_line is not None else node.end_line
            if callee in UNSAFE_CWE120_SINKS:
                if callee in ("scanf", "sscanf", "fscanf"):
                    fmt_idx = 0 if callee == "scanf" else 1
                    if len(args) <= fmt_idx or not re.search(r'%(?!\d)l?s', args[fmt_idx]):
                        for child in node.children:
                            walk(child, curr_func, curr_buffers, guard_conds, cwe190_guards, curr_func_start, curr_func_text, curr_var_types, curr_freed)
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

                dest_ident, buf_size = _lookup_dest_buffer(
                    raw_target,
                    scoped_buffers,
                    struct_fields,
                    scoped_aliases,
                    struct_fields_by_type=struct_fields_by_type,
                    struct_var_types=curr_var_types,
                )
                if buf_size is None and raw_target and curr_func and curr_func != "<global>":
                    if call_graph_cache is None:
                        call_graph_cache = build_same_file_call_graph(root)
                    dest_ident, buf_size = resolve_buffer_capacity(
                        raw_target,
                        code,
                        func_name=curr_func,
                        sink_line=node.start_line,
                        func_buffers=scoped_buffers,
                        struct_fields=struct_fields,
                        func_aliases=scoped_aliases,
                        struct_fields_by_type=struct_fields_by_type,
                        struct_var_types=curr_var_types,
                        macros=macros,
                        global_buffers=global_buffers,
                        global_var_types=global_var_types,
                        call_graph=call_graph_cache,
                        root=root,
                        func_text=curr_func_text,
                        func_start_line=curr_func_start,
                        file_path=file_path,
                        include_dirs=include_dirs,
                    )

                is_guarded = any(
                    _is_guard_condition(
                        g_cond,
                        args,
                        callee,
                        buf_size=buf_size,
                        macros=macros,
                        is_early_exit=g_early,
                    )
                    for g_cond, g_early in guard_conds
                )
                is_safe_strncat = callee == "strncat" and _is_safe_strncat(args, buf_size, macros)
                if not is_guarded and not is_safe_strncat and not _is_literal_safe_sink(callee, args, buf_size):
                    cwe = "CWE-120"
                    if not cwe_filter or cwe_filter.upper() in (cwe, "ALL"):
                        if node.start_line not in seen_lines:
                            seen_lines.add(node.start_line)
                            findings.append({
                                "line": node.start_line,
                                "end_line": call_end_line,
                                "start_col": node.start_col,
                                "end_col": node.end_col,
                                "function": curr_func,
                                "sink_name": callee,
                                "cwe": cwe,
                                "code": node.text.strip(),
                                "args": args,
                                "buffer_var": dest_ident,
                                "buffer_size": buf_size,
                                "message": f"Unguarded {callee}() call without bounds check ({cwe}).",
                            })
            elif callee == "strncpy" and len(args) >= 3:
                raw_target = args[0].strip() if args else None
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
                dest_ident, buf_size = _lookup_dest_buffer(
                    raw_target,
                    scoped_buffers,
                    struct_fields,
                    scoped_aliases,
                    struct_fields_by_type=struct_fields_by_type,
                    struct_var_types=curr_var_types,
                )
                if buf_size is None and raw_target and curr_func and curr_func != "<global>":
                    if call_graph_cache is None:
                        call_graph_cache = build_same_file_call_graph(root)
                    dest_ident, buf_size = resolve_buffer_capacity(
                        raw_target,
                        code,
                        func_name=curr_func,
                        sink_line=node.start_line,
                        func_buffers=scoped_buffers,
                        struct_fields=struct_fields,
                        func_aliases=scoped_aliases,
                        struct_fields_by_type=struct_fields_by_type,
                        struct_var_types=curr_var_types,
                        macros=macros,
                        global_buffers=global_buffers,
                        global_var_types=global_var_types,
                        call_graph=call_graph_cache,
                        root=root,
                        func_text=curr_func_text,
                        func_start_line=curr_func_start,
                        file_path=file_path,
                        include_dirs=include_dirs,
                    )
                if buf_size is not None and buf_size > 0 and raw_target:
                    copy_len = _resolve_strncpy_copy_len(args[2], raw_target, buf_size, macros)
                    if copy_len is not None:
                        is_terminated = False
                        dst_norm = re.sub(r'\s+', '', re.sub(r'^&\s*', '', raw_target))
                        for next_stmt in (following_stmts or [])[:2]:
                            if _is_explicit_null_termination_stmt(next_stmt.text, raw_target, buf_size, copy_len, macros):
                                is_terminated = True
                                break
                            if re.search(rf'\b{re.escape(dst_norm)}\b', next_stmt.text):
                                break
                        if not is_terminated:
                            cwe = "CWE-170"
                            if not cwe_filter or cwe_filter.upper() in (cwe, "ALL"):
                                if node.start_line not in seen_lines:
                                    seen_lines.add(node.start_line)
                                    findings.append({
                                        "line": node.start_line,
                                        "end_line": call_end_line,
                                        "start_col": node.start_col,
                                        "end_col": node.end_col,
                                        "function": curr_func,
                                        "sink_name": "strncpy",
                                        "cwe": cwe,
                                        "code": node.text.strip(),
                                        "args": args,
                                        "buffer_var": dest_ident,
                                        "buffer_size": buf_size,
                                        "message": f"Missing explicit null-terminator after strncpy() on '{dest_ident}' (CWE-170 / STR32-C).",
                                    })
            elif callee in ("snprintf", "vsnprintf") and len(args) >= 2:
                raw_target = args[0].strip() if args else None
                size_val = _resolve_size_token(args[1].strip(), macros)
                if raw_target and size_val is not None:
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
                    dest_ident, buf_size = _lookup_dest_buffer(
                        raw_target,
                        scoped_buffers,
                        struct_fields,
                        scoped_aliases,
                        struct_fields_by_type=struct_fields_by_type,
                        struct_var_types=curr_var_types,
                    )
                    if buf_size is not None and size_val > buf_size:
                        cwe = "CWE-120"
                        if not cwe_filter or cwe_filter.upper() in (cwe, "ALL"):
                            if node.start_line not in seen_lines:
                                seen_lines.add(node.start_line)
                                findings.append({
                                    "line": node.start_line,
                                    "end_line": call_end_line,
                                    "start_col": node.start_col,
                                    "end_col": node.end_col,
                                    "function": curr_func,
                                    "sink_name": callee,
                                    "cwe": cwe,
                                    "code": node.text.strip(),
                                    "args": args,
                                    "buffer_var": dest_ident,
                                    "buffer_size": buf_size,
                                    "message": f"{callee}() size bound ({size_val}) exceeds buffer '{dest_ident}' capacity ({buf_size}) ({cwe}).",
                                })
            elif callee == "free" and len(args) == 1:
                ptr_raw = args[0].strip()
                ptr_norm = re.sub(r'\s+', '', ptr_raw)
                if ptr_norm:
                    stale_ids = curr_stale.get(ptr_norm, set())
                    non_null_ptrs: Set[str] = set()
                    for g_idx, (g_cond, g_early) in enumerate(guard_conds):
                        gid = curr_guard_ids[g_idx] if g_idx < len(curr_guard_ids) else -1
                        if gid not in stale_ids:
                            non_null_ptrs |= _extract_non_null_guarded_ptrs(g_cond, g_early)
                    if ptr_norm in curr_freed and ptr_norm not in non_null_ptrs:
                        cwe = "CWE-415"
                        if not cwe_filter or cwe_filter.upper() in (cwe, "ALL"):
                            if node.start_line not in seen_lines:
                                seen_lines.add(node.start_line)
                                findings.append({
                                    "line": node.start_line,
                                    "end_line": call_end_line,
                                    "start_col": node.start_col,
                                    "end_col": node.end_col,
                                    "function": curr_func,
                                    "sink_name": "free",
                                    "cwe": cwe,
                                    "code": node.text.strip(),
                                    "args": args,
                                    "buffer_var": ptr_raw,
                                    "buffer_size": None,
                                    "message": f"Potential CWE-415 double-free on '{ptr_raw}' without NULL guard or reset.",
                                })
                    curr_freed.add(ptr_norm)
                    curr_stale.setdefault(ptr_norm, set()).update(curr_guard_ids)
            elif callee in ("malloc", "calloc"):
                cwe190_info = _extract_cwe190_info(callee, args, macros)
                if cwe190_info and not _is_cwe190_guard_condition(cwe190_guards, cwe190_info):
                    cwe = "CWE-190"
                    if not cwe_filter or cwe_filter.upper() in (cwe, "ALL"):
                        if node.start_line not in seen_lines:
                            seen_lines.add(node.start_line)
                            findings.append({
                                "line": node.start_line,
                                "end_line": call_end_line,
                                "start_col": node.start_col,
                                "end_col": node.end_col,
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
                if not _is_c_string_literal(args[0]):
                    cwe = "CWE-134"
                    if not cwe_filter or cwe_filter.upper() in (cwe, "ALL"):
                        if node.start_line not in seen_lines:
                            seen_lines.add(node.start_line)
                            findings.append({
                                "line": node.start_line,
                                "end_line": call_end_line,
                                "start_col": node.start_col,
                                "end_col": node.end_col,
                                "function": curr_func,
                                "sink_name": "printf",
                                "cwe": cwe,
                                "code": node.text.strip(),
                                "args": args,
                                "buffer_var": None,
                                "buffer_size": None,
                                "message": "Potential CWE-134 uncontrolled format string in printf().",
                            })
            elif callee == "fprintf" and len(args) == 2:
                if not _is_c_string_literal(args[1]):
                    cwe = "CWE-134"
                    if not cwe_filter or cwe_filter.upper() in (cwe, "ALL"):
                        if node.start_line not in seen_lines:
                            seen_lines.add(node.start_line)
                            findings.append({
                                "line": node.start_line,
                                "end_line": call_end_line,
                                "start_col": node.start_col,
                                "end_col": node.end_col,
                                "function": curr_func,
                                "sink_name": "fprintf",
                                "cwe": cwe,
                                "code": node.text.strip(),
                                "args": args,
                                "buffer_var": None,
                                "buffer_size": None,
                                "message": "Potential CWE-134 uncontrolled format string in fprintf().",
                            })

        if node.type_name == "compound_statement":
            block_guards = list(guard_conds)
            block_cwe190_guards = list(cwe190_guards)
            block_guard_ids = list(curr_guard_ids)
            stmt_children = [c for c in node.children if c.type_name not in ("{", "}", "comment")]
            stmt_pos = 0
            for child in node.children:
                next_stmts: Optional[List[ASTNode]] = None
                if stmt_pos < len(stmt_children) and child is stmt_children[stmt_pos]:
                    next_stmts = stmt_children[stmt_pos + 1:]
                    stmt_pos += 1
                walk(
                    child,
                    curr_func,
                    curr_buffers,
                    block_guards,
                    block_cwe190_guards,
                    curr_func_start,
                    curr_func_text,
                    curr_var_types,
                    curr_freed,
                    following_stmts=next_stmts,
                    guard_ids=block_guard_ids,
                    stale_guards_by_ptr=curr_stale,
                )
                if child.type_name == "if_statement":
                    has_early_exit = any(kw in child.text for kw in ("return", "exit(", "abort("))
                    if has_early_exit:
                        cond_child = next((c for c in child.children if c.type_name == "parenthesized_expression"), None)
                        if cond_child:
                            block_guards.append((cond_child.text, True))
                            block_cwe190_guards.append((cond_child.text, True))
                            block_guard_ids.append(_next_guard_id())
            return

        for child in node.children:
            walk(child, curr_func, curr_buffers, guard_conds, cwe190_guards, curr_func_start, curr_func_text, curr_var_types, curr_freed, guard_ids=curr_guard_ids, stale_guards_by_ptr=curr_stale)

    walk(root, "<global>", dict(global_buffers), [], [], 1, "", dict(global_var_types), set())
    findings.sort(key=lambda item: item["line"])
    return findings


def _scan_fallback_lines(
    code: str,
    cwe_filter: Optional[str],
    file_path: str = "",
    include_dirs: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """Single-pass regex fallback scanner when tree-sitter is unavailable."""
    macros, _, struct_fields = _load_code_and_header_context(
        code,
        file_path=file_path,
        include_dirs=include_dirs,
    )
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
    include_dirs: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """
    Single-pass AST/TaintTracer scanner across the entire file.
    Detects vulnerable sink lines, enclosing functions, CWE classifications,
    and destination buffer capacities (stack, heap, struct fields, and local headers).
    """
    uaf_findings = _scan_cwe416_use_after_free(code, cwe_filter, target_lines=target_lines)
    try:
        root = parse_code(code, file_path=file_path or None)
        if root.children and any(c.type_name == "function_definition" for c in root.children):
            res = _scan_ast_tree_sitter(
                root,
                code,
                cwe_filter,
                target_lines=target_lines,
                file_path=file_path,
                include_dirs=include_dirs,
            ) + uaf_findings
            res.sort(key=lambda item: item["line"])
            return res
        ast_findings = _scan_ast_tree_sitter(
            root,
            code,
            cwe_filter,
            target_lines=target_lines,
            file_path=file_path,
            include_dirs=include_dirs,
        )
        if ast_findings or uaf_findings:
            res = ast_findings + uaf_findings
            res.sort(key=lambda item: item["line"])
            return res
    except Exception as e:
        logger.warning(f"AST scan failed ({e}), falling back to line scanner.")

    findings = _scan_fallback_lines(code, cwe_filter, file_path=file_path, include_dirs=include_dirs) + uaf_findings
    findings.sort(key=lambda item: item["line"])
    if target_lines is not None:
        return [f for f in findings if target_lines[0] <= f["line"] <= target_lines[1]]
    return findings


def verify_taint_tracer(
    file_path: str,
    code: str,
    target_lines: Optional[Tuple[int, int]] = None,
    use_semgrep: bool = True,
    include_dirs: Optional[Sequence[str]] = None,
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

    all_findings = scan_vulnerabilities(code, file_path=file_path, target_lines=target_lines, include_dirs=include_dirs)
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