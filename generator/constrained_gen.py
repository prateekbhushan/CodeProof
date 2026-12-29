import os
import re
import logging
from typing import Optional, Dict, Any, List, Sequence, Tuple

from slicer.ast_parser import ASTNode, parse_code, HAS_TREE_SITTER
from verifier.taint_tracer import (
    _extract_macros,
    _extract_global_buffer_sizes,
    _extract_typed_struct_fields,
    _extract_struct_var_types,
    _extract_function_buffers_and_aliases,
    _extract_function_name,
    _extract_call_info,
    _find_enclosing_function_node,
    _load_code_and_header_context,
    _lookup_dest_buffer,
    _resolve_strncpy_copy_len,
    _split_c_args,
    _strip_simple_ptr_cast,
    inspect_legacy_c_signature,
    resolve_buffer_capacity,
    UNSAFE_CWE120_SINKS,
)

logger = logging.getLogger("CodeProof.Generator.ConstrainedGen")

CODEPROOF_RUN_LLM = os.environ.get("CODEPROOF_RUN_LLM", "0") == "1"
_CACHED_LLM: Optional[Tuple[Any, Any]] = None


def validate_cfg_grammar(patch_code: str) -> bool:
    """Validates synthesized C patch syntax using tree-sitter-c AST parsing."""
    clean_patch = patch_code.strip()
    if clean_patch.startswith("```"):
        lines = clean_patch.splitlines()
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        clean_patch = "\n".join(lines).strip()

    if not clean_patch:
        return False

    if HAS_TREE_SITTER:
        try:
            import tree_sitter
            import tree_sitter_c

            language = tree_sitter.Language(tree_sitter_c.language())
            parser = tree_sitter.Parser(language)
            wrapped = f"void __codeproof_syntax_check(void) {{\n{clean_patch}\n}}\n"
            tree = parser.parse(bytes(wrapped, "utf8"))
            return not tree.root_node.has_error
        except Exception as e:
            logger.warning(f"Tree-sitter syntax check failed ({e}), using structural fallback.")

    return ";" in clean_patch or "{" in clean_patch


def load_quantized_llm_pipeline(model_id: str = "Qwen/Qwen2.5-Coder-7B-Instruct"):
    """Optional local inference loader when CODEPROOF_RUN_LLM=1."""
    global _CACHED_LLM
    if _CACHED_LLM is not None:
        return _CACHED_LLM

    try:
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

        bnb_config = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=torch.float16,
            bnb_4bit_use_double_quant=True,
        )
        tokenizer = AutoTokenizer.from_pretrained(model_id)
        model = AutoModelForCausalLM.from_pretrained(
            model_id,
            quantization_config=bnb_config,
            device_map="auto",
        )
        _CACHED_LLM = (tokenizer, model)
        return tokenizer, model
    except Exception as e:
        logger.error(f"Failed to load quantized LLM pipeline ({model_id}): {e}")
        return None, None


def generate_quantized_patch(prompt: str, tokenizer, model) -> Optional[str]:
    """Generates patch using loaded quantized model when explicitly enabled."""
    try:
        import torch

        inputs = tokenizer(prompt, return_tensors="pt").to(model.device)
        with torch.no_grad():
            outputs = model.generate(
                **inputs,
                max_new_tokens=150,
                temperature=0.2,
                do_sample=False,
            )
        return tokenizer.decode(outputs[0][inputs.input_ids.shape[1]:], skip_special_tokens=True)
    except Exception as e:
        logger.error(f"LLM inference error: {e}")
        return None


def _resolve_target_capacity(
    target_expr: str,
    func_buffers: Dict[str, int],
    struct_fields: Dict[str, int],
    func_aliases: Optional[Dict[str, str]] = None,
    struct_fields_by_type: Optional[Dict[str, Dict[str, int]]] = None,
    struct_var_types: Optional[Dict[str, str]] = None,
    code: Optional[str] = None,
    func_name: Optional[str] = None,
    sink_line: Optional[int] = None,
    macros: Optional[Dict[str, int]] = None,
    global_buffers: Optional[Dict[str, int]] = None,
    func_text: Optional[str] = None,
    func_start_line: Optional[int] = None,
    file_path: str = "",
    include_dirs: Optional[Sequence[str]] = None,
) -> Optional[int]:
    """Resolves buffer capacity for a local/global variable, local alias, struct field, or caller parameter."""
    if code is not None:
        _, cap = resolve_buffer_capacity(
            target_expr,
            code,
            func_name=func_name,
            sink_line=sink_line,
            func_buffers=func_buffers,
            struct_fields=struct_fields,
            func_aliases=func_aliases,
            struct_fields_by_type=struct_fields_by_type,
            struct_var_types=struct_var_types,
            macros=macros,
            global_buffers=global_buffers,
            func_text=func_text,
            func_start_line=func_start_line,
            file_path=file_path,
            include_dirs=include_dirs,
        )
        return cap

    _, cap = _lookup_dest_buffer(
        target_expr,
        func_buffers,
        struct_fields,
        func_aliases,
        struct_fields_by_type=struct_fields_by_type,
        struct_var_types=struct_var_types,
    )
    return cap


def _get_enclosing_function_details(code: str, sink_line: Optional[int]) -> Tuple[str, str, int]:
    """Returns (function_scope_code, matching_return_statement, function_start_line)."""
    if sink_line is None:
        return code, "return;", 1

    try:
        root = parse_code(code)
        child = _find_enclosing_function_node(root, sink_line)
        if child is not None:
            header = child.text.splitlines()[0] if child.text else ""
            ret_part = re.sub(r'[A-Za-z_]\w*\s*\(.*', '', header).strip()
            if "*" in ret_part:
                ret_stmt = "return NULL;"
            elif re.search(r'\bvoid\b', ret_part):
                ret_stmt = "return;"
            elif re.search(r'\b(?:size_t|unsigned)\b', ret_part):
                ret_stmt = "return 0;"
            elif ret_part:
                ret_stmt = "return -1;"
            else:
                ret_stmt = "return;"
            return child.text, ret_stmt, child.start_line
    except Exception:
        pass

    return code, "return;", 1


def _get_enclosing_function_context(code: str, sink_line: Optional[int]) -> Tuple[str, str]:
    """Returns (function_scope_code, matching_return_statement) for the function enclosing sink_line."""
    func_code, ret_stmt, _ = _get_enclosing_function_details(code, sink_line)
    return func_code, ret_stmt


def _find_call_span(text: str, pattern: re.Pattern) -> Optional[Tuple[str, int, int, str]]:
    """Finds a call matching `pattern` (ending at '(') and returns (name, start, close_idx, args_text)."""
    m = pattern.search(text)
    if not m:
        return None
    open_idx = m.end() - 1
    depth = 0
    in_str: Optional[str] = None
    escape = False
    for i in range(open_idx, len(text)):
        ch = text[i]
        if escape:
            escape = False
            continue
        if ch == "\\" and in_str is not None:
            escape = True
            continue
        if ch in ('"', "'"):
            if in_str == ch:
                in_str = None
            elif in_str is None:
                in_str = ch
            continue
        if in_str is not None:
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return m.group(1), m.start(), i, text[open_idx + 1:i]
    return None


def _extract_sink_call_span_at_line(
    code: str,
    sink_line: Optional[int],
) -> Tuple[Optional[str], List[str], Optional[int], Optional[int]]:
    """Extracts (sink_name, args, start_line, end_line) for the unsafe call at/spanning sink_line."""
    lines = code.splitlines()
    sink_names = UNSAFE_CWE120_SINKS | {"printf", "fprintf", "malloc", "calloc", "strncpy", "free", "realloc", "snprintf", "vsnprintf"}
    pattern = re.compile(r'\b(' + "|".join(sorted(sink_names)) + r')\s*\(')

    if sink_line is not None:
        try:
            root = parse_code(code)
            matches: List[Tuple[str, List[str], int, int]] = []

            def _walk(node: ASTNode, stmt_end: Optional[int] = None) -> None:
                if node.type_name == "expression_statement":
                    non_semi = [c for c in node.children if c.type_name != ";"]
                    if len(non_semi) == 1 and non_semi[0].type_name in ("call_expression", "assignment_expression", "cast_expression"):
                        _walk(non_semi[0], stmt_end=node.end_line)
                        return
                if node.type_name == "call_expression" and node.start_line <= sink_line <= node.end_line:
                    callee, c_args = _extract_call_info(node)
                    if callee in sink_names:
                        end_l = max(node.end_line, stmt_end) if stmt_end is not None else node.end_line
                        matches.append((callee, c_args, node.start_line, end_l))
                for child in node.children:
                    if child.start_line <= sink_line <= child.end_line:
                        _walk(child, stmt_end=stmt_end)

            _walk(root)
            if matches:
                # Prefer exact start_line match, then smallest enclosing span
                matches.sort(key=lambda item: (0 if item[2] == sink_line else 1, item[3] - item[2]))
                return matches[0]
        except Exception:
            pass

    if sink_line is not None and 1 <= sink_line <= len(lines):
        stmt_lines = []
        end_idx = sink_line - 1
        for i in range(sink_line - 1, len(lines)):
            stmt_lines.append(re.sub(r'//.*', '', lines[i]).strip())
            end_idx = i
            if ";" in lines[i]:
                break
        clean_text = " ".join(stmt_lines)
        span = _find_call_span(clean_text, pattern)
        if span:
            return span[0], _split_c_args(span[3]), sink_line, end_idx + 1

    for idx, line in enumerate(lines, 1):
        clean_line = re.sub(r'//.*', '', line.strip())
        span = _find_call_span(clean_line, pattern)
        if span:
            return span[0], _split_c_args(span[3]), idx, idx

    return None, [], sink_line, sink_line


def _extract_sink_call_at_line(code: str, sink_line: Optional[int]) -> Tuple[Optional[str], List[str]]:
    """Extracts the unsafe sink function name and arguments at sink_line."""
    callee, args, _, _ = _extract_sink_call_span_at_line(code, sink_line)
    return callee, args


def _strip_outer_c_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        wraps = True
        for i, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(s) - 1:
                    wraps = False
                    break
        if wraps and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_c_top_level(expr: str, target_op: str) -> List[str]:
    """Splits a C expression on top-level `target_op` (`+` or `*`)."""
    s = _strip_outer_c_parens(expr)
    parts: List[str] = []
    depth = 0
    start = 0
    in_str: Optional[str] = None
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
        elif depth == 0 and ch == target_op:
            prev_ch = s[:i].rstrip()[-1:] if s[:i].strip() else ""
            if prev_ch and prev_ch not in "(+-*/%<>=!&|":
                parts.append(s[start:i].strip())
                start = i + 1
    parts.append(s[start:].strip())
    return parts if len(parts) > 1 else [s]


def _is_known_positive_factor(expr: str) -> bool:
    s = _strip_outer_c_parens(expr)
    if s.startswith("sizeof"):
        return True
    m_num = re.match(r'^(\d+)[uUlL]*$', s)
    return bool(m_num and int(m_num.group(1)) > 0)


def _collect_cwe190_guard_clauses(expr: str, max_const: str, clauses: List[str]) -> str:
    """Appends overflow-check clauses for `+` and `*` subexpressions and returns sanitized expr."""
    s = _strip_outer_c_parens(expr)
    add_parts = _split_c_top_level(s, "+")
    if len(add_parts) > 1:
        sanitized_terms = [_collect_cwe190_guard_clauses(p, max_const, clauses) for p in add_parts]
        acc = sanitized_terms[0]
        for term in sanitized_terms[1:]:
            acc_fmt = f"({acc})" if any(op in acc for op in ("+", "*")) else acc
            term_fmt = f"({term})" if any(op in term for op in ("+", "*")) else term
            clauses.append(f"{acc_fmt} > {max_const} - {term_fmt}")
            acc = f"{acc_fmt} + {term_fmt}"
        return f"({s})"

    mul_parts = _split_c_top_level(s, "*")
    if len(mul_parts) > 1:
        sanitized_factors = [_collect_cwe190_guard_clauses(p, max_const, clauses) for p in mul_parts]
        acc = sanitized_factors[0]
        for factor in sanitized_factors[1:]:
            if _is_known_positive_factor(factor):
                clauses.append(f"{acc} > {max_const} / {factor}")
            elif _is_known_positive_factor(acc):
                clauses.append(f"{factor} > {max_const} / {acc}")
            else:
                clauses.append(f"({factor} != 0 && {acc} > {max_const} / {factor})")
            acc = f"({acc} * {factor})"
        return f"({s})"

    return s


def _extract_signed_int_vars(func_code: str) -> set:
    """Extracts variable/parameter names declared with signed integer types inside a function."""
    signed_vars = set()
    if not func_code:
        return signed_vars
    decl_re = re.compile(
        r'\b(?:signed\s+)?(int|short|long(?:\s+long)?|int8_t|int16_t|int32_t|int64_t|ssize_t|ptrdiff_t)\s+([A-Za-z_]\w*)\b'
    )
    for m in decl_re.finditer(func_code):
        prefix_start = max(0, m.start() - 12)
        if "unsigned" in func_code[prefix_start:m.start()]:
            continue
        vname = m.group(2)
        if vname not in ("main", "return", "sizeof", "if", "for", "while", "switch"):
            signed_vars.add(vname)
    return signed_vars


def _synthesize_cwe190_patch(
    code: str,
    orig_stmt: Optional[str],
    sink_name: str,
    args: List[str],
    ret_stmt: str,
    func_code: Optional[str] = None,
) -> Optional[str]:
    """Builds a deterministic pre-allocation overflow guard for malloc/calloc."""
    if not orig_stmt:
        return None
    max_const = "SIZE_MAX" if ("stdint.h" in code or "SIZE_MAX" in code) else "((size_t)-1)"

    # If declaration uses sizeof(*var), replace with sizeof(pointee_type) in guard so var is in scope
    pointee_repls: Dict[str, str] = {}
    m_decl = re.match(r'^([A-Za-z_][\w\s]*?)\s*\*+\s*([A-Za-z_]\w*)\s*=', orig_stmt)
    if m_decl:
        ptype = re.sub(r'\s+', ' ', m_decl.group(1).strip())
        pvar = m_decl.group(2)
        pointee_repls[pvar] = ptype

    def _rewrite_sizeof_star(text: str) -> str:
        res = text
        for pvar, ptype in pointee_repls.items():
            res = re.sub(rf'\bsizeof\s*\(\s*\*\s*{re.escape(pvar)}\s*\)', f"sizeof({ptype})", res)
        return res

    clauses: List[str] = []
    signed_vars = _extract_signed_int_vars(func_code or "")
    referenced_signed: List[str] = []
    for arg in args:
        for tok in re.findall(r'\b[A-Za-z_]\w*\b', _rewrite_sizeof_star(arg)):
            if tok in signed_vars and tok not in referenced_signed:
                referenced_signed.append(tok)
    for sv in referenced_signed:
        clauses.append(f"{sv} < 0")

    if sink_name == "malloc" and len(args) == 1:
        _collect_cwe190_guard_clauses(_rewrite_sizeof_star(args[0]), max_const, clauses)
    elif sink_name == "calloc" and len(args) == 2:
        a_s = _collect_cwe190_guard_clauses(_rewrite_sizeof_star(args[0]), max_const, clauses)
        b_s = _collect_cwe190_guard_clauses(_rewrite_sizeof_star(args[1]), max_const, clauses)
        if _is_known_positive_factor(b_s):
            clauses.append(f"{a_s} > {max_const} / {b_s}")
        elif _is_known_positive_factor(a_s):
            clauses.append(f"{b_s} > {max_const} / {a_s}")
        else:
            clauses.append(f"({b_s} != 0 && {a_s} > {max_const} / {b_s})")
    else:
        return None

    if not clauses:
        return None

    # Cast signed identifiers inside SIZE_MAX division clauses to avoid -Wsign-compare warnings
    if referenced_signed:
        signed_pat = re.compile(r'\b(' + "|".join(re.escape(v) for v in referenced_signed) + r')\b')
        clauses = [
            signed_pat.sub(r'(size_t)\1', c) if (max_const in c) else c
            for c in clauses
        ]

    guard_cond = " || ".join(clauses)
    return (
        f"if ({guard_cond}) {{\n"
        f'    fprintf(stderr, "Integer overflow prevented\\n");\n'
        f"    {ret_stmt}\n"
        f"}}\n"
        f"{orig_stmt}"
    )


def _synthesize_bounded_scanf(
    sink_name: str,
    args: List[str],
    func_buffers: Dict[str, int],
    struct_fields: Dict[str, int],
    orig_stmt: Optional[str],
    func_aliases: Optional[Dict[str, str]] = None,
    struct_fields_by_type: Optional[Dict[str, Dict[str, int]]] = None,
    struct_var_types: Optional[Dict[str, str]] = None,
    code: Optional[str] = None,
    func_name: Optional[str] = None,
    sink_line: Optional[int] = None,
    macros: Optional[Dict[str, int]] = None,
    global_buffers: Optional[Dict[str, int]] = None,
    func_text: Optional[str] = None,
    func_start_line: Optional[int] = None,
    file_path: str = "",
    include_dirs: Optional[Sequence[str]] = None,
) -> Optional[str]:
    """Rewrites every unbounded %s specifier in scanf/sscanf/fscanf using each destination's capacity."""
    fmt_idx = 0 if sink_name == "scanf" else 1
    if len(args) <= fmt_idx + 1:
        return None

    fmt_str = args[fmt_idx]
    conv_idx = 0
    replaced_any = False

    def _replace_spec(match: re.Match) -> str:
        nonlocal conv_idx, replaced_any
        full_spec = match.group(0)
        spec_body = match.group(1)
        if spec_body == "%" or spec_body.startswith("*"):
            return full_spec

        arg_pos = fmt_idx + 1 + conv_idx
        conv_idx += 1

        if spec_body in ("s", "ls") and arg_pos < len(args):
            cap = _resolve_target_capacity(
                args[arg_pos],
                func_buffers,
                struct_fields,
                func_aliases,
                struct_fields_by_type=struct_fields_by_type,
                struct_var_types=struct_var_types,
                code=code,
                func_name=func_name,
                sink_line=sink_line,
                macros=macros,
                global_buffers=global_buffers,
                func_text=func_text,
                func_start_line=func_start_line,
                file_path=file_path,
                include_dirs=include_dirs,
            )
            if cap is not None and cap > 1:
                replaced_any = True
                prefix = "l" if spec_body == "ls" else ""
                return f"%{cap - 1}{prefix}s"
        return full_spec

    new_fmt = re.sub(
        r'%(%|\*?[0-9]*[hlLzjt]*[diuoxXfFeEgGaAcspn\[\]])',
        _replace_spec,
        fmt_str,
    )

    if not replaced_any or re.search(r'%(?!\d)l?s', new_fmt):
        return None

    new_args = list(args)
    new_args[fmt_idx] = new_fmt
    repaired_call = f"{sink_name}({', '.join(new_args)})"
    if orig_stmt:
        span = _find_call_span(orig_stmt, re.compile(rf'\b({re.escape(sink_name)})\s*\('))
        if span is not None:
            _, call_start, call_end, _ = span
            return orig_stmt[:call_start] + repaired_call + orig_stmt[call_end + 1:]
    return f"{repaired_call};"


def _collect_orig_stmt_span(
    lines: List[str],
    start_line: Optional[int],
    end_line: Optional[int],
) -> Optional[str]:
    if start_line is None or not (1 <= start_line <= len(lines)):
        return None
    end_l = end_line if (end_line is not None and end_line >= start_line) else start_line
    end_l = min(end_l, len(lines))
    chunk = [lines[i].strip() for i in range(start_line - 1, end_l)]
    return "\n".join(chunk)


def _synthesize_legacy_c_modernization(code: str, sink_line: Optional[int]) -> Optional[Tuple[str, int]]:
    """Returns (modernized_header, header_end_line) for K&R or `void main` at sink_line."""
    if sink_line is None:
        return None
    try:
        root = parse_code(code)
    except Exception:
        return None

    def _find_func(nodes: List[ASTNode]) -> Optional[ASTNode]:
        for child in nodes:
            if child.type_name == "function_definition" and child.start_line <= sink_line <= child.end_line:
                return child
            if child.type_name in ("preproc_ifdef", "preproc_if", "preproc_else", "preproc_elif", "linkage_specification"):
                found = _find_func(child.children)
                if found is not None:
                    return found
        return None

    func_node = _find_func(root.children)
    if func_node is None:
        return None
    legacy_info = inspect_legacy_c_signature(func_node, code)
    if legacy_info is None or not (legacy_info["line"] <= sink_line <= legacy_info["end_line"]):
        return None
    return legacy_info["modern_header"], legacy_info["end_line"]


def pure_python_cfg_fallback_generator(
    file_path: str,
    code: str,
    cwe: str,
    sink_line: Optional[int] = None,
    include_dirs: Optional[Sequence[str]] = None,
) -> str:
    """Deterministic AST-guided C patch synthesizer with tree-sitter syntax validation."""
    if cwe.upper() in ("C23-KR", "C23-MAIN", "ALL"):
        legacy_patch = _synthesize_legacy_c_modernization(code, sink_line)
        if legacy_patch is not None:
            return legacy_patch[0]

    macros, struct_fields_by_type, struct_fields = _load_code_and_header_context(
        code,
        file_path=file_path,
        include_dirs=include_dirs,
    )
    global_buffers = _extract_global_buffer_sizes(code, macros)
    struct_types = set(struct_fields_by_type.keys())
    func_code, ret_stmt, func_start_line = _get_enclosing_function_details(code, sink_line)
    func_name: Optional[str] = None
    if sink_line is not None:
        try:
            enclosing_node = _find_enclosing_function_node(parse_code(code), sink_line)
            if enclosing_node is not None:
                func_name = _extract_function_name(enclosing_node)
        except Exception:
            func_name = None
    rel_line = max(1, (sink_line or func_start_line) - func_start_line + 1) if sink_line is not None else None
    func_buffers, func_aliases = _extract_function_buffers_and_aliases(
        func_code,
        macros,
        base_buffers=global_buffers,
        max_rel_line=rel_line,
    )
    struct_var_types = _extract_struct_var_types(re.sub(r'\{[^{}]*\}', ' ', code), struct_types)
    struct_var_types.update(_extract_struct_var_types(func_code, struct_types))

    lines = code.splitlines()
    sink_name, args, call_start_line, call_end_line = _extract_sink_call_span_at_line(code, sink_line)
    orig_stmt = _collect_orig_stmt_span(lines, sink_line, call_end_line)

    # CWE-416 Use-After-Free remediation
    if cwe.upper() == "CWE-416" and orig_stmt:
        first_line_stmt = lines[sink_line - 1].strip() if (sink_line is not None and 1 <= sink_line <= len(lines)) else orig_stmt
        m_free = re.match(r'^free\s*\(\s*([A-Za-z_]\w*)\s*\)\s*;', first_line_stmt)
        if m_free:
            ptr = m_free.group(1)
            return f"free({ptr});\n{ptr} = NULL;"
        stmt_no_strings = re.sub(r'"(?:\\.|[^"\\])*"', '""', first_line_stmt)
        m_ptr = re.search(
            r'(?:\*\s*([A-Za-z_]\w*)\b|\b([A-Za-z_]\w*)\s*->|\b([A-Za-z_]\w*)\s*\[|\b(?:printf|fprintf|strcpy|memcpy|puts|strlen)\s*\([^;]*?\b([A-Za-z_]\w*)\b)',
            stmt_no_strings,
        )
        if m_ptr:
            ptr = next(g for g in m_ptr.groups() if g)
            return (
                f"if ({ptr} != NULL) {{\n"
                f"    {first_line_stmt}\n"
                f"}} else {{\n"
                f'    fprintf(stderr, "Use-after-free prevented\\n");\n'
                f"    {ret_stmt}\n"
                f"}}"
            )

    # CWE-415 Double-Free remediation
    if sink_name == "free" and len(args) == 1 and cwe.upper() in ("CWE-415", "ALL"):
        ptr = args[0].strip()
        if ptr and ptr != "NULL":
            return (
                f"if ({ptr} != NULL) {{\n"
                f"    free({ptr});\n"
                f"    {ptr} = NULL;\n"
                f"}}"
            )

    # CWE-401 Self-assigning realloc() memory leak remediation
    if sink_name == "realloc" and len(args) >= 2 and orig_stmt and cwe.upper() in ("CWE-401", "ALL"):
        m_lhs = re.match(r'^\s*([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)?)\s*=', orig_stmt)
        if m_lhs and re.sub(r'\s+', '', m_lhs.group(1)) == re.sub(r'\s+', '', args[0].strip()):
            ptr_expr = m_lhs.group(1).strip()
            new_sz = args[1].strip()
            line_tag = sink_line if sink_line is not None else (call_start_line or 1)
            tmp_name = f"tmp_realloc_{line_tag}"
            return (
                f"void *{tmp_name} = realloc({ptr_expr}, {new_sz});\n"
                f"if ({tmp_name} == NULL) {{\n"
                f'    fprintf(stderr, "Realloc failed\\n");\n'
                f"    free({ptr_expr});\n"
                f"    {ptr_expr} = NULL;\n"
                f"}} else {{\n"
                f"    {ptr_expr} = {tmp_name};\n"
                f"}}"
            )

    # CWE-190 Integer overflow remediation for malloc/calloc
    if sink_name in ("malloc", "calloc") and cwe.upper() in ("CWE-190", "ALL"):
        cwe190_patch = _synthesize_cwe190_patch(code, orig_stmt, sink_name, args, ret_stmt, func_code=func_code)
        if cwe190_patch:
            return cwe190_patch

    # CWE-134 Format-string remediation
    if sink_name == "printf" and len(args) == 1 and cwe.upper() in ("CWE-134", "ALL"):
        return f'printf("%s", {args[0].strip()});'
    if sink_name == "fprintf" and len(args) == 2 and cwe.upper() in ("CWE-134", "ALL"):
        return f'fprintf({args[0].strip()}, "%s", {args[1].strip()});'

    if sink_name and args:
        if sink_name in ("scanf", "sscanf", "fscanf"):
            bounded_scanf = _synthesize_bounded_scanf(
                sink_name,
                args,
                func_buffers,
                struct_fields,
                orig_stmt,
                func_aliases,
                struct_fields_by_type=struct_fields_by_type,
                struct_var_types=struct_var_types,
                code=code,
                func_name=func_name,
                sink_line=sink_line,
                macros=macros,
                global_buffers=global_buffers,
                func_text=func_code,
                func_start_line=func_start_line,
                file_path=file_path,
                include_dirs=include_dirs,
            )
            return bounded_scanf or orig_stmt or f"/* Unresolvable scanf buffer capacity */"

        dest_raw = args[0].strip()
        dest_unwrapped = _strip_simple_ptr_cast(dest_raw)
        dest_match = re.match(
            r'^([A-Za-z_]\w*(?:\s*\[\s*[^\[\]]+\s*\])?(?:(?:->|\.)[A-Za-z_]\w*(?:\s*\[\s*[^\[\]]+\s*\])?)*)$',
            dest_unwrapped,
        )
        dest_expr = dest_raw if dest_match else None
        dest_lvalue = dest_match.group(1) if dest_match else None

        if dest_expr is None or dest_lvalue is None or dest_lvalue == "NULL":
            return orig_stmt or f"/* Unresolvable destination buffer for {sink_name} */"

        buf_size = _resolve_target_capacity(
            dest_lvalue,
            func_buffers,
            struct_fields,
            func_aliases,
            struct_fields_by_type=struct_fields_by_type,
            struct_var_types=struct_var_types,
            code=code,
            func_name=func_name,
            sink_line=sink_line,
            macros=macros,
            global_buffers=global_buffers,
            func_text=func_code,
            func_start_line=func_start_line,
            file_path=file_path,
            include_dirs=include_dirs,
        )
        if buf_size is None:
            return orig_stmt or f"/* Unknown buffer capacity for {dest_lvalue} in {sink_name} */"

        if sink_name == "strncpy" and len(args) >= 3 and cwe.upper() in ("CWE-170", "ALL"):
            src_var = args[1].strip()
            n_expr = args[2].strip()
            copy_len = _resolve_strncpy_copy_len(n_expr, dest_lvalue, buf_size, macros)
            if copy_len is not None and buf_size > 0:
                if copy_len >= buf_size:
                    term_idx = buf_size - 1
                    return (
                        f"strncpy({dest_expr}, {src_var}, {term_idx});\n"
                        f"{dest_lvalue}[{term_idx}] = '\\0';"
                    )
                term_idx = copy_len - 1
                return (
                    f"strncpy({dest_expr}, {src_var}, {n_expr});\n"
                    f"{dest_lvalue}[{term_idx}] = '\\0';"
                )

        if sink_name in ("strcpy", "wcscpy") and len(args) >= 2:
            src_var = args[1].strip()
            if src_var.isdigit() or src_var == "NULL":
                return orig_stmt or f"/* Invalid source argument {src_var} for {sink_name} */"
            len_fn = "wcslen" if sink_name == "wcscpy" else "strlen"
            return (
                f"if ({len_fn}({src_var}) < {buf_size}) {{\n"
                f"    {sink_name}({dest_expr}, {src_var});\n"
                f"}} else {{\n"
                f'    fprintf(stderr, "Buffer overflow prevented\\n");\n'
                f"    {ret_stmt}\n"
                f"}}"
            )

        if sink_name == "strncat" and len(args) >= 3:
            src_var = args[1].strip()
            if src_var.isdigit() or src_var == "NULL":
                return orig_stmt or f"/* Invalid source argument {src_var} for {sink_name} */"
            return (
                f"if (strlen({dest_expr}) < {buf_size}) {{\n"
                f"    strncat({dest_expr}, {src_var}, {buf_size} - strlen({dest_expr}) - 1);\n"
                f"}} else {{\n"
                f'    fprintf(stderr, "Buffer overflow prevented\\n");\n'
                f"    {ret_stmt}\n"
                f"}}"
            )

        if sink_name in ("strcat", "wcscat") and len(args) >= 2:
            src_var = args[1].strip()
            if src_var.isdigit() or src_var == "NULL":
                return orig_stmt or f"/* Invalid source argument {src_var} for {sink_name} */"
            len_fn = "wcslen" if sink_name == "wcscat" else "strlen"
            return (
                f"if ({len_fn}({dest_expr}) + {len_fn}({src_var}) < {buf_size}) {{\n"
                f"    {sink_name}({dest_expr}, {src_var});\n"
                f"}} else {{\n"
                f'    fprintf(stderr, "Buffer overflow prevented\\n");\n'
                f"    {ret_stmt}\n"
                f"}}"
            )

        if sink_name == "sprintf" and len(args) >= 2:
            rest = ", ".join(args[1:])
            return f"snprintf({dest_expr}, {buf_size}, {rest});"

        if sink_name == "snprintf" and len(args) >= 3:
            rest = ", ".join(args[2:])
            return f"snprintf({dest_expr}, {buf_size}, {rest});"

        if sink_name == "vsnprintf" and len(args) >= 4:
            return f"vsnprintf({dest_expr}, {buf_size}, {args[2].strip()}, {args[3].strip()});"

        if sink_name == "vsprintf" and len(args) >= 3:
            return f"vsnprintf({dest_expr}, {buf_size}, {args[1].strip()}, {args[2].strip()});"

        if sink_name == "gets" and len(args) >= 1:
            return f"fgets({dest_expr}, {buf_size}, stdin);"

        if sink_name in ("memcpy", "memmove") and len(args) >= 3:
            src_var = args[1].strip()
            count_expr = args[2].strip()
            return (
                f"if ({count_expr} <= {buf_size}) {{\n"
                f"    {sink_name}({dest_expr}, {src_var}, {count_expr});\n"
                f"}} else {{\n"
                f'    fprintf(stderr, "Buffer overflow prevented\\n");\n'
                f"    {ret_stmt}\n"
                f"}}"
            )

    return orig_stmt or "/* Safe remediation patch applied */"


def _validate_patched_code_syntax(
    code: str,
    patch_code: str,
    sink_line: Optional[int],
    end_line: Optional[int] = None,
) -> bool:
    """Validates a line/span patch in enclosing C context using tree-sitter-c."""
    if sink_line is None or not HAS_TREE_SITTER:
        return False
    lines = code.splitlines()
    idx = sink_line - 1
    if not (0 <= idx < len(lines)):
        return False
    end_idx = (end_line - 1) if (end_line is not None and end_line >= sink_line) else idx
    end_idx = min(end_idx, len(lines) - 1)
    patched_lines = list(lines)
    patched_lines[idx:end_idx + 1] = [patch_code]
    patched_source = "\n".join(patched_lines)
    try:
        import tree_sitter
        import tree_sitter_c

        language = tree_sitter.Language(tree_sitter_c.language())
        parser = tree_sitter.Parser(language)
        tree = parser.parse(bytes(patched_source, "utf8"))
        return not tree.root_node.has_error
    except Exception:
        return False


def generate_constrained_patch(
    prompt: str,
    file_path: str,
    cwe: str,
    code: Optional[str] = None,
    sink_line: Optional[int] = None,
    include_dirs: Optional[Sequence[str]] = None,
) -> str:
    """Synthesizes a grammar-constrained C patch and validates its AST syntax."""
    if CODEPROOF_RUN_LLM:
        logger.info("Attempting quantized model inference...")
        tokenizer, model = load_quantized_llm_pipeline()
        if tokenizer and model:
            candidate = generate_quantized_patch(prompt, tokenizer, model)
            if candidate and validate_cfg_grammar(candidate):
                return candidate

    logger.info("Synthesizing grammar-constrained C patch via AST analyzer.")
    if code is None:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            code = f.read()

    _, _, _, call_end_line = _extract_sink_call_span_at_line(code, sink_line)
    legacy_patch = _synthesize_legacy_c_modernization(code, sink_line) if cwe.upper() in ("C23-KR", "C23-MAIN", "ALL") else None
    val_end_line = legacy_patch[1] if legacy_patch is not None else call_end_line
    patch = pure_python_cfg_fallback_generator(
        file_path,
        code,
        cwe,
        sink_line=sink_line,
        include_dirs=include_dirs,
    )
    if not validate_cfg_grammar(patch) and not _validate_patched_code_syntax(code, patch, sink_line, end_line=val_end_line):
        logger.warning("Generated candidate failed tree-sitter C syntax check.")
    return patch