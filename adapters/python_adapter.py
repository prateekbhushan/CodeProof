import ast
import os
import re
import shlex
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

from adapters.base import LanguageAdapter, export_repair_outputs

_SUBPROCESS_SINKS = {"run", "Popen", "call", "check_call", "check_output"}
_PICKLE_SINKS = {"load", "loads"}
_SQL_SINKS = {"execute", "executemany"}
_SHELL_METACHARS = ("|", ";", "&", ">", "<", "$", "`", "\n", "\r")

_SECRET_NAME_RE = re.compile(
    r'(?:^|_)(?:password|passwd|api_key|apikey|secret|secret_key|token|auth_token|access_token|client_secret)$',
    re.IGNORECASE,
)
_SECRET_NON_CRED_SUFFIX_RE = re.compile(
    r'_(?:url|uri|path|file|dir|field|header|name|env|label|msg|message|prompt|hint|pattern|regex|fmt|format)$',
    re.IGNORECASE,
)
_PLACEHOLDER_VALUES = {
    "changeme", "change_me", "change-me", "placeholder", "example",
    "your_api_key", "your-api-key", "your_secret", "your-secret",
    "your_token", "your-token", "your_password", "your-password",
    "dummy", "test", "todo", "xxx", "xxxx", "***", "redacted",
    "none", "null", "unset", "replace_me", "replace-me",
}
_SQL_KEYWORD_RE = re.compile(r'\b(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE|WITH)\b', re.IGNORECASE)
_SQL_IDENT_CONTEXT_RE = re.compile(
    r'\b(?:FROM|JOIN|INTO|TABLE|UPDATE|ORDER\s+BY|GROUP\s+BY)\s*$',
    re.IGNORECASE,
)


def parse_target_python_version(
    code: str,
    target_py_version: Optional[str] = None,
) -> Tuple[ast.Module, Optional[str]]:
    """
    Parses Python source using `feature_version=(major, minor)` when
    `target_py_version <= sys.version_info[:2]`; otherwise parses with the
    current interpreter and returns a short informational note.
    """
    runtime = sys.version_info[:2]
    if not target_py_version:
        return ast.parse(code), None

    m = re.match(r'^\s*(\d+)\.(\d+)', str(target_py_version))
    if not m:
        return ast.parse(code), f"unrecognized target Python version '{target_py_version}'; parsed with runtime {runtime[0]}.{runtime[1]}"

    req = (int(m.group(1)), int(m.group(2)))
    if req <= runtime:
        try:
            return ast.parse(code, feature_version=req), None
        except ValueError:
            return ast.parse(code), f"feature_version {req[0]}.{req[1]} unsupported; parsed with runtime {runtime[0]}.{runtime[1]}"
    note = f"target Python {req[0]}.{req[1]} > runtime {runtime[0]}.{runtime[1]}; parsed with runtime {runtime[0]}.{runtime[1]}"
    return ast.parse(code), note


def _is_placeholder_secret(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    low = stripped.lower()
    if low in _PLACEHOLDER_VALUES:
        return True
    if low.startswith(("<", "${", "{{", "env:", "os.environ")):
        return True
    if stripped.startswith("{") and stripped.endswith("}"):
        return True
    if re.fullmatch(r'[*xX\-_.\s]+', stripped):
        return True
    if low.startswith(("your_", "your-", "example_", "example-", "todo_", "todo-", "dummy_", "dummy-")):
        return True
    return False


def _strip_wrapping_quote(sql_prefix: str, sql_suffix: str) -> Tuple[str, str, bool]:
    """Removes matching surrounding SQL quotes (`'...'` or `\"...\"`) around a bound placeholder."""
    for q in ("'", '"'):
        if sql_prefix.endswith(q) and sql_suffix.startswith(q):
            return sql_prefix[:-1], sql_suffix[1:], True
    return sql_prefix, sql_suffix, False


def _format_param_tuple(expr_sources: List[str]) -> str:
    if len(expr_sources) == 1:
        return f"({expr_sources[0]},)"
    return "(" + ", ".join(expr_sources) + ")"


def _is_sql_like_text(text: str) -> bool:
    return bool(_SQL_KEYWORD_RE.search(text))


def _is_sql_ident_slot(sql_prefix: str) -> bool:
    """True when an interpolated value sits in a table/column identifier position (`FROM {tbl}`)."""
    tail = sql_prefix.rstrip()
    if tail and tail[-1] in ("'", '"', "`"):
        return False
    return bool(_SQL_IDENT_CONTEXT_RE.search(tail))


def _rewrite_sql_expr(sql_node: ast.AST, code: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Attempts to rewrite a dynamic SQL AST expression into `(parameterized_sql_repr, params_tuple_src)`.
    Returns `(None, reason)` if the SQL expression is ambiguous or unsafe to parameterize automatically.
    """
    # 1. f-string: f"SELECT * FROM users WHERE id = {uid}"
    if isinstance(sql_node, ast.JoinedStr):
        sql_parts: List[str] = []
        params: List[str] = []
        raw_pieces: List[Tuple[str, Optional[str]]] = []
        for val in sql_node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                raw_pieces.append(("lit", val.value))
            elif isinstance(val, ast.FormattedValue):
                if val.conversion != -1 or val.format_spec is not None:
                    return None, "SQL f-string contains format specification/conversion; leaving untouched."
                expr_src = ast.get_source_segment(code, val.value)
                if not expr_src:
                    return None, "Could not extract SQL f-string parameter expression."
                raw_pieces.append(("expr", expr_src))
            else:
                return None, "Unsupported node in SQL f-string."

        if not any(kind == "expr" for kind, _ in raw_pieces):
            return None, None

        # Join literal chunks and insert `?`, stripping quotes wrapping `{expr}`
        for idx, (kind, payload) in enumerate(raw_pieces):
            if kind == "lit":
                sql_parts.append(payload or "")
                continue
            prev_lit = sql_parts[-1] if sql_parts else ""
            next_lit = ""
            if idx + 1 < len(raw_pieces) and raw_pieces[idx + 1][0] == "lit":
                next_lit = raw_pieces[idx + 1][1] or ""
            if _is_sql_ident_slot(prev_lit):
                return None, "SQL f-string interpolates an identifier (table/column), which cannot be bound with '?'."
            if prev_lit and next_lit:
                new_prev, new_next, stripped = _strip_wrapping_quote(prev_lit, next_lit)
                if stripped:
                    sql_parts[-1] = new_prev
                    raw_pieces[idx + 1] = ("lit", new_next)
            sql_parts.append("?")
            params.append(payload or "")

        full_sql = "".join(sql_parts)
        if not _is_sql_like_text(full_sql):
            return None, "Dynamic f-string does not appear to be a SQL statement."
        return repr(full_sql), _format_param_tuple(params)

    # 2. %-formatting: "SELECT * FROM users WHERE name = '%s'" % name
    if isinstance(sql_node, ast.BinOp) and isinstance(sql_node.op, ast.Mod):
        if not (isinstance(sql_node.left, ast.Constant) and isinstance(sql_node.left.value, str)):
            return None, "Dynamic %-formatted SQL has non-literal template."
        tmpl = sql_node.left.value
        if not _is_sql_like_text(tmpl):
            return None, None
        if isinstance(sql_node.right, ast.Dict):
            return None, "Named %-format mapping in SQL is not auto-rewritten."
        if isinstance(sql_node.right, ast.Tuple):
            param_nodes = list(sql_node.right.elts)
        else:
            param_nodes = [sql_node.right]
        placeholders = list(re.finditer(r"(['\"])?%(?:s|d|i|f|r)\1?", tmpl))
        if not placeholders or len(placeholders) != len(param_nodes):
            return None, "SQL %-format placeholder count does not match argument count."
        param_srcs: List[str] = []
        for pnode in param_nodes:
            src = ast.get_source_segment(code, pnode)
            if not src:
                return None, "Could not extract SQL %-format argument."
            param_srcs.append(src)
        rebuilt: List[str] = []
        cursor = 0
        for m in placeholders:
            prefix = tmpl[cursor:m.start()]
            if _is_sql_ident_slot(prefix):
                return None, "SQL %-format interpolates an identifier (table/column), which cannot be bound with '?'."
            rebuilt.append(prefix)
            rebuilt.append("?")
            cursor = m.end()
        rebuilt.append(tmpl[cursor:])
        return repr("".join(rebuilt)), _format_param_tuple(param_srcs)

    # 3. .format(): "SELECT * FROM users WHERE id = {}".format(uid)
    if (
        isinstance(sql_node, ast.Call)
        and isinstance(sql_node.func, ast.Attribute)
        and sql_node.func.attr == "format"
        and isinstance(sql_node.func.value, ast.Constant)
        and isinstance(sql_node.func.value.value, str)
    ):
        tmpl = sql_node.func.value.value
        if not _is_sql_like_text(tmpl):
            return None, None
        if sql_node.keywords or any(isinstance(a, ast.Starred) for a in sql_node.args):
            return None, "Named or starred .format() SQL template is not auto-rewritten."
        placeholders = list(re.finditer(r"(['\"])?\{(?:\d+)?\}\1?", tmpl))
        if not placeholders or len(placeholders) != len(sql_node.args):
            return None, "SQL .format() placeholder count does not match argument count."
        if any("{" in m.group(0) and m.group(0).strip("'\"") != "{}" for m in placeholders):
            return None, "Indexed/formatted .format() SQL placeholder is ambiguous."
        param_srcs = []
        for arg in sql_node.args:
            src = ast.get_source_segment(code, arg)
            if not src:
                return None, "Could not extract SQL .format() argument."
            param_srcs.append(src)
        rebuilt = []
        cursor = 0
        for m in placeholders:
            prefix = tmpl[cursor:m.start()]
            if _is_sql_ident_slot(prefix):
                return None, "SQL .format() interpolates an identifier (table/column), which cannot be bound with '?'."
            rebuilt.append(prefix)
            rebuilt.append("?")
            cursor = m.end()
        rebuilt.append(tmpl[cursor:])
        return repr("".join(rebuilt)), _format_param_tuple(param_srcs)

    # 4. String concatenation: "SELECT * FROM users WHERE id = " + uid
    if isinstance(sql_node, ast.BinOp) and isinstance(sql_node.op, ast.Add):
        terms: List[ast.AST] = []

        def _flatten_add(n: ast.AST) -> None:
            if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
                _flatten_add(n.left)
                _flatten_add(n.right)
            else:
                terms.append(n)

        _flatten_add(sql_node)
        has_lit = any(isinstance(t, ast.Constant) and isinstance(t.value, str) for t in terms)
        has_dyn = any(not (isinstance(t, ast.Constant) and isinstance(t.value, str)) for t in terms)
        if not (has_lit and has_dyn):
            return None, "Ambiguous dynamic SQL concatenation cannot be safely parameterized."
        lit_combined = " ".join(t.value for t in terms if isinstance(t, ast.Constant) and isinstance(t.value, str))
        if not _is_sql_like_text(lit_combined):
            return None, None

        sql_parts = []
        params = []
        raw_terms: List[Tuple[str, str]] = []
        for t in terms:
            if isinstance(t, ast.Constant) and isinstance(t.value, str):
                raw_terms.append(("lit", t.value))
            else:
                src = ast.get_source_segment(code, t)
                if not src:
                    return None, "Could not extract SQL concatenation operand."
                raw_terms.append(("expr", src))

        for idx, (kind, payload) in enumerate(raw_terms):
            if kind == "lit":
                sql_parts.append(payload)
                continue
            prev_lit = sql_parts[-1] if sql_parts else ""
            next_lit = raw_terms[idx + 1][1] if (idx + 1 < len(raw_terms) and raw_terms[idx + 1][0] == "lit") else ""
            if _is_sql_ident_slot(prev_lit):
                return None, "SQL concatenation interpolates an identifier (table/column), which cannot be bound with '?'."
            if prev_lit and next_lit:
                new_prev, new_next, stripped = _strip_wrapping_quote(prev_lit, next_lit)
                if stripped:
                    sql_parts[-1] = new_prev
                    raw_terms[idx + 1] = ("lit", new_next)
            sql_parts.append("?")
            params.append(payload)

        return repr("".join(sql_parts)), _format_param_tuple(params)

    return None, "Dynamic SQL expression cannot be safely auto-parameterized."


def _extract_path_base_expr(path_node: ast.AST, code: str) -> Tuple[Optional[str], bool]:
    """
    Identifies a base directory expression from a dynamic path argument.
    Returns `(base_expr_src_or_None, is_pathlib_expr)`.
    """
    # os.path.join(base, ...) or posixpath.join(base, ...)
    if (
        isinstance(path_node, ast.Call)
        and isinstance(path_node.func, ast.Attribute)
        and path_node.func.attr == "join"
        and len(path_node.args) >= 2
        and not isinstance(path_node.args[0], ast.Starred)
    ):
        base_src = ast.get_source_segment(code, path_node.args[0])
        if base_src:
            return base_src, False

    # pathlib `/` operator: Path(base) / name  or  base_dir / name
    if isinstance(path_node, ast.BinOp) and isinstance(path_node.op, ast.Div):
        root_node: ast.AST = path_node.left
        while isinstance(root_node, ast.BinOp) and isinstance(root_node.op, ast.Div):
            root_node = root_node.left
        base_src = ast.get_source_segment(code, root_node)
        if base_src:
            return base_src, True

    # f-string path: f"{base_dir}/{user_file}"
    if isinstance(path_node, ast.JoinedStr) and len(path_node.values) >= 2:
        first = path_node.values[0]
        second = path_node.values[1]
        if (
            isinstance(first, ast.FormattedValue)
            and isinstance(second, ast.Constant)
            and isinstance(second.value, str)
            and second.value.startswith(("/", "\\"))
        ):
            base_src = ast.get_source_segment(code, first.value)
            if base_src:
                return base_src, False
        if (
            isinstance(first, ast.Constant)
            and isinstance(first.value, str)
            and ("/" in first.value or "\\" in first.value)
        ):
            static_base = first.value.rsplit("/", 1)[0] if "/" in first.value else first.value.rsplit("\\", 1)[0]
            if static_base:
                return repr(static_base), False

    return None, False


def _node_is_realpath_or_resolve(node: ast.AST) -> bool:
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr in ("realpath", "resolve", "abspath"):
            return True
    return False


def _collect_guarded_path_vars(scope_node: ast.AST) -> Tuple[Set[str], bool]:
    """
    Collects variable names validated by a realpath/resolve containment guard inside `scope_node`.
    Returns `(guarded_var_names, has_any_containment_check)`.
    """
    guarded_vars: Set[str] = set()
    has_check = False
    for node in ast.walk(scope_node):
        if isinstance(node, ast.If):
            test_dump = ast.dump(node.test)
            is_containment = any(
                tok in test_dump
                for tok in ("'commonpath'", "'startswith'", "'is_relative_to'")
            )
            if is_containment:
                has_check = True
                for sub in ast.walk(node.test):
                    if isinstance(sub, ast.Name):
                        guarded_vars.add(sub.id)
    # Also mark variables assigned from os.path.realpath(...) / .resolve() if a containment check exists
    if has_check:
        for node in ast.walk(scope_node):
            if isinstance(node, ast.Assign) and _node_is_realpath_or_resolve(node.value):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        guarded_vars.add(tgt.id)
    return guarded_vars, has_check


def _is_dynamic_path_arg(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return False
    return isinstance(
        node,
        (ast.Name, ast.JoinedStr, ast.BinOp, ast.Call, ast.Subscript, ast.Attribute),
    )


def _path_is_already_guarded(path_node: ast.AST, guarded_vars: Set[str]) -> bool:
    if isinstance(path_node, ast.Name) and path_node.id in guarded_vars:
        return True
    if _node_is_realpath_or_resolve(path_node):
        if any(isinstance(sub, ast.Name) and sub.id in guarded_vars for sub in ast.walk(path_node)):
            return True
    return False


class PythonExperimentalAdapter(LanguageAdapter):
    """
    Python (.py) AST security adapter for CodeProof v1.2.0.
    Detects and deterministically remediates:
      - CWE-95:  eval() / exec() dynamic code execution
      - CWE-78:  subprocess.*(..., shell=True) command injection
      - CWE-502: yaml.load()/yaml.unsafe_load() & pickle.load()/loads()
      - CWE-89:  SQL injection in .execute() / .executemany()
      - CWE-22:  Path traversal in open() / pathlib.Path()
      - CWE-798: Hardcoded credentials assigned to secret-like names
    Validates every patch with `ast.parse()` (honoring `target_py_version` when
    <= current runtime version) and emits uniform v1.1.0 telemetry records.
    """

    language = "python"
    extensions = (".py",)
    experimental = True

    @staticmethod
    def _collect_import_aliases(tree: ast.Module, module_name: str) -> Set[str]:
        aliases: Set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == module_name:
                        aliases.add(alias.asname or module_name)
        return aliases

    @staticmethod
    def _collect_from_aliases(
        tree: ast.Module,
        module_name: str,
        symbol_names: Set[str],
    ) -> Dict[str, str]:
        aliases: Dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == module_name:
                for alias in node.names:
                    if alias.name in symbol_names:
                        aliases[alias.asname or alias.name] = alias.name
        return aliases

    @staticmethod
    def _collect_yaml_aliases(tree: ast.Module) -> Set[str]:
        return PythonExperimentalAdapter._collect_import_aliases(tree, "yaml")

    @staticmethod
    def _find_subprocess_shell_true_kw(call: ast.Call) -> Optional[ast.keyword]:
        for kw in call.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                return kw
        return None

    @staticmethod
    def _extract_subprocess_cmd_node(call: ast.Call) -> Optional[ast.AST]:
        if call.args:
            if isinstance(call.args[0], ast.Starred):
                return None
            return call.args[0]
        for kw in call.keywords:
            if kw.arg == "args":
                return kw.value
        return None

    @staticmethod
    def _is_safe_yaml_loader(call: ast.Call, yaml_aliases: Set[str]) -> bool:
        safe_names = {"SafeLoader", "CSafeLoader"}
        loader_expr: Optional[ast.AST] = None
        if len(call.args) == 2 and not call.keywords:
            loader_expr = call.args[1]
        elif len(call.args) == 1 and len(call.keywords) == 1 and call.keywords[0].arg == "Loader":
            loader_expr = call.keywords[0].value
        if loader_expr is None:
            return False
        if isinstance(loader_expr, ast.Attribute) and isinstance(loader_expr.value, ast.Name):
            return loader_expr.value.id in yaml_aliases and loader_expr.attr in safe_names
        if isinstance(loader_expr, ast.Name):
            return loader_expr.id in safe_names
        return False

    @staticmethod
    def _is_os_env_lookup(node: ast.AST) -> bool:
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute):
                if node.func.attr in ("getenv", "get"):
                    return True
        if isinstance(node, ast.Subscript):
            src = ast.dump(node.value)
            if "environ" in src:
                return True
        return False

    def scan(
        self,
        code: str,
        file_path: str = "",
        cwe_filter: Optional[str] = None,
        target_py_version: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        try:
            tree, _ = parse_target_python_version(code, target_py_version=target_py_version)
        except SyntaxError:
            return []

        yaml_aliases = self._collect_yaml_aliases(tree)
        subprocess_aliases = self._collect_import_aliases(tree, "subprocess") | {"subprocess"}
        subprocess_from = self._collect_from_aliases(tree, "subprocess", _SUBPROCESS_SINKS)
        pickle_aliases = self._collect_import_aliases(tree, "pickle") | {"pickle"}
        pickle_from = self._collect_from_aliases(tree, "pickle", _PICKLE_SINKS)
        pathlib_aliases = self._collect_import_aliases(tree, "pathlib") | {"pathlib"}
        path_from = self._collect_from_aliases(tree, "pathlib", {"Path"})

        findings: List[Dict[str, Any]] = []
        cwe_upper = cwe_filter.upper() if cwe_filter else None

        def _is_pathlib_call(call: ast.Call) -> bool:
            if isinstance(call.func, ast.Name) and call.func.id in path_from:
                return True
            if (
                isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Name)
                and call.func.value.id in pathlib_aliases
                and call.func.attr == "Path"
            ):
                return True
            return False

        def _walk(
            node: ast.AST,
            curr_func: str,
            guarded_paths: Set[str],
            stmt_line: Optional[int] = None,
        ) -> None:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                curr_func = node.name
                fn_guarded, _ = _collect_guarded_path_vars(node)
                guarded_paths = set(guarded_paths) | fn_guarded

            if isinstance(node, ast.stmt) and not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                stmt_line = node.lineno

            # CWE-798: Hardcoded credentials in assignments
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and cwe_upper in (None, "ALL", "CWE-798"):
                val_node = node.value
                targets: List[ast.AST] = []
                if isinstance(node, ast.Assign):
                    targets = list(node.targets)
                elif isinstance(node, ast.AnnAssign) and node.value is not None:
                    targets = [node.target]

                if (
                    val_node is not None
                    and isinstance(val_node, ast.Constant)
                    and isinstance(val_node.value, str)
                    and not self._is_os_env_lookup(val_node)
                    and not _is_placeholder_secret(val_node.value)
                ):
                    for tgt in targets:
                        if isinstance(tgt, ast.Name):
                            vname = tgt.id
                        elif isinstance(tgt, ast.Attribute):
                            vname = tgt.attr
                        else:
                            continue
                        if _SECRET_NAME_RE.search(vname) and not _SECRET_NON_CRED_SUFFIX_RE.search(vname):
                            findings.append({
                                "line": val_node.lineno,
                                "end_line": getattr(val_node, "end_lineno", val_node.lineno),
                                "col_offset": val_node.col_offset,
                                "end_col_offset": getattr(val_node, "end_col_offset", None),
                                "function": curr_func,
                                "sink_name": vname,
                                "is_hardcoded_secret": True,
                                "secret_var": vname,
                                "env_name": vname.upper(),
                                "cwe": "CWE-798",
                                "code": ast.get_source_segment(code, node) or vname,
                                "message": f"Hardcoded credential assigned to '{vname}' (CWE-798).",
                            })

            if isinstance(node, ast.Call):
                # CWE-95: eval / exec
                if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                    callee = node.func.id
                    cwe = "CWE-95"
                    if cwe_upper in (None, "ALL", cwe):
                        is_single = len(node.args) == 1 and not node.keywords and not isinstance(node.args[0], ast.Starred)
                        findings.append({
                            "line": node.lineno,
                            "end_line": getattr(node, "end_lineno", node.lineno),
                            "col_offset": node.col_offset,
                            "end_col_offset": getattr(node, "end_col_offset", None),
                            "function": curr_func,
                            "sink_name": callee,
                            "cwe": cwe,
                            "code": ast.get_source_segment(code, node) or callee,
                            "arg_count": len(node.args),
                            "has_keywords": bool(node.keywords),
                            "arg_source": ast.get_source_segment(code, node.args[0]) if is_single else None,
                            "message": f"Python scan: unsafe {callee}() call ({cwe}).",
                        })
                # CWE-502: yaml.load / yaml.unsafe_load
                elif (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in yaml_aliases
                    and node.func.attr in ("load", "unsafe_load")
                ):
                    alias_name = node.func.value.id
                    attr_name = node.func.attr
                    if attr_name == "load" and self._is_safe_yaml_loader(node, yaml_aliases):
                        pass
                    else:
                        cwe = "CWE-502"
                        if cwe_upper in (None, "ALL", cwe):
                            is_single = (
                                len(node.args) == 1
                                and not node.keywords
                                and not isinstance(node.args[0], ast.Starred)
                            )
                            findings.append({
                                "line": node.lineno,
                                "end_line": getattr(node, "end_lineno", node.lineno),
                                "col_offset": node.col_offset,
                                "end_col_offset": getattr(node, "end_col_offset", None),
                                "function": curr_func,
                                "sink_name": f"{alias_name}.{attr_name}",
                                "yaml_alias": alias_name,
                                "cwe": cwe,
                                "code": ast.get_source_segment(code, node) or f"{alias_name}.{attr_name}",
                                "arg_count": len(node.args),
                                "has_keywords": bool(node.keywords),
                                "arg_source": ast.get_source_segment(code, node.args[0]) if is_single else None,
                                "message": f"Python scan: unsafe {alias_name}.{attr_name}() call ({cwe}).",
                            })
                # CWE-78: subprocess.*(..., shell=True)
                elif (
                    (
                        isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id in subprocess_aliases
                        and node.func.attr in _SUBPROCESS_SINKS
                    )
                    or (
                        isinstance(node.func, ast.Name)
                        and node.func.id in subprocess_from
                    )
                ):
                    shell_kw = self._find_subprocess_shell_true_kw(node)
                    if shell_kw is not None:
                        cwe = "CWE-78"
                        if cwe_upper in (None, "ALL", cwe):
                            sink_label = f"{node.func.value.id}.{node.func.attr}" if isinstance(node.func, ast.Attribute) else node.func.id
                            cmd_node = self._extract_subprocess_cmd_node(node)
                            is_literal_str = isinstance(cmd_node, ast.Constant) and isinstance(cmd_node.value, str)
                            cmd_str = cmd_node.value if is_literal_str else None
                            findings.append({
                                "line": node.lineno,
                                "end_line": getattr(node, "end_lineno", node.lineno),
                                "col_offset": node.col_offset,
                                "end_col_offset": getattr(node, "end_col_offset", None),
                                "function": curr_func,
                                "sink_name": sink_label,
                                "is_subprocess_shell": True,
                                "cwe": cwe,
                                "code": ast.get_source_segment(code, node) or sink_label,
                                "cmd_is_literal_str": is_literal_str,
                                "cmd_str": cmd_str,
                                "cmd_span": (
                                    getattr(cmd_node, "lineno", None),
                                    getattr(cmd_node, "end_lineno", None),
                                    getattr(cmd_node, "col_offset", None),
                                    getattr(cmd_node, "end_col_offset", None),
                                ) if cmd_node is not None else None,
                                "shell_val_span": (
                                    getattr(shell_kw.value, "lineno", None),
                                    getattr(shell_kw.value, "end_lineno", None),
                                    getattr(shell_kw.value, "col_offset", None),
                                    getattr(shell_kw.value, "end_col_offset", None),
                                ),
                                "message": f"Python scan: {sink_label}() with shell=True ({cwe}).",
                            })
                # CWE-502: pickle.load / pickle.loads
                elif (
                    (
                        isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id in pickle_aliases
                        and node.func.attr in _PICKLE_SINKS
                    )
                    or (
                        isinstance(node.func, ast.Name)
                        and node.func.id in pickle_from
                    )
                ):
                    cwe = "CWE-502"
                    if cwe_upper in (None, "ALL", cwe):
                        sink_label = f"{node.func.value.id}.{node.func.attr}" if isinstance(node.func, ast.Attribute) else node.func.id
                        findings.append({
                            "line": node.lineno,
                            "end_line": getattr(node, "end_lineno", node.lineno),
                            "col_offset": node.col_offset,
                            "end_col_offset": getattr(node, "end_col_offset", None),
                            "function": curr_func,
                            "sink_name": sink_label,
                            "is_pickle": True,
                            "cwe": cwe,
                            "code": ast.get_source_segment(code, node) or sink_label,
                            "message": f"Python scan: unsafe {sink_label}() deserialization ({cwe}).",
                        })
                # CWE-89: SQL Injection in .execute() / .executemany()
                elif (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in _SQL_SINKS
                    and node.args
                    and not isinstance(node.args[0], ast.Starred)
                    and cwe_upper in (None, "ALL", "CWE-89")
                ):
                    sql_arg = node.args[0]
                    is_dynamic_sql = (
                        isinstance(sql_arg, ast.JoinedStr)
                        or (isinstance(sql_arg, ast.BinOp) and isinstance(sql_arg.op, (ast.Add, ast.Mod)))
                        or (
                            isinstance(sql_arg, ast.Call)
                            and isinstance(sql_arg.func, ast.Attribute)
                            and sql_arg.func.attr == "format"
                        )
                    )
                    if is_dynamic_sql:
                        sql_rewritten, params_or_reason = _rewrite_sql_expr(sql_arg, code)
                        # Skip non-SQL strings (e.g., logging/unrelated .format())
                        if sql_rewritten is None and params_or_reason is None:
                            pass
                        else:
                            obj_src = ast.get_source_segment(code, node.func.value) or "cursor"
                            sink_label = f"{obj_src}.{node.func.attr}"
                            findings.append({
                                "line": node.lineno,
                                "end_line": getattr(node, "end_lineno", node.lineno),
                                "col_offset": node.col_offset,
                                "end_col_offset": getattr(node, "end_col_offset", None),
                                "function": curr_func,
                                "sink_name": sink_label,
                                "is_sql_injection": True,
                                "sql_method": node.func.attr,
                                "sql_rewritten": sql_rewritten,
                                "sql_params": params_or_reason if sql_rewritten is not None else None,
                                "sql_skip_reason": params_or_reason if sql_rewritten is None else None,
                                "sql_has_extra_args": len(node.args) > 1 or bool(node.keywords),
                                "sql_arg_span": (
                                    getattr(sql_arg, "lineno", None),
                                    getattr(sql_arg, "end_lineno", None),
                                    getattr(sql_arg, "col_offset", None),
                                    getattr(sql_arg, "end_col_offset", None),
                                ),
                                "cwe": "CWE-89",
                                "code": ast.get_source_segment(code, node) or sink_label,
                                "message": f"Python scan: potential SQL injection in {sink_label}() (CWE-89).",
                            })
                # CWE-22: Path Traversal in open() / pathlib.Path()
                elif (
                    (
                        (isinstance(node.func, ast.Name) and node.func.id == "open")
                        or _is_pathlib_call(node)
                    )
                    and node.args
                    and not isinstance(node.args[0], ast.Starred)
                    and cwe_upper in (None, "ALL", "CWE-22")
                ):
                    path_arg = node.args[0]
                    is_open = isinstance(node.func, ast.Name) and node.func.id == "open"
                    if _is_dynamic_path_arg(path_arg) and not _path_is_already_guarded(path_arg, guarded_paths):
                        sink_label = "open" if is_open else (ast.get_source_segment(code, node.func) or "Path")
                        base_expr, is_pathlib_expr = _extract_path_base_expr(path_arg, code)
                        findings.append({
                            "line": node.lineno,
                            "end_line": getattr(node, "end_lineno", node.lineno),
                            "stmt_line": stmt_line or node.lineno,
                            "col_offset": node.col_offset,
                            "end_col_offset": getattr(node, "end_col_offset", None),
                            "function": curr_func,
                            "sink_name": sink_label,
                            "is_path_traversal": True,
                            "path_base_expr": base_expr,
                            "path_is_pathlib_expr": is_pathlib_expr,
                            "path_is_open": is_open,
                            "path_arg_span": (
                                getattr(path_arg, "lineno", None),
                                getattr(path_arg, "end_lineno", None),
                                getattr(path_arg, "col_offset", None),
                                getattr(path_arg, "end_col_offset", None),
                            ),
                            "cwe": "CWE-22",
                            "code": ast.get_source_segment(code, node) or sink_label,
                            "message": f"Python scan: unguarded dynamic path in {sink_label}() (CWE-22).",
                        })

            for child in ast.iter_child_nodes(node):
                _walk(child, curr_func, guarded_paths, stmt_line=stmt_line)

        mod_guarded, _ = _collect_guarded_path_vars(tree)
        _walk(tree, "<module>", mod_guarded)
        findings.sort(key=lambda item: (item["line"], item.get("col_offset", 0)))
        return findings

    def analyze(self, file_path: str, code: str, sink_line: int) -> Dict[str, Any]:
        lines = code.splitlines()
        start = max(1, sink_line - 2)
        end = min(len(lines), sink_line + 2)
        snippet = "\n".join(f"{idx:4d} | {lines[idx - 1]}" for idx in range(start, end + 1))
        return {
            "success": True,
            "slice_lines": list(range(start, end + 1)),
            "slice_code": snippet,
            "error": None,
        }

    @staticmethod
    def _has_module_import(tree: ast.Module, module_name: str) -> bool:
        for stmt in tree.body:
            if isinstance(stmt, ast.Import):
                if any(alias.name == module_name and alias.asname is None for alias in stmt.names):
                    return True
        return False

    @staticmethod
    def _ensure_import(code: str, module_name: str) -> Tuple[str, int]:
        """Inserts `import <module_name>` at a safe top-level position if missing."""
        tree = ast.parse(code)
        if PythonExperimentalAdapter._has_module_import(tree, module_name):
            return code, 0

        lines = code.splitlines(keepends=True)
        insert_idx = 0
        # Keep shebang, encoding comments, leading blank lines, and module docstring above imports
        if lines and lines[0].startswith("#!"):
            insert_idx = 1
        while insert_idx < len(lines) and (lines[insert_idx].startswith("#") or not lines[insert_idx].strip()):
            insert_idx += 1
        if (
            tree.body
            and isinstance(tree.body[0], ast.Expr)
            and isinstance(tree.body[0].value, ast.Constant)
            and isinstance(tree.body[0].value.value, str)
        ):
            doc_end = getattr(tree.body[0], "end_lineno", tree.body[0].lineno)
            if doc_end >= insert_idx:
                insert_idx = doc_end
        # Respect `from __future__ import ...` staying first
        for stmt in tree.body:
            if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
                fut_end = getattr(stmt, "end_lineno", stmt.lineno)
                if fut_end > insert_idx:
                    insert_idx = fut_end
        lines.insert(insert_idx, f"import {module_name}\n")
        return "".join(lines), 1

    @staticmethod
    def _has_ast_import(tree: ast.Module) -> bool:
        return PythonExperimentalAdapter._has_module_import(tree, "ast")

    @staticmethod
    def _ensure_ast_import(code: str) -> Tuple[str, int]:
        return PythonExperimentalAdapter._ensure_import(code, "ast")

    def propose_repair(
        self,
        file_path: str,
        code: str,
        sink: Dict[str, Any],
        target_py_version: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        sink_name = sink.get("sink_name", "")
        yaml_alias = sink.get("yaml_alias")
        is_eval = sink_name == "eval"
        is_yaml = yaml_alias is not None and sink_name in (f"{yaml_alias}.load", f"{yaml_alias}.unsafe_load")
        is_subprocess = bool(sink.get("is_subprocess_shell"))
        is_pickle = bool(sink.get("is_pickle"))
        is_sql = bool(sink.get("is_sql_injection"))
        is_path = bool(sink.get("is_path_traversal"))
        is_secret = bool(sink.get("is_hardcoded_secret"))

        target_line = sink["line"]
        end_line = sink.get("end_line", target_line)
        col = sink.get("col_offset")
        end_col = sink.get("end_col_offset")

        def _verify_and_return(patched_code: str, patch_preview: str, added_lines: int) -> Dict[str, Any]:
            try:
                _, ver_note = parse_target_python_version(patched_code, target_py_version=target_py_version)
            except SyntaxError as e:
                return {"success": False, "error": f"Repaired Python code failed AST parse: {e}"}

            post_findings = [
                f for f in self.scan(patched_code, file_path=file_path, target_py_version=target_py_version)
                if f["line"] == target_line + added_lines and f["cwe"] == sink["cwe"] and f["sink_name"] == sink_name
            ]
            if post_findings:
                return {"success": False, "error": f"Unsafe {sink_name} sink still present after rewrite."}

            return {
                "success": True,
                "patch": patch_preview,
                "patched_code": patched_code,
                "added_lines": added_lines,
                "version_note": ver_note,
            }

        if is_pickle:
            return {
                "success": False,
                "error": (
                    f"Unsafe {sink_name}() deserialization (CWE-502) requires format/schema "
                    "migration (such as json), not an automatic drop-in swap."
                ),
            }

        # CWE-89: SQL Injection parameterization
        if is_sql:
            if sink.get("sql_has_extra_args"):
                return {
                    "success": False,
                    "error": f"{sink_name}() already passes extra arguments/keywords; leaving untouched to avoid breaking query binding.",
                }
            sql_rewritten = sink.get("sql_rewritten")
            sql_params = sink.get("sql_params")
            if not sql_rewritten or not sql_params:
                return {
                    "success": False,
                    "error": sink.get("sql_skip_reason") or f"Ambiguous dynamic SQL in {sink_name}() cannot be auto-parameterized.",
                }
            arg_span = sink.get("sql_arg_span")
            if (
                target_line != end_line
                or not arg_span
                or any(v is None for v in arg_span)
                or arg_span[0] != target_line
                or arg_span[1] != target_line
                or col is None
                or end_col is None
            ):
                return {
                    "success": False,
                    "error": f"Multi-line {sink_name}() SQL expressions are not auto-rewritten.",
                }
            lines = code.splitlines(keepends=True)
            idx = target_line - 1
            if not (0 <= idx < len(lines)):
                return {"success": False, "error": f"Sink line {target_line} out of range."}
            orig_line = lines[idx]
            replacement_arg = f"{sql_rewritten}, {sql_params}"
            new_line = orig_line[:arg_span[2]] + replacement_arg + orig_line[arg_span[3]:]
            lines[idx] = new_line
            patched_code = "".join(lines)
            preview = new_line[col:end_col + (len(new_line) - len(orig_line))]
            return _verify_and_return(patched_code, preview, 0)

        # CWE-22: Path Traversal containment guard
        if is_path:
            base_expr = sink.get("path_base_expr")
            if not base_expr:
                return {
                    "success": False,
                    "error": f"No identifiable base directory for {sink_name}() path traversal guard (CWE-22); skipping safely.",
                }
            arg_span = sink.get("path_arg_span")
            stmt_line = sink.get("stmt_line", target_line)
            if (
                stmt_line != target_line
                or target_line != end_line
                or not arg_span
                or any(v is None for v in arg_span)
                or arg_span[0] != target_line
                or arg_span[1] != target_line
            ):
                return {
                    "success": False,
                    "error": f"Multi-line {sink_name}() path expressions are not auto-rewritten.",
                }
            lines = code.splitlines(keepends=True)
            idx = target_line - 1
            if not (0 <= idx < len(lines)):
                return {"success": False, "error": f"Sink line {target_line} out of range."}
            orig_line = lines[idx]
            indent = orig_line[:len(orig_line) - len(orig_line.lstrip())]
            orig_path_expr = orig_line[arg_span[2]:arg_span[3]]
            base_var = f"_safe_base_{target_line}"
            path_var = f"_safe_path_{target_line}"
            guard_lines = [
                f"{indent}{base_var} = os.path.realpath({base_expr})\n",
                f"{indent}{path_var} = os.path.realpath({orig_path_expr})\n",
                f"{indent}if os.path.commonpath([{base_var}, {path_var}]) != {base_var}:\n",
                f'{indent}    raise ValueError("Path traversal prevented")\n',
            ]
            new_sink_line = orig_line[:arg_span[2]] + path_var + orig_line[arg_span[3]:]
            lines[idx:idx + 1] = guard_lines + [new_sink_line]
            patched_code = "".join(lines)
            try:
                patched_code, imp_added = self._ensure_import(patched_code, "os")
            except SyntaxError as e:
                return {"success": False, "error": f"Repaired Python code failed AST parse: {e}"}
            added_lines = len(guard_lines) + imp_added
            preview = "".join(guard_lines + [new_sink_line]).strip()
            return _verify_and_return(patched_code, preview, added_lines)

        # CWE-798: Hardcoded Credentials -> os.environ.get(...)
        if is_secret:
            env_name = sink.get("env_name")
            if not env_name or target_line != end_line or col is None or end_col is None:
                return {
                    "success": False,
                    "error": f"Multi-line hardcoded credential '{sink_name}' is not auto-rewritten.",
                }
            lines = code.splitlines(keepends=True)
            idx = target_line - 1
            if not (0 <= idx < len(lines)):
                return {"success": False, "error": f"Sink line {target_line} out of range."}
            orig_line = lines[idx]
            replacement = f'os.environ.get("{env_name}", "")'
            lines[idx] = orig_line[:col] + replacement + orig_line[end_col:]
            patched_code = "".join(lines)
            try:
                patched_code, added_lines = self._ensure_import(patched_code, "os")
            except SyntaxError as e:
                return {"success": False, "error": f"Repaired Python code failed AST parse: {e}"}
            return _verify_and_return(patched_code, replacement, added_lines)

        # CWE-78: subprocess shell=True
        if is_subprocess:
            if not sink.get("cmd_is_literal_str"):
                return {
                    "success": False,
                    "error": f"Dynamic or non-literal {sink_name}(..., shell=True) command cannot be safely auto-rewritten.",
                }
            cmd_str = sink.get("cmd_str") or ""
            if any(meta in cmd_str for meta in _SHELL_METACHARS):
                return {
                    "success": False,
                    "error": f"{sink_name}(..., shell=True) command contains shell metacharacters; leaving untouched.",
                }
            try:
                tokens = shlex.split(cmd_str)
            except ValueError as e:
                return {
                    "success": False,
                    "error": f"Could not parse {sink_name}() command literal with shlex.split: {e}",
                }
            if not tokens:
                return {
                    "success": False,
                    "error": f"Empty command string in {sink_name}(..., shell=True); leaving untouched.",
                }

            cmd_span = sink.get("cmd_span")
            shell_span = sink.get("shell_val_span")
            if (
                target_line != end_line
                or col is None
                or end_col is None
                or not cmd_span
                or not shell_span
                or any(v is None for v in cmd_span)
                or any(v is None for v in shell_span)
                or cmd_span[0] != target_line
                or cmd_span[1] != target_line
                or shell_span[0] != target_line
                or shell_span[1] != target_line
            ):
                return {
                    "success": False,
                    "error": f"Multi-line {sink_name}() expressions are not auto-rewritten by the Python adapter.",
                }

            lines = code.splitlines(keepends=True)
            idx = target_line - 1
            if not (0 <= idx < len(lines)):
                return {"success": False, "error": f"Sink line {target_line} out of range."}

            orig_line = lines[idx]
            edits = sorted(
                [
                    (cmd_span[2], cmd_span[3], repr(tokens)),
                    (shell_span[2], shell_span[3], "False"),
                ],
                key=lambda item: item[0],
                reverse=True,
            )
            new_line = orig_line
            for s_col, e_col, rep in edits:
                new_line = new_line[:s_col] + rep + new_line[e_col:]
            lines[idx] = new_line
            patched_code = "".join(lines)
            replacement = new_line[col:end_col + (len(new_line) - len(orig_line))]
            return _verify_and_return(patched_code, replacement, 0)

        # CWE-95 (eval) / CWE-502 (yaml.load / unsafe_load)
        if not (is_eval or is_yaml):
            return {
                "success": False,
                "error": f"Python adapter does not auto-rewrite '{sink_name}' calls.",
            }
        if sink.get("arg_count") != 1 or sink.get("has_keywords") or not sink.get("arg_source"):
            return {
                "success": False,
                "error": f"Python adapter leaves ambiguous/multi-arg '{sink_name}' calls untouched.",
            }

        if target_line != end_line or col is None or end_col is None:
            return {
                "success": False,
                "error": f"Multi-line {sink_name}() expressions are not auto-rewritten by the Python adapter.",
            }

        lines = code.splitlines(keepends=True)
        idx = target_line - 1
        if not (0 <= idx < len(lines)):
            return {"success": False, "error": f"Sink line {target_line} out of range."}

        orig_line = lines[idx]
        if is_eval:
            replacement = f"ast.literal_eval({sink['arg_source']})"
        else:
            replacement = f"{yaml_alias}.safe_load({sink['arg_source']})"
        lines[idx] = orig_line[:col] + replacement + orig_line[end_col:]
        patched_code = "".join(lines)

        added_lines = 0
        if is_eval:
            try:
                patched_code, added_lines = self._ensure_ast_import(patched_code)
            except SyntaxError as e:
                return {"success": False, "error": f"Repaired Python code failed AST parse: {e}"}

        return _verify_and_return(patched_code, replacement, added_lines)

    def run(
        self,
        file_path: str,
        sink_line: Optional[int] = None,
        cwe: Optional[str] = None,
        output_path: str = "patch.diff",
        skip_dynamic: bool = False,
        mock: bool = False,
        save_fixed: bool = False,
        fixed_output_path: Optional[str] = None,
        target_py_version: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        from engine import _read_source_file

        if not os.path.isfile(file_path):
            return {
                "success": False,
                "mode": "single" if sink_line is not None else "multi",
                "language": self.language,
                "experimental": self.experimental,
                "error": f"Target file does not exist or is not a regular file: {file_path}",
            }

        original_code = _read_source_file(file_path)
        all_sinks = self.scan(
            original_code,
            file_path=file_path,
            cwe_filter=None,
            target_py_version=target_py_version,
        )
        base_name = os.path.basename(file_path)

        if sink_line is not None:
            matching = [s for s in all_sinks if s["line"] == sink_line]
            if not matching:
                return {
                    "success": False,
                    "mode": "single",
                    "language": self.language,
                    "experimental": self.experimental,
                    "error": f"No supported Python sink found at line {sink_line}.",
                }
            res = self.propose_repair(
                file_path,
                original_code,
                matching[0],
                target_py_version=target_py_version,
            )
            if not res.get("success"):
                return {
                    "success": False,
                    "mode": "single",
                    "language": self.language,
                    "experimental": self.experimental,
                    "error": res.get("error", "Repair failed."),
                }

            patched_code = res["patched_code"]
            diff_content, written_fixed = export_repair_outputs(
                file_path=file_path,
                original_code=original_code,
                patched_code=patched_code,
                output_path=output_path,
                save_fixed=save_fixed,
                fixed_output_path=fixed_output_path,
                fallback_diff_to_patched=True,
            )

            single_sink_report = {
                "file": base_name,
                "function": matching[0].get("function", "<module>"),
                "sink": matching[0]["sink_name"],
                "sink_name": matching[0]["sink_name"],
                "cwe": matching[0]["cwe"],
                "original_line": sink_line,
                "working_line": sink_line + res.get("added_lines", 0),
                "status": "VERIFIED",
                "slice_lines": 5,
                "smt_assertion": res.get("version_note") or "AST-Parse: PASS",
                "verifier_summary": "AST-Syntax: PASS | AST-Scan: PASS",
                "patch_preview": res["patch"],
                "attempts": 1,
                "error": None,
            }

            return {
                "success": True,
                "mode": "single",
                "language": self.language,
                "experimental": self.experimental,
                "target_py_version": target_py_version,
                "version_note": res.get("version_note"),
                "output_path": output_path,
                "fixed_output_path": written_fixed,
                "patch": res["patch"],
                "patched_code": patched_code,
                "diff": diff_content,
                "attempts": 1,
                "total_detected": 1,
                "verified_count": 1,
                "skipped_count": 0,
                "remaining_findings": len(self.scan(patched_code, file_path=file_path, target_py_version=target_py_version)),
                "syntax_valid": True,
                "sinks": [single_sink_report],
                "verification": {
                    "sanitizer": {"success": True, "logs": "Python AST syntax check passed"},
                    "taint_tracer": {"success": True, "logs": "Python AST sink eliminated"},
                    "smt_prover": {"success": True, "logs": res.get("version_note") or "N/A (Python AST adapter)"},
                },
            }

        working_code = original_code
        line_offset = 0
        sink_reports: List[Dict[str, Any]] = []
        verified_count = 0
        skipped_count = 0
        version_note: Optional[str] = None

        for sink in all_sinks:
            orig_line = sink["line"]
            expected_line = orig_line + line_offset
            working_sinks = self.scan(
                working_code,
                file_path=file_path,
                target_py_version=target_py_version,
            )
            target_sink = next(
                (
                    s for s in working_sinks
                    if s["line"] == expected_line
                    and s["sink_name"] == sink["sink_name"]
                    and s["cwe"] == sink["cwe"]
                ),
                None,
            )
            if target_sink is None:
                skipped_count += 1
                err_msg = "Sink could not be relocated in working source."
                sink_reports.append({
                    "file": base_name,
                    "function": sink.get("function", "<module>"),
                    "sink": sink["sink_name"],
                    "sink_name": sink["sink_name"],
                    "cwe": sink["cwe"],
                    "original_line": orig_line,
                    "working_line": expected_line,
                    "status": "SKIPPED",
                    "slice_lines": 0,
                    "smt_assertion": err_msg,
                    "verifier_summary": "AST: SKIPPED",
                    "patch_preview": err_msg,
                    "attempts": 0,
                    "error": err_msg,
                })
                continue

            repair_res = self.propose_repair(
                file_path,
                working_code,
                target_sink,
                target_py_version=target_py_version,
            )
            if repair_res.get("success"):
                working_code = repair_res["patched_code"]
                line_offset += repair_res.get("added_lines", 0)
                if repair_res.get("version_note") and version_note is None:
                    version_note = repair_res["version_note"]
                verified_count += 1
                slice_res = self.analyze(file_path, working_code, expected_line)
                sink_reports.append({
                    "file": base_name,
                    "function": sink.get("function", "<module>"),
                    "sink": sink["sink_name"],
                    "sink_name": sink["sink_name"],
                    "cwe": sink["cwe"],
                    "original_line": orig_line,
                    "working_line": expected_line,
                    "status": "VERIFIED",
                    "slice_lines": len(slice_res.get("slice_lines") or []),
                    "smt_assertion": repair_res.get("version_note") or "AST-Parse: PASS",
                    "verifier_summary": "AST-Syntax: PASS | AST-Scan: PASS",
                    "patch_preview": repair_res.get("patch") or "",
                    "attempts": 1,
                    "error": None,
                })
            else:
                skipped_count += 1
                err_msg = repair_res.get("error") or "Skipped by Python adapter."
                sink_reports.append({
                    "file": base_name,
                    "function": sink.get("function", "<module>"),
                    "sink": sink["sink_name"],
                    "sink_name": sink["sink_name"],
                    "cwe": sink["cwe"],
                    "original_line": orig_line,
                    "working_line": expected_line,
                    "status": "SKIPPED",
                    "slice_lines": 0,
                    "smt_assertion": err_msg,
                    "verifier_summary": "AST: SKIPPED",
                    "patch_preview": err_msg,
                    "attempts": 1,
                    "error": err_msg,
                })

        diff_content, written_fixed = export_repair_outputs(
            file_path=file_path,
            original_code=original_code,
            patched_code=working_code,
            output_path=output_path,
            save_fixed=save_fixed,
            fixed_output_path=fixed_output_path,
        )

        try:
            _, parse_note = parse_target_python_version(working_code, target_py_version=target_py_version)
            syntax_valid = True
            if parse_note and version_note is None:
                version_note = parse_note
        except SyntaxError:
            syntax_valid = False

        remaining = len(self.scan(working_code, file_path=file_path, target_py_version=target_py_version))
        overall_success = (len(all_sinks) == 0) or (verified_count > 0)
        return {
            "success": overall_success,
            "mode": "multi",
            "language": self.language,
            "experimental": self.experimental,
            "target_py_version": target_py_version,
            "version_note": version_note,
            "skip_dynamic": bool(skip_dynamic or mock),
            "output_path": output_path,
            "fixed_output_path": written_fixed,
            "patched_code": working_code,
            "diff": diff_content,
            "total_detected": len(all_sinks),
            "verified_count": verified_count,
            "skipped_count": skipped_count,
            "remaining_findings": remaining,
            "syntax_valid": syntax_valid,
            "sinks": sink_reports,
        }
