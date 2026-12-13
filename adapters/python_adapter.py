import ast
import os
import shlex
from typing import Any, Dict, List, Optional, Set, Tuple

from adapters.base import LanguageAdapter, export_repair_outputs

_SUBPROCESS_SINKS = {"run", "Popen", "call", "check_call", "check_output"}
_PICKLE_SINKS = {"load", "loads"}
_SHELL_METACHARS = ("|", ";", "&", ">", "<", "$", "`", "\n", "\r")


class PythonExperimentalAdapter(LanguageAdapter):
    """
    Initial/experimental starter adapter for Python (.py) files.
    Detects unsafe dynamic code execution (eval/exec, CWE-95), unsafe subprocess
    shell=True invocations (CWE-78), and unsafe deserialization via PyYAML
    (yaml.load/yaml.unsafe_load) or pickle (pickle.load/pickle.loads) (CWE-502).
    Applies deterministic safe rewrites where unambiguous and validates syntax with ast.parse.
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

    def scan(
        self,
        code: str,
        file_path: str = "",
        cwe_filter: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return []

        yaml_aliases = self._collect_yaml_aliases(tree)
        subprocess_aliases = self._collect_import_aliases(tree, "subprocess") | {"subprocess"}
        subprocess_from = self._collect_from_aliases(tree, "subprocess", _SUBPROCESS_SINKS)
        pickle_aliases = self._collect_import_aliases(tree, "pickle") | {"pickle"}
        pickle_from = self._collect_from_aliases(tree, "pickle", _PICKLE_SINKS)
        findings: List[Dict[str, Any]] = []
        cwe_upper = cwe_filter.upper() if cwe_filter else None

        def _walk(node: ast.AST, curr_func: str) -> None:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                curr_func = node.name
            if isinstance(node, ast.Call):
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
                            "message": f"Experimental Python scan: unsafe {callee}() call ({cwe}).",
                        })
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
                                "message": f"Experimental Python scan: unsafe {alias_name}.{attr_name}() call ({cwe}).",
                            })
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
                            if isinstance(node.func, ast.Attribute):
                                sink_label = f"{node.func.value.id}.{node.func.attr}"
                            else:
                                sink_label = node.func.id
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
                                "message": f"Experimental Python scan: {sink_label}() with shell=True ({cwe}).",
                            })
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
                        if isinstance(node.func, ast.Attribute):
                            sink_label = f"{node.func.value.id}.{node.func.attr}"
                        else:
                            sink_label = node.func.id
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
                            "message": f"Experimental Python scan: unsafe {sink_label}() deserialization ({cwe}).",
                        })
            for child in ast.iter_child_nodes(node):
                _walk(child, curr_func)

        _walk(tree, "<module>")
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
    def _has_ast_import(tree: ast.Module) -> bool:
        for stmt in tree.body:
            if isinstance(stmt, ast.Import):
                if any(alias.name == "ast" and alias.asname is None for alias in stmt.names):
                    return True
        return False

    @staticmethod
    def _ensure_ast_import(code: str) -> Tuple[str, int]:
        """Inserts `import ast` at a safe top-level position if missing; returns (updated_code, added_lines)."""
        tree = ast.parse(code)
        if PythonExperimentalAdapter._has_ast_import(tree):
            return code, 0

        lines = code.splitlines(keepends=True)
        insert_idx = 0
        while insert_idx < len(lines) and (lines[insert_idx].startswith("#") or not lines[insert_idx].strip()):
            insert_idx += 1
        lines.insert(insert_idx, "import ast\n")
        return "".join(lines), 1

    def propose_repair(
        self,
        file_path: str,
        code: str,
        sink: Dict[str, Any],
        **kwargs: Any,
    ) -> Dict[str, Any]:
        sink_name = sink.get("sink_name", "")
        yaml_alias = sink.get("yaml_alias")
        is_eval = sink_name == "eval"
        is_yaml = yaml_alias is not None and sink_name in (f"{yaml_alias}.load", f"{yaml_alias}.unsafe_load")
        is_subprocess = bool(sink.get("is_subprocess_shell"))
        is_pickle = bool(sink.get("is_pickle"))

        if is_pickle:
            return {
                "success": False,
                "error": (
                    f"Unsafe {sink_name}() deserialization (CWE-502) requires format/schema "
                    "migration (such as json), not an automatic drop-in swap."
                ),
            }

        target_line = sink["line"]
        end_line = sink.get("end_line", target_line)
        col = sink.get("col_offset")
        end_col = sink.get("end_col_offset")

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
                    "error": f"Multi-line {sink_name}() expressions are not auto-rewritten by the experimental adapter.",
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
            replacement = new_line[col : end_col + (len(new_line) - len(orig_line))]

            try:
                ast.parse(patched_code)
            except SyntaxError as e:
                return {"success": False, "error": f"Repaired Python code failed AST parse: {e}"}

            post_findings = [
                f for f in self.scan(patched_code, file_path=file_path)
                if f["line"] == target_line and f["sink_name"] == sink_name
            ]
            if post_findings:
                return {"success": False, "error": f"Unsafe {sink_name}() sink still present after rewrite."}

            return {
                "success": True,
                "patch": replacement,
                "patched_code": patched_code,
                "added_lines": 0,
            }

        if not (is_eval or is_yaml):
            return {
                "success": False,
                "error": f"Experimental Python adapter does not auto-rewrite '{sink_name}' calls.",
            }
        if sink.get("arg_count") != 1 or sink.get("has_keywords") or not sink.get("arg_source"):
            return {
                "success": False,
                "error": f"Experimental Python adapter leaves ambiguous/multi-arg '{sink_name}' calls untouched.",
            }

        if target_line != end_line or col is None or end_col is None:
            return {
                "success": False,
                "error": f"Multi-line {sink_name}() expressions are not auto-rewritten by the experimental adapter.",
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
        try:
            if is_eval:
                patched_code, added_lines = self._ensure_ast_import(patched_code)
            ast.parse(patched_code)
        except SyntaxError as e:
            return {"success": False, "error": f"Repaired Python code failed AST parse: {e}"}

        # Re-scan the modified line to confirm the targeted sink was eliminated
        post_findings = [
            f for f in self.scan(patched_code, file_path=file_path)
            if f["line"] == target_line + added_lines and f["sink_name"] == sink_name
        ]
        if post_findings:
            return {"success": False, "error": f"Unsafe {sink_name}() sink still present after rewrite."}

        return {
            "success": True,
            "patch": replacement,
            "patched_code": patched_code,
            "added_lines": added_lines,
        }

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
        all_sinks = self.scan(original_code, file_path=file_path, cwe_filter=None)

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
            res = self.propose_repair(file_path, original_code, matching[0])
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

            return {
                "success": True,
                "mode": "single",
                "language": self.language,
                "experimental": self.experimental,
                "output_path": output_path,
                "fixed_output_path": written_fixed,
                "patch": res["patch"],
                "patched_code": patched_code,
                "diff": diff_content,
                "attempts": 1,
                "verification": {
                    "sanitizer": {"success": True, "logs": "Python AST syntax check passed"},
                    "taint_tracer": {"success": True, "logs": "Python AST sink eliminated"},
                    "smt_prover": {"success": True, "logs": "N/A (Experimental Python adapter)"},
                },
            }

        working_code = original_code
        line_offset = 0
        sink_reports: List[Dict[str, Any]] = []
        verified_count = 0
        skipped_count = 0

        for sink in all_sinks:
            orig_line = sink["line"]
            expected_line = orig_line + line_offset
            working_sinks = self.scan(working_code, file_path=file_path)
            target_sink = next(
                (s for s in working_sinks if s["line"] == expected_line and s["sink_name"] == sink["sink_name"]),
                None,
            )
            if target_sink is None:
                skipped_count += 1
                sink_reports.append({
                    "function": sink.get("function", "<module>"),
                    "original_line": orig_line,
                    "working_line": expected_line,
                    "sink_name": sink["sink_name"],
                    "cwe": sink["cwe"],
                    "status": "SKIPPED",
                    "attempts": 0,
                    "verifier_summary": "AST: SKIPPED",
                    "error": "Sink could not be relocated in working source.",
                })
                continue

            repair_res = self.propose_repair(file_path, working_code, target_sink)
            if repair_res.get("success"):
                working_code = repair_res["patched_code"]
                line_offset += repair_res.get("added_lines", 0)
                verified_count += 1
                sink_reports.append({
                    "function": sink.get("function", "<module>"),
                    "original_line": orig_line,
                    "working_line": expected_line,
                    "sink_name": sink["sink_name"],
                    "cwe": sink["cwe"],
                    "status": "VERIFIED",
                    "attempts": 1,
                    "verifier_summary": "AST-Syntax: PASS | AST-Scan: PASS",
                    "error": None,
                })
            else:
                skipped_count += 1
                sink_reports.append({
                    "function": sink.get("function", "<module>"),
                    "original_line": orig_line,
                    "working_line": expected_line,
                    "sink_name": sink["sink_name"],
                    "cwe": sink["cwe"],
                    "status": "SKIPPED",
                    "attempts": 1,
                    "verifier_summary": "Experimental: SKIPPED",
                    "error": repair_res.get("error"),
                })

        diff_content, written_fixed = export_repair_outputs(
            file_path=file_path,
            original_code=original_code,
            patched_code=working_code,
            output_path=output_path,
            save_fixed=save_fixed,
            fixed_output_path=fixed_output_path,
        )

        overall_success = (len(all_sinks) == 0) or (verified_count > 0)
        return {
            "success": overall_success,
            "mode": "multi",
            "language": self.language,
            "experimental": self.experimental,
            "output_path": output_path,
            "fixed_output_path": written_fixed,
            "patched_code": working_code,
            "diff": diff_content,
            "total_detected": len(all_sinks),
            "verified_count": verified_count,
            "skipped_count": skipped_count,
            "sinks": sink_reports,
        }
