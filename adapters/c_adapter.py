from typing import Any, Dict, List, Optional

from adapters.base import LanguageAdapter


class CLanguageAdapter(LanguageAdapter):
    """Primary production adapter for C source and header files (.c, .h)."""

    language = "c"
    extensions = (".c", ".h")
    experimental = False

    def scan(
        self,
        code: str,
        file_path: str = "",
        cwe_filter: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        from verifier.taint_tracer import scan_vulnerabilities

        return scan_vulnerabilities(code, file_path=file_path, cwe_filter=cwe_filter)

    def analyze(self, file_path: str, code: str, sink_line: int) -> Dict[str, Any]:
        from slicer.pdg_slicer import pdg_backward_slice

        return pdg_backward_slice(file_path, sink_line, code=code)

    def propose_repair(
        self,
        file_path: str,
        code: str,
        sink: Dict[str, Any],
        **kwargs: Any,
    ) -> Dict[str, Any]:
        from generator.constrained_gen import generate_constrained_patch
        from generator.prompt_builder import build_patch_prompt

        sink_line = sink["line"]
        cwe = sink.get("cwe", "CWE-120")
        slice_res = self.analyze(file_path, code, sink_line)
        if not slice_res.get("success"):
            return {"success": False, "error": slice_res.get("error", "Slicing failed")}
        prompt = build_patch_prompt(
            file_path=file_path,
            code=code,
            slice_code=slice_res["slice_code"],
            cwe=cwe,
            sink_line=sink_line,
        )
        patch = generate_constrained_patch(prompt, file_path, cwe, code=code, sink_line=sink_line)
        return {"success": True, "patch": patch}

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
        from engine import run_apr_engine

        return run_apr_engine(
            file_path=file_path,
            sink_line=sink_line,
            cwe=cwe or "CWE-120",
            output_path=output_path,
            skip_dynamic=skip_dynamic,
            mock=mock,
            save_fixed=save_fixed,
            fixed_output_path=fixed_output_path,
            lang="c",
        )
