import os
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple


class LanguageAdapter(ABC):
    """Abstract interface for CodeProof language-specific analysis and repair adapters."""

    language: str = ""
    extensions: Tuple[str, ...] = ()
    experimental: bool = False

    @abstractmethod
    def scan(
        self,
        code: str,
        file_path: str = "",
        cwe_filter: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Scans source code and returns normalized sink/vulnerability findings."""

    @abstractmethod
    def analyze(self, file_path: str, code: str, sink_line: int) -> Dict[str, Any]:
        """Extracts backward slice / local analysis context for a sink line."""

    @abstractmethod
    def propose_repair(
        self,
        file_path: str,
        code: str,
        sink: Dict[str, Any],
        **kwargs: Any,
    ) -> Dict[str, Any]:
        """Proposes and validates a repair candidate for a single sink."""

    @abstractmethod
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
        """Runs the end-to-end scan, repair, verification, and diff export workflow."""


class AdapterRegistry:
    """Registry mapping language names and file extensions to LanguageAdapter instances."""

    def __init__(self, default_language: str = "c") -> None:
        self._adapters: Dict[str, LanguageAdapter] = {}
        self._ext_map: Dict[str, str] = {}
        self.default_language = default_language

    def register(self, adapter: LanguageAdapter) -> None:
        lang = adapter.language.strip().lower()
        if not lang:
            raise ValueError("LanguageAdapter.language must be non-empty.")
        self._adapters[lang] = adapter
        for ext in adapter.extensions:
            norm_ext = ext.lower() if ext.startswith(".") else f".{ext.lower()}"
            self._ext_map[norm_ext] = lang

    def list_languages(self) -> List[str]:
        return sorted(self._adapters.keys())

    def list_adapters(self) -> List[LanguageAdapter]:
        return [self._adapters[k] for k in self.list_languages()]

    def resolve_language(self, file_path: str, explicit_lang: Optional[str] = None) -> str:
        if explicit_lang is not None and explicit_lang.strip():
            norm = explicit_lang.strip().lower()
            if norm not in self._adapters:
                supported = ", ".join(self.list_languages())
                raise ValueError(f"Unsupported language '{explicit_lang}'. Supported languages: {supported}")
            return norm

        ext = os.path.splitext(file_path)[1].lower()
        if ext in self._ext_map:
            return self._ext_map[ext]
        return self.default_language

    def get(self, file_path: str = "", explicit_lang: Optional[str] = None) -> LanguageAdapter:
        lang = self.resolve_language(file_path, explicit_lang=explicit_lang)
        return self._adapters[lang]


def export_repair_outputs(
    file_path: str,
    original_code: str,
    patched_code: str,
    output_path: str = "patch.diff",
    save_fixed: bool = False,
    fixed_output_path: Optional[str] = None,
    fallback_diff_to_patched: bool = False,
) -> Tuple[str, Optional[str]]:
    """Builds a unified diff and writes output_path and optional fixed_output_path cleanly."""
    from engine import _resolve_fixed_output_path, _write_text_file, generate_git_diff

    diff_content = generate_git_diff(original_code, patched_code, file_path)
    diff_to_write = diff_content if (diff_content or not fallback_diff_to_patched) else patched_code
    _write_text_file(output_path, diff_to_write)

    written_fixed: Optional[str] = None
    if save_fixed or fixed_output_path:
        written_fixed = _resolve_fixed_output_path(file_path, output_path, fixed_output_path)
        _write_text_file(written_fixed, patched_code)

    return diff_content, written_fixed
