from typing import List, Optional

from adapters.base import AdapterRegistry, LanguageAdapter, export_repair_outputs
from adapters.c_adapter import CLanguageAdapter
from adapters.python_adapter import PythonExperimentalAdapter

_DEFAULT_REGISTRY = AdapterRegistry(default_language="c")
_DEFAULT_REGISTRY.register(CLanguageAdapter())
_DEFAULT_REGISTRY.register(PythonExperimentalAdapter())


def get_registry() -> AdapterRegistry:
    return _DEFAULT_REGISTRY


def resolve_language(file_path: str, explicit_lang: Optional[str] = None) -> str:
    return _DEFAULT_REGISTRY.resolve_language(file_path, explicit_lang=explicit_lang)


def get_adapter(file_path: str = "", explicit_lang: Optional[str] = None) -> LanguageAdapter:
    return _DEFAULT_REGISTRY.get(file_path, explicit_lang=explicit_lang)


def list_adapters() -> List[LanguageAdapter]:
    return _DEFAULT_REGISTRY.list_adapters()


__all__ = [
    "AdapterRegistry",
    "LanguageAdapter",
    "export_repair_outputs",
    "CLanguageAdapter",
    "PythonExperimentalAdapter",
    "get_registry",
    "resolve_language",
    "get_adapter",
    "list_adapters",
]
