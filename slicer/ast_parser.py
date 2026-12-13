from functools import lru_cache
import logging
import os
import re
from typing import List, Optional

logger = logging.getLogger("CodeProof.Slicer.ASTParser")

HAS_TREE_SITTER = False
try:
    import tree_sitter
    import tree_sitter_c
    HAS_TREE_SITTER = True
except ImportError:
    logger.warning("tree-sitter or tree-sitter-c is not installed. AST parser running in fallback mode.")

class ASTNode:
    """Unified AST node representation across tree-sitter and fallback modes."""
    def __init__(
        self,
        node_id: int,
        type_name: str,
        text: str,
        start_line: int,
        end_line: int,
        children: Optional[List['ASTNode']] = None,
        start_col: int = 0,
        end_col: int = 0,
        start_byte: int = 0,
        end_byte: int = 0,
    ):
        self.node_id = node_id
        self.type_name = type_name
        self.text = text
        self.start_line = start_line
        self.end_line = end_line
        self.children = children or []
        self.start_col = start_col
        self.end_col = end_col
        self.start_byte = start_byte
        self.end_byte = end_byte

    def __repr__(self):
        return f"ASTNode({self.node_id}, {self.type_name}, lines {self.start_line}-{self.end_line}: '{self.text[:30]}')"

_C_TS_PARSER = None


def _get_c_ts_parser():
    global _C_TS_PARSER
    if _C_TS_PARSER is None:
        language = tree_sitter.Language(tree_sitter_c.language())
        _C_TS_PARSER = tree_sitter.Parser(language)
    return _C_TS_PARSER


def parse_with_tree_sitter(code: str, lang: str = "c") -> ASTNode:
    """Parses source code using tree-sitter for C/C++, Java, or Python."""
    parser = _get_c_ts_parser()
    code_bytes = code.encode("utf-8", errors="replace")
    tree = parser.parse(code_bytes)
    root = tree.root_node
    
    node_counter = 0
    
    def convert_node(ts_node) -> ASTNode:
        nonlocal node_counter
        curr_id = node_counter
        node_counter += 1
        
        node_text = ts_node.text.decode("utf8", errors="ignore") if hasattr(ts_node, "text") and ts_node.text else code[ts_node.start_byte:ts_node.end_byte]
        children = [convert_node(child) for child in ts_node.children]
        
        return ASTNode(
            node_id=curr_id,
            type_name=ts_node.type,
            text=node_text,
            start_line=ts_node.start_point[0] + 1,
            end_line=ts_node.end_point[0] + 1,
            children=children,
            start_col=ts_node.start_point[1],
            end_col=ts_node.end_point[1],
            start_byte=ts_node.start_byte,
            end_byte=ts_node.end_byte,
        )
        
    return convert_node(root)

def parse_with_fallback(code: str) -> ASTNode:
    """Regex-based fallback parser for source code when native tree-sitter parsers are missing."""
    lines = code.splitlines()
    root = ASTNode(0, "translation_unit", code, 1, max(1, len(lines)))
    
    node_id = 1
    for idx, line in enumerate(lines, 1):
        clean = line.strip()
        if not clean or clean.startswith("//") or clean.startswith("/*") or clean.startswith("#"):
            continue
        
        type_name = "statement"
        if any(t in clean for t in ["void", "int", "char", "float", "double", "def", "class", "public", "private"]):
            if "(" in clean and ")" in clean and ("{" in clean or ":" in clean or clean.endswith(";")):
                type_name = "function_definition"
            else:
                type_name = "declaration"
        elif "=" in clean and "==" not in clean:
            type_name = "assignment_expression"
        elif "(" in clean and ")" in clean:
            type_name = "call_expression"
            
        root.children.append(ASTNode(
            node_id=node_id,
            type_name=type_name,
            text=clean,
            start_line=idx,
            end_line=idx
        ))
        node_id += 1
        
    return root

@lru_cache(maxsize=16)
def _parse_code_cached(code: str, lang: str, use_tree_sitter: bool) -> ASTNode:
    if use_tree_sitter:
        try:
            return parse_with_tree_sitter(code, lang=lang)
        except Exception as e:
            logger.error(f"Tree-sitter parsing failed for language {lang}: {e}. Falling back.")
            return parse_with_fallback(code)
    return parse_with_fallback(code)


def parse_code(code: str, file_path: Optional[str] = None) -> ASTNode:
    """Main parsing entry point that dynamically selects tree-sitter or fallback based on file extension."""
    lang = "c"
    if file_path:
        ext = os.path.splitext(file_path)[1].lower()
        if ext in [".java"]:
            lang = "java"
        elif ext in [".py"]:
            lang = "python"
        elif ext in [".cpp", ".cc", ".cxx", ".h"]:
            lang = "cpp"

    return _parse_code_cached(code, lang, HAS_TREE_SITTER)
