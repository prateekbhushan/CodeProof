import logging
import re

logger = logging.getLogger("CodeProof.Slicer.Parser")

HAS_TREE_SITTER = False
try:
    import tree_sitter
    import tree_sitter_c
    HAS_TREE_SITTER = True
except ImportError:
    logger.warning("tree-sitter or tree-sitter-c is not installed. Slicer will run in fallback mode.")

class ASTNode:
    """A simplified, unified AST node representation across tree-sitter and fallback modes."""
    def __init__(self, node_id, type_name, text, start_line, end_line, children=None):
        self.node_id = node_id
        self.type_name = type_name
        self.text = text
        self.start_line = start_line
        self.end_line = end_line
        self.children = children or []

    def __repr__(self):
        return f"ASTNode({self.node_id}, {self.type_name}, line {self.start_line}: '{self.text[:20]}')"

def parse_with_tree_sitter(code: str) -> ASTNode:
    """Parses C code using tree-sitter and returns a unified ASTNode tree."""
    language = tree_sitter.Language(tree_sitter_c.language())
    parser = tree_sitter.Parser(language)
    
    tree = parser.parse(bytes(code, "utf8"))
    root = tree.root_node
    
    node_counter = 0
    
    def convert_node(ts_node) -> ASTNode:
        nonlocal node_counter
        curr_id = node_counter
        node_counter += 1
        
        # Extract text
        text_bytes = root.source_code if hasattr(root, 'source_code') else bytes(code, 'utf8')
        node_text = text_bytes[ts_node.start_byte:ts_node.end_byte].decode("utf8", errors="ignore")
        
        children = [convert_node(child) for child in ts_node.children]
        
        return ASTNode(
            node_id=curr_id,
            type_name=ts_node.type,
            text=node_text,
            start_line=ts_node.start_point[0] + 1,  # Convert 0-indexed to 1-indexed
            end_line=ts_node.end_point[0] + 1,
            children=children
        )
        
    return convert_node(root)

def parse_with_fallback(code: str) -> ASTNode:
    """Regex-based fallback parser for C code when tree-sitter is unavailable."""
    lines = code.splitlines()
    root = ASTNode(0, "translation_unit", code, 1, len(lines))
    
    # We create dummy nodes for declarations, assignments, and function calls
    node_id = 1
    for idx, line in enumerate(lines, 1):
        clean = line.strip()
        if not clean or clean.startswith("//") or clean.startswith("/*") or clean.startswith("#"):
            continue
        
        type_name = "statement"
        if "void" in clean or "int" in clean or "char" in clean or "float" in clean:
            if "(" in clean and ")" in clean:
                type_name = "function_definition"
            else:
                type_name = "declaration"
        elif "=" in clean:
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

def parse_code(code: str) -> ASTNode:
    """Main parsing entry point that dynamically chooses tree-sitter or the fallback."""
    if HAS_TREE_SITTER:
        try:
            return parse_with_tree_sitter(code)
        except Exception as e:
            logger.error(f"Tree-sitter parsing failed: {e}. Falling back.")
            return parse_with_fallback(code)
    else:
        return parse_with_fallback(code)
