import os
import re
import logging
from typing import Dict, List, Set, Tuple, Any, Optional
from .ast_parser import ASTNode, parse_code

logger = logging.getLogger("CodeProof.Slicer.PDGSlicer")

HAS_NETWORKX = False
try:
    import networkx as nx
    HAS_NETWORKX = True
except ImportError:
    logger.warning("networkx is not installed. PDG slicer running in fallback graph mode.")

class ProgramDependenceGraph:
    """Models Program Dependence Graph (PDG) with control and data dependencies."""
    def __init__(self):
        if HAS_NETWORKX:
            self.graph = nx.DiGraph()
        else:
            self.nodes = {}
            self.edges = []

    def add_node(self, node: ASTNode):
        if HAS_NETWORKX:
            self.graph.add_node(node.node_id, ast_node=node, line=node.start_line)
        else:
            self.nodes[node.node_id] = {
                "ast_node": node,
                "line": node.start_line
            }

    def add_edge(self, u_id: int, v_id: int, dep_type: str):
        if HAS_NETWORKX:
            self.graph.add_edge(u_id, v_id, type=dep_type)
        else:
            self.edges.append((u_id, v_id, dep_type))

    def get_node_by_id(self, node_id: int) -> ASTNode:
        if HAS_NETWORKX:
            return self.graph.nodes[node_id]["ast_node"]
        else:
            return self.nodes[node_id]["ast_node"]

    def find_node_by_line(self, line_num: int) -> Optional[int]:
        """Finds the most specific statement AST node containing or closest to line_num."""
        best_node_id = None
        best_node_len = float('inf')
        
        nodes_iterable = self.graph.nodes(data=True) if HAS_NETWORKX else [(nid, ndata) for nid, ndata in self.nodes.items()]
        
        for node_id, data in nodes_iterable:
            node = data["ast_node"]
            if node.start_line <= line_num <= node.end_line:
                node_len = len(node.text)
                if node_len < best_node_len:
                    best_node_len = node_len
                    best_node_id = node_id
                    
        if best_node_id is None:
            # Fallback: search for node closest to line_num
            min_dist = float('inf')
            for node_id, data in nodes_iterable:
                node = data["ast_node"]
                dist = abs(node.start_line - line_num)
                if dist < min_dist:
                    min_dist = dist
                    best_node_id = node_id
                    
        return best_node_id

    def backward_slice(self, start_line: int) -> Set[int]:
        """Calculates backward program slice starting from the sink line node."""
        target_id = self.find_node_by_line(start_line)
        if target_id is None:
            logger.warning(f"No AST node found for sink line {start_line}")
            return set()

        sliced_node_ids = {target_id}
        
        if HAS_NETWORKX:
            reversed_g = self.graph.reverse(copy=False)
            try:
                sliced_node_ids = set(nx.dfs_postorder_nodes(reversed_g, source=target_id))
            except Exception:
                pass
        else:
            queue = [target_id]
            while queue:
                curr = queue.pop(0)
                for u, v, _ in self.edges:
                    if v == curr and u not in sliced_node_ids:
                        sliced_node_ids.add(u)
                        queue.append(u)
                        
        return sliced_node_ids

def extract_variables(text: str) -> Tuple[Set[str], Set[str]]:
    """Extracts variable definitions (LHS/modified) and uses (RHS/read) from line text."""
    defs = set()
    uses = set()
    clean_text = re.sub(r'//.*', '', text)
    
    call_match = re.match(r'(\w+)\s*\((.*)\)', clean_text)
    if call_match:
        func_name = call_match.group(1)
        args = [a.strip() for a in call_match.group(2).split(',') if a.strip()]
        if func_name in ["strcpy", "memcpy", "strncpy", "memset", "strcat", "sprintf"]:
            if args:
                dest = re.search(r'\b[a-zA-Z_]\w*\b', args[0])
                if dest:
                    defs.add(dest.group(0))
                for arg in args[1:]:
                    for word in re.findall(r'\b[a-zA-Z_]\w*\b', arg):
                        uses.add(word)
            return defs, uses

    if '=' in clean_text and '==' not in clean_text:
        lhs, rhs = clean_text.split('=', 1)
        lhs_words = re.findall(r'\b[a-zA-Z_]\w*\b', lhs)
        if lhs_words:
            defs.add(lhs_words[-1])
        for word in re.findall(r'\b[a-zA-Z_]\w*\b', rhs):
            uses.add(word)
        arr_match = re.search(r'\b(\w+)\s*\[', lhs)
        if arr_match:
            defs.add(arr_match.group(1))
        return defs, uses
        
    words = re.findall(r'\b[a-zA-Z_]\w*\b', clean_text)
    if words:
        c_types = {"int", "char", "float", "double", "void", "long", "short", "unsigned", "size_t"}
        if words[0] in c_types and len(words) > 1:
            defs.add(words[1])
        else:
            for word in words:
                uses.add(word)
                
    return defs, uses

def build_pdg(root: ASTNode) -> ProgramDependenceGraph:
    """Builds PDG from root AST node."""
    pdg = ProgramDependenceGraph()
    statements = []
    
    def collect_statements(node: ASTNode):
        is_stmt = node.type_name in [
            "declaration", "assignment_expression", "call_expression", 
            "expression_statement", "return_statement", "if_statement", 
            "for_statement", "while_statement", "parameter_declaration", "statement"
        ] or not node.children
        
        if is_stmt and node.text.strip():
            statements.append(node)
            pdg.add_node(node)
            
        for child in node.children:
            collect_statements(child)
            
    collect_statements(root)
    
    # Add data dependencies
    for i, s_use in enumerate(statements):
        _, uses = extract_variables(s_use.text)
        if not uses:
            continue
        for var in uses:
            for s_def in reversed(statements[:i]):
                defs, _ = extract_variables(s_def.text)
                if var in defs:
                    pdg.add_edge(s_def.node_id, s_use.node_id, "data")
                    break
                    
    # Add control dependencies
    for s_child in statements:
        for s_parent in statements:
            if s_parent.node_id == s_child.node_id:
                continue
            if s_parent.type_name in ["if_statement", "for_statement", "while_statement", "function_definition"]:
                if s_parent.start_line <= s_child.start_line <= s_parent.end_line:
                    pdg.add_edge(s_parent.node_id, s_child.node_id, "control")

    return pdg

def pdg_backward_slice(file_path: str, sink_line: int) -> Dict[str, Any]:
    """Performs backward program slicing on target source file."""
    if not os.path.exists(file_path):
        return {"success": False, "slice_lines": [], "slice_code": "", "error": f"File not found: {file_path}"}
        
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            code = f.read()
    except Exception as e:
        return {"success": False, "slice_lines": [], "slice_code": "", "error": f"Read error: {e}"}

    try:
        ast_root = parse_code(code, file_path=file_path)
        pdg = build_pdg(ast_root)
        sliced_ids = pdg.backward_slice(sink_line)
    except Exception as e:
        return {"success": False, "slice_lines": [], "slice_code": "", "error": f"PDG slicing error: {e}"}

    slice_lines_set = set()
    for node_id in sliced_ids:
        node = pdg.get_node_by_id(node_id)
        for line in range(node.start_line, node.end_line + 1):
            slice_lines_set.add(line)
            
    slice_lines_set.add(sink_line)
    sorted_lines = sorted(list(slice_lines_set))
    code_lines = code.splitlines()
    
    formatted_slice = []
    for line_num in sorted_lines:
        if 1 <= line_num <= len(code_lines):
            formatted_slice.append(f"{line_num:4d} | {code_lines[line_num - 1]}")
            
    return {
        "success": True,
        "slice_lines": sorted_lines,
        "slice_code": "\n".join(formatted_slice),
        "error": None
    }
