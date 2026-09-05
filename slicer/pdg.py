import re
import logging
from typing import List, Dict, Set, Tuple
from .parser import ASTNode

logger = logging.getLogger("CodeProof.Slicer.PDG")

HAS_NETWORKX = False
try:
    import networkx as nx
    HAS_NETWORKX = True
except ImportError:
    logger.warning("networkx is not installed. PDG will run in fallback graph mode.")

class ProgramDependenceGraph:
    """Represents the Program Dependence Graph (PDG) containing both Data and Control dependencies."""
    def __init__(self):
        if HAS_NETWORKX:
            self.graph = nx.DiGraph()
        else:
            self.nodes = {}
            self.edges = []  # list of tuples (from, to, type)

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

    def find_node_by_line(self, line_num: int) -> int:
        """Finds the statement-level node ID that contains or matches the line number."""
        best_node_id = None
        best_node_len = float('inf')
        
        nodes_iterable = self.graph.nodes(data=True) if HAS_NETWORKX else [(nid, ndata) for nid, ndata in self.nodes.items()]
        
        for node_id, data in nodes_iterable:
            node = data["ast_node"]
            # We want statement/expression nodes of interest
            if node.type_name in ["declaration", "assignment_expression", "call_expression", "statement", "expression_statement", "return_statement"]:
                if node.start_line <= line_num <= node.end_line:
                    node_len = len(node.text)
                    if node_len < best_node_len:
                        best_node_len = node_len
                        best_node_id = node_id
                        
        if best_node_id is None:
            # Fallback to any node matching the line
            for node_id, data in nodes_iterable:
                node = data["ast_node"]
                if node.start_line <= line_num <= node.end_line:
                    return node_id
        return best_node_id

    def backward_slice(self, start_line: int) -> Set[int]:
        """Calculates backward slice starting from the node corresponding to start_line."""
        target_id = self.find_node_by_line(start_line)
        if target_id is None:
            logger.warning(f"No AST node found for sink line {start_line}")
            return set()

        sliced_node_ids = {target_id}
        
        if HAS_NETWORKX:
            # Slicing is finding all nodes that can reach target_id in the reversed graph
            # (i.e. nodes that target_id depends on)
            reversed_g = self.graph.reverse(copy=False)
            try:
                sliced_node_ids = set(nx.dfs_postorder_nodes(reversed_g, source=target_id))
            except KeyError:
                pass
        else:
            # Fallback BFS/DFS slice on list of edges
            queue = [target_id]
            while queue:
                curr = queue.pop(0)
                for u, v, _ in self.edges:
                    # If v is dependent on u, then u is a dependency of v.
                    # In backward slicing, if we are at v (curr), we want to traverse backward to u.
                    if v == curr and u not in sliced_node_ids:
                        sliced_node_ids.add(u)
                        queue.append(u)
                        
        return sliced_node_ids

def build_pdg(root: ASTNode) -> ProgramDependenceGraph:
    """Builds a PDG from the AST root node."""
    pdg = ProgramDependenceGraph()
    
    # 1. Flatten the AST to find all statement-like nodes
    statements = []
    
    def collect_statements(node: ASTNode):
        # We target specific C statement/expression types
        is_stmt = node.type_name in [
            "declaration", "assignment_expression", "call_expression", 
            "expression_statement", "return_statement", "if_statement", 
            "for_statement", "while_statement", "parameter_declaration"
        ] or (node.type_name == "statement" and not node.children)
        
        if is_stmt:
            statements.append(node)
            pdg.add_node(node)
            
        for child in node.children:
            collect_statements(child)
            
    collect_statements(root)
    
    # Helper to extract variables defined and used in C code
    # This is a lightweight identifier extractor
    def extract_variables(text: str) -> Tuple[Set[str], Set[str]]:
        defs = set()
        uses = set()
        
        # Simple declaration/assignment parsing
        # e.g. "int x = y + z;" -> def: x, uses: y, z
        # e.g. "strcpy(buffer, str);" -> def: buffer (it gets modified), uses: str
        clean_text = re.sub(r'//.*', '', text)
        
        # Check for strcpy, memcpy, etc. (first argument is destination/def, rest are uses)
        call_match = re.match(r'(\w+)\s*\((.*)\)', clean_text)
        if call_match:
            func_name = call_match.group(1)
            args = [a.strip() for a in call_match.group(2).split(',') if a.strip()]
            if func_name in ["strcpy", "memcpy", "strncpy", "memset", "strcat"]:
                if args:
                    # First arg is modified
                    dest = re.search(r'\b[a-zA-Z_]\w*\b', args[0])
                    if dest:
                        defs.add(dest.group(0))
                    # The rest are uses
                    for arg in args[1:]:
                        for word in re.findall(r'\b[a-zA-Z_]\w*\b', arg):
                            uses.add(word)
                return defs, uses
        
        # Check standard assignments: x = y
        if '=' in clean_text and '==' not in clean_text:
            lhs, rhs = clean_text.split('=', 1)
            # Find definition on LHS (last word, to skip types like "int x")
            lhs_words = re.findall(r'\b[a-zA-Z_]\w*\b', lhs)
            if lhs_words:
                defs.add(lhs_words[-1])
            # Find uses on RHS
            for word in re.findall(r'\b[a-zA-Z_]\w*\b', rhs):
                uses.add(word)
            # Handle types/declarations on LHS that might be used
            # e.g. char buffer[10] -> def: buffer
            arr_match = re.search(r'\b(\w+)\s*\[', lhs)
            if arr_match:
                defs.add(arr_match.group(1))
            return defs, uses
            
        # Check declarations without assignments: int x; or char buffer[10];
        words = re.findall(r'\b[a-zA-Z_]\w*\b', clean_text)
        if words:
            # Typical C declarations: <type> <var_name>;
            # If the first word is a type, the second is a var
            c_types = {"int", "char", "float", "double", "void", "long", "short", "unsigned"}
            if words[0] in c_types and len(words) > 1:
                defs.add(words[1])
            else:
                # If not a declaration, treat all identifiers as uses
                for word in words:
                    uses.add(word)
                    
        return defs, uses

    # 2. Add dependencies
    # Data Dependency: If statement S2 uses variable v defined in statement S1
    for i, s_use in enumerate(statements):
        _, uses = extract_variables(s_use.text)
        if not uses:
            continue
        
        # Look backwards to find the nearest statements defining these variables
        for var in uses:
            for s_def in reversed(statements[:i]):
                defs, _ = extract_variables(s_def.text)
                if var in defs:
                    pdg.add_edge(s_def.node_id, s_use.node_id, "data")
                    break  # Nearest definition reaches
                    
    # Control Dependency: Child statements inside blocks depend on the block's control head
    # We find if a statement line is nested within another statement
    for s_child in statements:
        for s_parent in statements:
            if s_parent.node_id == s_child.node_id:
                continue
            # If parent is a control structure (if, for, while, function) and strictly spans the child
            if s_parent.type_name in ["if_statement", "for_statement", "while_statement", "function_definition"]:
                if s_parent.start_line <= s_child.start_line <= s_parent.end_line:
                    # Draw control dependency edge
                    pdg.add_edge(s_parent.node_id, s_child.node_id, "control")

    return pdg
