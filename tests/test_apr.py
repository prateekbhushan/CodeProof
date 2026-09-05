import os
import pytest
from slicer.parser import parse_code
from slicer.pdg import build_pdg
from slicer.slicer import backward_slice
from verifier.z3_prover import verify_symbolic
from verifier.asan import verify_asan
from verifier.semgrep import verify_semgrep
from engine import run_apr_engine

SAMPLE_CODE = """#include <stdio.h>
#include <string.h>

void vuln_func(char *str) {
    char buffer[10];
    strcpy(buffer, str); 
    printf("Buffer: %s\\n", buffer);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        vuln_func(argv[1]);
    }
    return 0;
}
"""

@pytest.fixture
def temp_c_file(tmp_path):
    c_file = tmp_path / "sample.c"
    c_file.write_text(SAMPLE_CODE, encoding="utf-8")
    return str(c_file)

def test_ast_parser():
    ast_root = parse_code(SAMPLE_CODE)
    assert ast_root is not None
    assert ast_root.type_name == "translation_unit" or ast_root.type_name == "statement"
    # Fallback or TS should extract some child nodes
    assert len(ast_root.children) > 0

def test_pdg_builder():
    ast_root = parse_code(SAMPLE_CODE)
    pdg = build_pdg(ast_root)
    assert pdg is not None
    
    # We should be able to find nodes by line
    node_id = pdg.find_node_by_line(6)  # strcpy line
    assert node_id is not None
    node = pdg.get_node_by_id(node_id)
    assert "strcpy" in node.text

def test_slicing(temp_c_file):
    slice_res = backward_slice(temp_c_file, 6)
    assert slice_res["success"] is True
    # The slice must contain the target line 6 itself
    assert 6 in slice_res["slice_lines"]
    assert "strcpy" in slice_res["slice_code"]

def test_z3_prover():
    # Vulnerable code has no checks, Z3 verification should fail
    vuln_code = SAMPLE_CODE
    z3_res_vuln = verify_symbolic("sample.c", vuln_code)
    assert z3_res_vuln["success"] is False
    
    # Secure code has correct check (< 10), Z3 should prove success
    secure_code = """
    void secure_func(char *str) {
        char buffer[10];
        if (strlen(str) < 10) {
            strcpy(buffer, str);
        }
    }
    """
    z3_res_secure = verify_symbolic("sample.c", secure_code)
    assert z3_res_secure["success"] is True

def test_asan_verifier():
    # Original should fail
    asan_res_vuln = verify_asan("sample.c", SAMPLE_CODE)
    assert asan_res_vuln["success"] is False
    
    # Safe checks should pass ASan
    secure_code = """
    void secure_func(char *str) {
        char buffer[10];
        if (strlen(str) < 10) {
            strcpy(buffer, str);
        }
    }
    """
    asan_res_secure = verify_asan("sample.c", secure_code)
    assert asan_res_secure["success"] is True

def test_semgrep_verifier():
    # Without check, semgrep analyzer should fail
    sem_res_vuln = verify_semgrep("sample.c", SAMPLE_CODE)
    assert sem_res_vuln["success"] is False
    
    # With bounds check check, it should pass
    secure_code = """
    void secure_func(char *str) {
        char buffer[10];
        if (strlen(str) < 10) {
            strcpy(buffer, str);
        }
    }
    """
    sem_res_secure = verify_semgrep("sample.c", secure_code)
    assert sem_res_secure["success"] is True

def test_engine_workflow(temp_c_file, tmp_path):
    output_patched = tmp_path / "patched.c"
    res = run_apr_engine(
        file_path=temp_c_file,
        sink_line=6,
        cwe="CWE-120",
        output_path=str(output_patched)
    )
    
    assert res["success"] is True
    assert os.path.exists(output_patched)
    
    # Patched code must contain safety checking guard
    with open(output_patched, "r", encoding="utf-8") as f:
        patched_code = f.read()
    assert "strlen" in patched_code
    assert "strcpy" in patched_code
