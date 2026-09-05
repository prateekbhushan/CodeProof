from .smt_prover import verify_smt_prover

def verify_symbolic(file_path: str, code: str):
    return verify_smt_prover(file_path, code)
