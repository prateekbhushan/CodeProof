from .taint_tracer import verify_taint_tracer

def verify_semgrep(file_path: str, code: str):
    return verify_taint_tracer(file_path, code)
