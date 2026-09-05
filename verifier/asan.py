from .c_sanitizer import verify_c_sanitizer

def verify_asan(file_path: str, code: str):
    return verify_c_sanitizer(file_path, code)
