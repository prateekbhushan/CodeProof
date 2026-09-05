from .constrained_gen import generate_constrained_patch

def patch_generator(prompt: str, file_path: str, cwe: str) -> str:
    return generate_constrained_patch(prompt, file_path, cwe)
