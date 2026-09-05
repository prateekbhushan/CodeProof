import os
from typing import Optional

def build_patch_prompt(
    file_path: str,
    code: str,
    slice_code: str,
    cwe: str,
    sink_line: int,
    diagnostics: Optional[str] = None
) -> str:
    """
    Constructs a structured instruction prompt for the LLM vulnerability patch generator.
    """
    file_name = os.path.basename(file_path)
    
    prompt = f"""You are CodeProof, an advanced neuro-symbolic automated program repair agent.
Your task is to fix the security vulnerability in '{file_name}'.

================ VULNERABILITY CONTEXT ================
CWE Identifier:           {cwe}
Vulnerable Sink Line:      {sink_line}

================ BACKWARD PROGRAM SLICE ================
The following statements directly influence the sink line:
```c
{slice_code}
```

================ FULL SOURCE CODE ================
```c
{code}
```
"""

    if diagnostics:
        prompt += f"""
================ PREVIOUS ATTEMPT DIAGNOSTICS ================
The previous patch candidate failed verification with the following trace:
```text
{diagnostics}
```
Use this verification feedback to refine your fix and fix the boundary checks.
"""

    prompt += """
================ REPAIR INSTRUCTIONS ================
1. Analyze the backward slice to identify missing bounds, length guards, or sanitizations.
2. Produce only the safe replacement statement or block for the sink line.
3. Ensure the patch incorporates length checks (e.g., using strlen, sizeof, or boundary guards) before performing buffer copies.
4. Output your patch inside a markdown block tagged ```c.
"""
    return prompt
