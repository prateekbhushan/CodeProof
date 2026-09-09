import os
import logging
import difflib
from typing import Dict, Any, Optional

from slicer.pdg_slicer import pdg_backward_slice
from generator.prompt_builder import build_patch_prompt
from generator.constrained_gen import generate_constrained_patch
from verifier.c_sanitizer import verify_c_sanitizer
from verifier.taint_tracer import verify_taint_tracer
from verifier.smt_prover import verify_smt_prover

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("CodeProof.Engine")

def apply_patch(original_code: str, patch_code: str, sink_line: int) -> str:
    """
    Applies the patch code by replacing the statement at sink_line.
    Cleans up markdown syntax if produced by LLM.
    """
    clean_patch = patch_code.strip()
    if clean_patch.startswith("```"):
        lines = clean_patch.splitlines()
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        clean_patch = "\n".join(lines).strip()
        
    lines = original_code.splitlines()
    
    # 1-indexed to 0-indexed adjustment
    if 0 <= sink_line - 1 < len(lines):
        orig_line = lines[sink_line - 1]
        indent = len(orig_line) - len(orig_line.lstrip())
        indented_patch = []
        for p_line in clean_patch.splitlines():
            indented_patch.append(" " * indent + p_line)
        lines[sink_line - 1] = "\n".join(indented_patch)
        
    return "\n".join(lines)

def generate_git_diff(original_code: str, patched_code: str, file_path: str) -> str:
    """Generates a clean unified Git diff string between original and patched code."""
    file_name = os.path.basename(file_path)
    orig_lines = original_code.splitlines(keepends=True)
    patch_lines = patched_code.splitlines(keepends=True)
    
    diff = difflib.unified_diff(
        orig_lines,
        patch_lines,
        fromfile=f"a/{file_name}",
        tofile=f"b/{file_name}",
        n=3
    )
    return "".join(diff)

def run_apr_engine(
    file_path: str,
    sink_line: int,
    cwe: str,
    output_path: str = "patch.diff",
    max_retries: int = 2,
    skip_dynamic: bool = False,
    mock: bool = False
) -> Dict[str, Any]:
    """
    Closed-loop 4-stage neuro-symbolic APR orchestrator:
      Stage 1: Backward PDG Slicing
      Stage 2: Constrained Neural Patch Generation
      Stage 3: Multi-Tier Verification (ASan/UBSan, Semgrep Taint Tracer, Z3 SMT Prover)
      Stage 4: Decision & Self-Repair Feedback Loop (max 2 retries)
    """
    use_skip_dynamic = skip_dynamic or mock
    logger.info(f"Initiating CodeProof Orchestrator for file: {file_path} (Sink line: {sink_line}, CWE: {cwe}, skip_dynamic={use_skip_dynamic})")
    
    if not os.path.exists(file_path):
        return {"success": False, "error": f"Target file does not exist: {file_path}"}

    # Load original code
    with open(file_path, "r", encoding="utf-8") as f:
        original_code = f.read()

    # Stage 1: Static Analysis & PDG Slicing
    logger.info("Stage 1: Computing backward PDG slice...")
    slice_res = pdg_backward_slice(file_path, sink_line)
    if not slice_res["success"]:
        return {"success": False, "error": f"Slicing failed: {slice_res['error']}"}
        
    slice_code = slice_res["slice_code"]
    logger.info(f"Program slice generated successfully ({len(slice_res['slice_lines'])} lines isolated).")

    diagnostics = None
    
    # Self-Repair Loop (Stage 4)
    for attempt in range(1, max_retries + 2):
        logger.info(f"--- Stage 2 & 3: Repair Iteration {attempt} of {max_retries + 1} ---")
        
        # Stage 2: Prompt Builder & Constrained Patch Generation
        prompt = build_patch_prompt(
            file_path=file_path,
            code=original_code,
            slice_code=slice_code,
            cwe=cwe,
            sink_line=sink_line,
            diagnostics=diagnostics
        )
        
        patch_candidate = generate_constrained_patch(prompt, file_path, cwe)
        logger.info(f"Patch candidate generated:\n{patch_candidate}")
        
        patched_code = apply_patch(original_code, patch_candidate, sink_line)
        
        # Stage 3: Multi-Tier Verification Harness
        logger.info("Running dynamic verifier (Clang AddressSanitizer & UBSan)...")
        sanitizer_res = verify_c_sanitizer(file_path, patched_code, skip_dynamic=use_skip_dynamic)
        
        logger.info("Running static verifier (Semgrep AST Taint Reachability)...")
        taint_res = verify_taint_tracer(file_path, patched_code)
        
        logger.info("Running symbolic verifier (Microsoft Z3 SMT Theorem Prover)...")
        smt_res = verify_smt_prover(file_path, patched_code)
        
        passed_all = sanitizer_res["success"] and taint_res["success"] and smt_res["success"]
        
        if passed_all:
            logger.info("VERIFICATION SUCCESS! Candidate passed dynamic, static, and symbolic verification.")
            diff_content = generate_git_diff(original_code, patched_code, file_path)
            
            try:
                out_dir = os.path.dirname(os.path.abspath(output_path))
                if out_dir:
                    os.makedirs(out_dir, exist_ok=True)
                with open(output_path, "w", encoding="utf-8") as f:
                    f.write(diff_content if diff_content else patched_code)
                logger.info(f"Verified patch diff written to {output_path}")
                return {
                    "success": True,
                    "output_path": output_path,
                    "patch": patch_candidate,
                    "patched_code": patched_code,
                    "diff": diff_content,
                    "attempts": attempt,
                    "verification": {
                        "sanitizer": sanitizer_res,
                        "taint_tracer": taint_res,
                        "smt_prover": smt_res
                    }
                }
            except Exception as e:
                return {"success": False, "error": f"Failed writing output diff file: {e}"}
        
        # Diagnostic Feedback Formulation for Self-Repair Loop
        failure_reasons = []
        if not sanitizer_res["success"]:
            failure_reasons.append(f"[Dynamic ASan/UBSan Error]:\n{sanitizer_res['logs']}")
        if not taint_res["success"]:
            failure_reasons.append(f"[Semgrep Taint Tracer Error]:\n{taint_res['logs']}")
        if not smt_res["success"]:
            failure_reasons.append(f"[Z3 SMT Invariant Proof Error]:\n{smt_res['logs']}\nCounterexample: {smt_res.get('counterexample')}")
            
        diagnostics = "\n\n".join(failure_reasons)
        logger.warning(f"Attempt {attempt} verification failed. Retrying with feedback diagnostics...")

    return {
        "success": False,
        "error": f"Failed to pass all verifications after {max_retries + 1} iterations.",
        "diagnostics": diagnostics
    }
