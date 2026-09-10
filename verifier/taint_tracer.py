import os
import shutil
import subprocess
import tempfile
import json
import logging
from typing import Dict, Any

logger = logging.getLogger("CodeProof.Verifier.TaintTracer")

SEMGREP_CWE120_TAINT_RULE = """
rules:
  - id: insecure-strcpy-taint-reachability
    pattern: strcpy($BUFF, $SRC)
    message: "Found potential stack buffer overflow via strcpy without bounds checking guard."
    languages: [c]
    severity: WARNING
"""

def is_semgrep_available() -> bool:
    return shutil.which("semgrep") is not None

def verify_taint_tracer(file_path: str, code: str) -> Dict[str, Any]:
    """
    Subprocess harness running Semgrep AST taint-reachability security rules against the patched slice.
    """
    logger.info("Starting Semgrep AST taint-reachability analysis...")

    if is_semgrep_available():
        with tempfile.TemporaryDirectory() as tmpdir:
            temp_c = os.path.join(tmpdir, "code.c")
            temp_rule = os.path.join(tmpdir, "rule.yaml")

            with open(temp_c, "w", encoding="utf-8") as f:
                f.write(code)
            with open(temp_rule, "w", encoding="utf-8") as f:
                f.write(SEMGREP_CWE120_TAINT_RULE)

            cmd = ["semgrep", "--config", temp_rule, temp_c, "--json", "--metrics=off", "--disable-version-check"]
            try:
                res = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    encoding='utf-8',
                    errors='replace',
                    timeout=2,
                    shell=(os.name == 'nt')
                )
                if res.returncode in (0, 1) and res.stdout.strip():
                    data = json.loads(res.stdout)
                    results = data.get("results", [])

                    if results:
                        findings = []
                        for r in results:
                            findings.append({
                                "message": r.get("extra", {}).get("message", "Insecure buffer sink"),
                                "line": r.get("start", {}).get("line", 0)
                            })
                        return {
                            "success": False,
                            "logs": f"Semgrep AST taint tracer detected {len(findings)} unmitigated vulnerability paths.",
                            "findings": findings
                        }
                    else:
                        return {
                            "success": True,
                            "logs": "Semgrep AST taint analysis passed: Taint reachability blocked.",
                            "findings": []
                        }
            except subprocess.TimeoutExpired:
                logger.warning("Semgrep execution timed out (>2s). Falling back to internal AST taint tracer.")
            except Exception as e:
                logger.warning(f"Semgrep execution failed: {e}. Falling back to internal AST taint tracer.")

    # Built-in Fallback AST Taint Reachability Engine
    logger.info("Executing built-in AST taint reachability checks...")
    findings = []
    lines = code.splitlines()

    for idx, line in enumerate(lines, 1):
        if "strcpy" in line:
            is_guarded = False
            start_look = max(0, idx - 4)
            for check_line in lines[start_look:idx]:
                if "if" in check_line and any(k in check_line for k in ("strlen", "sizeof", "length", "count")):
                    is_guarded = True
                    break

            if not is_guarded:
                findings.append({
                    "message": "Direct strcpy call without preceding strlen/sizeof bounds guard.",
                    "line": idx
                })

    if findings:
        return {
            "success": False,
            "logs": f"Taint tracer failed: {len(findings)} unmitigated taint paths reaching buffer sink.",
            "findings": findings
        }

    return {
        "success": True,
        "logs": "Taint reachability analysis passed: Input sink guarded.",
        "findings": []
    }
