import argparse
import os
import sys
import time
from typing import List, Optional

# Ensure repository root is importable when invoked as `python benchmarks/run_external_c_check.py`
_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from rich.console import Console
from rich.table import Table

from engine import run_directory_apr_engine, write_json_audit_report


def run_external_c_check(
    target_dir: str,
    include_dirs: Optional[List[str]] = None,
    out_dir: Optional[str] = None,
    json_path: Optional[str] = None,
    skip_dynamic: bool = True,
) -> int:
    """Runs non-destructive CodeProof batch scan + real compiler gate on an external C directory."""
    console = Console()
    if not os.path.isdir(target_dir):
        console.print(f"[bold red]Error:[/bold red] Target directory does not exist: {target_dir}")
        return 1

    eff_include_dirs = list(include_dirs or [])
    start_ts = time.perf_counter()
    results = run_directory_apr_engine(
        dir_path=target_dir,
        out_dir=out_dir,
        skip_dynamic=skip_dynamic,
        include_dirs=eff_include_dirs,
        compile_check=True,
    )
    elapsed_s = time.perf_counter() - start_ts

    if results.get("error") and "files" not in results:
        console.print(f"[bold red]Error:[/bold red] {results['error']}")
        return 1

    if json_path:
        write_json_audit_report(json_path, target_dir, results)

    files = results.get("files") or []
    files_scanned = int(results.get("files_scanned", len(files)))
    total_detected = int(results.get("total_detected", 0))
    repaired_count = int(results.get("verified_count", 0))
    skipped_count = int(results.get("skipped_count", 0))
    cc_passed = int(results.get("compile_passed_count", 0))
    cc_failed = int(results.get("compile_failed_count", 0))
    cc_unavail = int(results.get("compile_unavailable_count", 0))
    syntax_valid_count = sum(1 for f in files if f.get("syntax_valid", False))

    table = Table(
        title="CodeProof External C Validation Summary",
        border_style="cyan",
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="bold yellow", justify="right")

    table.add_row("Target Directory", os.path.abspath(target_dir))
    table.add_row("Output Directory", os.path.abspath(results["out_dir"]))
    table.add_row("Files Scanned", str(files_scanned))
    table.add_row("Sinks Detected", str(total_detected))
    table.add_row("Repaired (VERIFIED)", str(repaired_count))
    table.add_row("Skipped", str(skipped_count))
    table.add_row("COMPILE_PASSED", str(cc_passed))
    table.add_row("COMPILE_FAILED", str(cc_failed))
    table.add_row("UNAVAILABLE", str(cc_unavail))
    table.add_row("Syntax Valid Count", f"{syntax_valid_count}/{files_scanned}")
    table.add_row("Total Elapsed Time", f"{elapsed_s:.2f}s")

    console.print(table)
    if json_path:
        console.print(f"[bold green]JSON Report Written To:[/bold green] [yellow]{os.path.abspath(json_path)}[/yellow]")

    return 0 if cc_failed == 0 else 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run non-destructive CodeProof validation with --compile-check on an external C directory.",
    )
    parser.add_argument(
        "--dir",
        required=True,
        dest="target_dir",
        help="Path to the external C source directory (e.g. open-source repo or Juliet subset).",
    )
    parser.add_argument(
        "-I", "--include-dir",
        action="append",
        default=[],
        dest="include_dirs",
        help="Additional local header search directory (repeatable).",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Output directory for repaired .c files (preserves relative paths).",
    )
    parser.add_argument(
        "--json",
        default=None,
        dest="json_path",
        help="Path to export machine-readable JSON audit report (schema v1.1.0).",
    )
    parser.add_argument(
        "--dynamic",
        action="store_true",
        default=False,
        help="Enable dynamic ASan/UBSan execution (disabled by default for untrusted external code).",
    )
    args = parser.parse_args(argv)
    return run_external_c_check(
        target_dir=args.target_dir,
        include_dirs=args.include_dirs,
        out_dir=args.out_dir,
        json_path=args.json_path,
        skip_dynamic=not args.dynamic,
    )


if __name__ == "__main__":
    raise SystemExit(main())
