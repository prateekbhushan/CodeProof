import os
import shutil
import sys
import tempfile
from typing import Optional

import click
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from engine import discover_source_files, run_apr_engine, run_directory_apr_engine

_C_STANDARDS = ("c89", "c99", "c11", "c17", "c23")
_PY_VERSIONS = ("3.11", "3.12", "3.13", "3.14", "3.15")


def _read_prompt_line(prompt_text: str) -> str:
    click.echo(prompt_text, nl=False)
    try:
        return sys.stdin.readline().strip()
    except (EOFError, KeyboardInterrupt):
        return ""


def _detect_default_language(target_path: str) -> str:
    if os.path.isfile(target_path):
        ext = os.path.splitext(target_path)[1].lower()
        if ext == ".py":
            return "python"
        return "c"
    c_files = discover_source_files(target_path, lang="c")
    py_files = discover_source_files(target_path, lang="python")
    if py_files and not c_files:
        return "python"
    return "c"


def _default_py_version() -> str:
    curr = f"{sys.version_info[0]}.{sys.version_info[1]}"
    return curr if curr in _PY_VERSIONS else "3.12"


def run_fix_wizard(
    target_path: str,
    console: Optional[Console] = None,
    skip_dynamic: bool = True,
    compile_check: bool = True,
) -> int:
    """
    Interactive `codeproof fix <path>` wizard supporting single files (.c/.py) and directories.
    Always stages outputs non-destructively in a temp directory cleaned up in `finally`.
    """
    con = console or Console()
    if not os.path.exists(target_path):
        con.print(Panel(f"Target path does not exist: {target_path}", title="[Invalid Input]", border_style="red"))
        return 1

    abs_target = os.path.abspath(target_path)
    is_dir = os.path.isdir(abs_target)
    default_lang = _detect_default_language(abs_target)
    default_lang_label = "Python" if default_lang == "python" else "C"

    # 1. Language prompt
    lang_resp = _read_prompt_line(f"Language [C/Python] (default: {default_lang_label}): ").lower()
    if not lang_resp:
        chosen_lang = default_lang
    elif lang_resp in ("py", "python"):
        chosen_lang = "python"
    elif lang_resp == "c":
        chosen_lang = "c"
    else:
        con.print(Panel(f"Unsupported language selection: {lang_resp}", title="[Cancelled]", border_style="yellow"))
        return 1

    # 2. Standard / version prompt
    if chosen_lang == "c":
        ver_default = "c17"
        ver_resp = _read_prompt_line(f"C standard ({'/'.join(_C_STANDARDS)}) [default: {ver_default}]: ").lower()
        chosen_ver = ver_resp if ver_resp in _C_STANDARDS else ver_default
        extra_flags = [f"-std={chosen_ver}"]
        target_py_version = None
    else:
        ver_default = _default_py_version()
        ver_resp = _read_prompt_line(f"Python version ({'/'.join(_PY_VERSIONS)}) [default: {ver_default}]: ")
        chosen_ver = ver_resp if ver_resp in _PY_VERSIONS else ver_default
        extra_flags = None
        target_py_version = chosen_ver

    # 3. Confirmation summary
    summary_table = Table(title="CodeProof Fix Wizard Summary", border_style="cyan", header_style="bold magenta")
    summary_table.add_column("Setting", style="cyan")
    summary_table.add_column("Value", style="bold yellow")
    summary_table.add_row("Target Path", abs_target)
    summary_table.add_row("Mode", "Directory" if is_dir else "Single File")
    summary_table.add_row("Language", "Python" if chosen_lang == "python" else "C")
    summary_table.add_row("Standard / Version", chosen_ver)
    summary_table.add_row("Staging", "Non-destructive temporary directory")
    con.print(summary_table)

    confirm_resp = _read_prompt_line("Proceed with scan and staged repair? [confirm/y/N]: ").lower()
    if confirm_resp not in ("confirm", "y", "yes"):
        con.print("[yellow]Cancelled. No files were modified.[/yellow]")
        return 0

    # 4. Run staged repair non-destructively
    tmp_root = tempfile.mkdtemp(prefix="codeproof_wizard_")
    try:
        if is_dir:
            staged_out = os.path.join(tmp_root, "repaired")
            results = run_directory_apr_engine(
                dir_path=abs_target,
                out_dir=staged_out,
                skip_dynamic=skip_dynamic,
                compile_check=compile_check and chosen_lang == "c",
                lang=chosen_lang,
                extra_flags=extra_flags,
                target_py_version=target_py_version,
            )
            con.print(Panel(
                f"Staged Scan Complete: {results.get('files_scanned', 0)} file(s), "
                f"{results.get('verified_count', 0)}/{results.get('total_detected', 0)} sink(s) verified, "
                f"{results.get('skipped_count', 0)} skipped.",
                title="[Wizard Results]",
                border_style="green" if results.get("success") else "yellow",
            ))
            repaired_files = [
                f for f in (results.get("files") or [])
                if f.get("fixed_output_path") and os.path.isfile(f["fixed_output_path"])
            ]
            if not repaired_files:
                con.print("[yellow]No verified patches staged; nothing to apply.[/yellow]")
                return 0
        else:
            staged_diff = os.path.join(tmp_root, "patch.diff")
            staged_fixed = os.path.join(tmp_root, os.path.basename(abs_target))
            results = run_apr_engine(
                file_path=abs_target,
                sink_line=None,
                output_path=staged_diff,
                skip_dynamic=skip_dynamic,
                save_fixed=True,
                fixed_output_path=staged_fixed,
                lang=chosen_lang,
                compile_check=compile_check and chosen_lang == "c",
                extra_flags=extra_flags,
                target_py_version=target_py_version,
            )
            res_table = Table(title="Wizard Repair Summary", border_style="cyan", header_style="bold magenta")
            res_table.add_column("Metric", style="cyan")
            res_table.add_column("Value", style="bold yellow", justify="right")
            res_table.add_row("Detected", str(results.get("total_detected", 0)))
            res_table.add_row("Verified", str(results.get("verified_count", 0)))
            res_table.add_row("Skipped", str(results.get("skipped_count", 0)))
            if results.get("compile_status") is not None:
                res_table.add_row("Compile Gate", str(results["compile_status"]))
            con.print(res_table)

            diff_text = (results.get("diff") or "").strip()
            if diff_text and len(diff_text.splitlines()) <= 120:
                con.print(Panel(Syntax(diff_text, "diff", theme="monokai", line_numbers=True), title="Diff Preview", border_style="gold1"))

            if not results.get("verified_count", 0) or not diff_text:
                con.print("[yellow]No verified patches staged; nothing to apply.[/yellow]")
                return 0 if results.get("success") else 1

        # 5. Post-run action menu
        con.print("\n[bold]Choose an action:[/bold]")
        con.print("  [1] Apply in place")
        con.print("  [2] Save repaired copy")
        con.print("  [3] Discard (default)")
        choice = _read_prompt_line("Selection [1/2/3]: ")

        if choice == "1":
            if is_dir:
                for fitem in repaired_files:
                    rel = fitem["file"]
                    dst = os.path.join(abs_target, rel)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    shutil.copy2(fitem["fixed_output_path"], dst)
                con.print(f"[bold green]Applied {len(repaired_files)} repaired file(s) in place under:[/bold green] {abs_target}")
            else:
                with open(abs_target, "w", encoding="utf-8") as fh:
                    fh.write(results["patched_code"])
                con.print(f"[bold green]Applied verified repairs in place:[/bold green] {abs_target}")
            return 0

        if choice == "2":
            dest_input = _read_prompt_line("Output path for repaired copy: ")
            if not dest_input:
                con.print("[yellow]No output path provided. Discarded staged changes.[/yellow]")
                return 0
            dest_abs = os.path.abspath(dest_input)
            if is_dir:
                for fitem in repaired_files:
                    rel = fitem["file"]
                    dst = os.path.join(dest_abs, rel)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    shutil.copy2(fitem["fixed_output_path"], dst)
                con.print(f"[bold green]Saved {len(repaired_files)} repaired file(s) to:[/bold green] {dest_abs}")
            else:
                parent = os.path.dirname(dest_abs)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                with open(dest_abs, "w", encoding="utf-8") as fh:
                    fh.write(results["patched_code"])
                con.print(f"[bold green]Saved repaired copy to:[/bold green] {dest_abs}")
            return 0

        con.print("[yellow]Discarded staged changes. Original files remain untouched.[/yellow]")
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)
