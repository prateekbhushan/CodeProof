import sys
import os
import shutil
import subprocess
import tempfile
from typing import Optional, Tuple

# Ensure UTF-8 output encoding on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.syntax import Syntax
from rich.text import Text

from adapters import get_adapter
from cli.wizard import run_fix_wizard
from engine import (
    run_apr_engine,
    run_directory_apr_engine,
    write_json_audit_report,
    write_markdown_audit_report,
)

console = Console(force_terminal=True, color_system="truecolor")


def _open_editor_diff_preview(
    file_path: str,
    patched_code: str,
    fixed_output_path: Optional[str] = None,
) -> bool:
    """Opens a side-by-side VS Code diff (`code --diff`) if `code` is on PATH."""
    code_bin = shutil.which("code")
    if not code_bin:
        console.print("[yellow]VS Code CLI ('code') not found on PATH; skipping editor diff preview.[/yellow]")
        return False

    target_abs = os.path.abspath(file_path)
    if fixed_output_path and os.path.isfile(fixed_output_path):
        preview_abs = os.path.abspath(fixed_output_path)
    else:
        ext = os.path.splitext(file_path)[1] or ".c"
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=ext,
            prefix="codeproof_preview_",
            delete=False,
            encoding="utf-8",
        ) as tmp:
            tmp.write(patched_code)
            preview_abs = tmp.name

    try:
        subprocess.run(
            [code_bin, "--diff", target_abs, preview_abs],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        console.print(f"[cyan]Opened side-by-side diff in VS Code:[/cyan] {target_abs} <-> {preview_abs}")
        return True
    except Exception as e:
        console.print(f"[yellow]Could not launch VS Code diff preview: {e}[/yellow]")
        return False


def _confirm_and_apply_overwrite(
    file_path: str,
    patched_code: str,
    auto_approve: bool = False,
    preview_diff: bool = False,
    fixed_output_path: Optional[str] = None,
) -> bool:
    """Prompts for explicit user permission (unless auto_approve is set) before overwriting file_path."""
    if not patched_code:
        return False

    if preview_diff:
        _open_editor_diff_preview(file_path, patched_code, fixed_output_path=fixed_output_path)

    target_abs = os.path.abspath(file_path)
    if auto_approve:
        approved = True
    else:
        click.echo(f"Overwrite original file {target_abs} with verified repairs? [y/N]: ", nl=False)
        try:
            response = sys.stdin.readline().strip().lower()
        except (EOFError, KeyboardInterrupt):
            response = ""
        approved = response in ("y", "yes")

    if approved:
        try:
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(patched_code)
        except OSError as e:
            console.print(Panel(
                f"Failed to overwrite original file {target_abs}: {e}",
                title="[Write Error]",
                border_style="red",
            ))
            sys.exit(1)
        console.print(f"[bold green]Original source file updated:[/bold green] [yellow]{target_abs}[/yellow]")
        return True

    console.print(f"[yellow]Skipped overwriting original file:[/yellow] {target_abs}")
    return False


class _CodeProofGroup(click.Group):
    """Allows `codeproof fix <path>` alongside legacy flag-only `codeproof -f/--dir ...` invocations."""

    def parse_args(self, ctx, args):
        if args and args[0] == "fix":
            return super().parse_args(ctx, args)
        return click.Command.parse_args(self, ctx, args)

    def format_usage(self, ctx, formatter):
        formatter.write_usage(ctx.command_path, "[OPTIONS] | fix <PATH>")


@click.group(name="codeproof", cls=_CodeProofGroup, invoke_without_command=True)
@click.pass_context
@click.option(
    "--file", "-f",
    required=False,
    default=None,
    type=click.Path(path_type=str),
    help="Path to the vulnerable source file (mutually exclusive with --dir)."
)
@click.option(
    "--dir", "target_dir",
    required=False,
    default=None,
    type=click.Path(path_type=str),
    help="Directory to recursively scan for source files (mutually exclusive with -f)."
)
@click.option(
    "--out-dir",
    required=False,
    default=None,
    type=click.Path(file_okay=False, path_type=str),
    help="Output directory for repaired .c files in --dir mode (preserves relative paths)."
)
@click.option(
    "--include-dir", "-I", "include_dirs",
    multiple=True,
    type=click.Path(file_okay=False, path_type=str),
    help="Additional local header search directory for quoted #include \"...\" directives (repeatable)."
)
@click.option(
    "--sink-line", "-s",
    required=False,
    default=None,
    type=int,
    help="The vulnerable sink line number (1-indexed). Omit to auto-scan and repair the full file."
)
@click.option(
    "--cwe", "-c",
    default="CWE-120",
    show_default=True,
    help="Target CWE vulnerability classification code."
)
@click.option(
    "--output", "-o",
    default="patch.diff",
    show_default=True,
    type=click.Path(writable=True),
    help="Path where the verified patch diff output will be written."
)
@click.option(
    "--save-fixed",
    is_flag=True,
    default=False,
    help="Write the fully patched C file as repaired_<filename> alongside the output diff."
)
@click.option(
    "--repaired-out",
    required=False,
    default=None,
    type=click.Path(dir_okay=False, writable=True),
    help="Explicit path for the repaired C source preview file (implies --save-fixed)."
)
@click.option(
    "--skip-dynamic",
    is_flag=True,
    default=False,
    help="Bypass dynamic execution/AddressSanitizer compilation while keeping AST slicing, candidate generation, and Z3 SMT verification active."
)
@click.option(
    "--mock",
    is_flag=True,
    default=False,
    help="Alias for --skip-dynamic to run mock/simulated dynamic verification."
)
@click.option(
    "--yes", "-y",
    is_flag=True,
    default=False,
    help="Automatically overwrite the original source file with verified repairs without prompting."
)
@click.option(
    "--no-prompt",
    is_flag=True,
    default=False,
    help="Disable interactive [y/N] overwrite prompt and leave the original file untouched (IDE/CI mode)."
)
@click.option(
    "--lang", "-l",
    required=False,
    default=None,
    help="Source language adapter: auto|c|python (default: auto-detect on -f, 'c' on --dir)."
)
@click.option(
    "--preview-diff", "--editor-diff",
    is_flag=True,
    default=False,
    help="Open a side-by-side VS Code diff (code --diff) before prompting to overwrite."
)
@click.option(
    "--report-md",
    required=False,
    default=None,
    type=click.Path(dir_okay=False, writable=True),
    help="Export a structured Markdown security & modernization audit report."
)
@click.option(
    "--json", "json_out",
    required=False,
    default=None,
    type=click.Path(dir_okay=False, writable=True),
    help="Export a machine-readable JSON audit report (schema v1.1.0)."
)
@click.option(
    "--compile-check",
    is_flag=True,
    default=False,
    help="Run real compiler syntax/warning regression gate (clang/gcc -fsyntax-only -Wall -Wextra)."
)
def main(
    ctx: click.Context,
    file: Optional[str],
    target_dir: Optional[str],
    out_dir: Optional[str],
    include_dirs: Tuple[str, ...],
    sink_line: Optional[int],
    cwe: str,
    output: str,
    save_fixed: bool,
    repaired_out: Optional[str],
    skip_dynamic: bool,
    mock: bool,
    yes: bool,
    no_prompt: bool,
    lang: Optional[str],
    preview_diff: bool,
    report_md: Optional[str],
    json_out: Optional[str],
    compile_check: bool,
):
    """
    CodeProof: End-to-end AST-guided neuro-symbolic Automated Program Repair (APR) CLI framework.
    """
    if ctx.invoked_subcommand is not None:
        return

    # Header Banner
    header_text = Text()
    header_text.append("CodeProof APR Framework\n", style="bold cyan")
    header_text.append("AST-Guided Neuro-Symbolic Vulnerability Remediation", style="dim white")
    console.print(Panel(header_text, title="[CodeProof Security Suite]", border_style="cyan"))

    eff_include_dirs = list(include_dirs) if include_dirs else []

    # Mutual exclusivity check for -f and --dir
    if file and target_dir:
        console.print(Panel(
            "Options --file (-f) and --dir are mutually exclusive. Provide exactly one.",
            title="[Invalid Input]",
            border_style="red",
        ))
        sys.exit(1)
    if not file and not target_dir:
        console.print(Panel(
            "Specify either --file (-f) <path> or --dir <directory>.",
            title="[Invalid Input]",
            border_style="red",
        ))
        sys.exit(1)

    # Batch Directory Scanning Mode (--dir)
    if target_dir is not None:
        if not os.path.exists(target_dir):
            console.print(Panel(f"Target directory does not exist: {target_dir}", title="[Invalid Input]", border_style="red"))
            sys.exit(1)
        if not os.path.isdir(target_dir):
            console.print(Panel(f"Target path is not a directory: {target_dir}", title="[Invalid Input]", border_style="red"))
            sys.exit(1)

        dir_table = Table(title="Execution Targets", border_style="blue", show_header=True, header_style="bold magenta")
        dir_table.add_column("Parameter", style="cyan")
        dir_table.add_column("Value", style="bold yellow")
        dir_table.add_row("Target Directory", os.path.abspath(target_dir))
        dir_table.add_row(
            "Output Directory",
            os.path.abspath(out_dir) if out_dir else os.path.abspath(os.path.abspath(target_dir).rstrip("\\/") + "_repaired"),
        )
        if eff_include_dirs:
            dir_table.add_row("Include Dirs (-I)", ", ".join(os.path.abspath(d) for d in eff_include_dirs))
        dir_table.add_row("Target CWE", f"Auto-Detect ({cwe}+)")
        dir_table.add_row("Skip Dynamic Verification", str(skip_dynamic or mock))
        if compile_check:
            dir_table.add_row("Compiler Syntax Gate", "Enabled (-fsyntax-only -Wall -Wextra)")
        console.print(dir_table)
        console.print()

        with console.status("[bold green]Scanning directory and running non-destructive multi-file repair...", spinner="dots"):
            try:
                dir_results = run_directory_apr_engine(
                    dir_path=target_dir,
                    out_dir=out_dir,
                    cwe=cwe,
                    skip_dynamic=skip_dynamic,
                    mock=mock,
                    include_dirs=eff_include_dirs,
                    compile_check=compile_check,
                    lang=lang,
                )
            except Exception as e:
                console.print(Panel(f"Engine crash: {e}", title="Fatal Error", border_style="red"))
                sys.exit(1)

        if dir_results.get("error") and "files" not in dir_results:
            console.print(Panel(dir_results["error"], title="[Invalid Input]", border_style="red"))
            sys.exit(1)

        files_scanned = dir_results.get("files_scanned", 0)
        files_repaired = dir_results.get("files_repaired", 0)
        total_detected = dir_results.get("total_detected", 0)
        verified_count = dir_results.get("verified_count", 0)
        skipped_count = dir_results.get("skipped_count", 0)

        border = "green" if dir_results.get("success") else "yellow"
        console.print(Panel(
            f"Directory Scan Complete: {files_scanned} file(s) scanned, {files_repaired} repaired "
            f"({verified_count}/{total_detected} sink(s) verified, {skipped_count} skipped).",
            title="[Batch Directory Scan Complete]",
            border_style=border,
        ))

        batch_table = Table(
            title="Batch Directory Repair Summary",
            border_style="cyan",
            show_header=True,
            header_style="bold magenta",
        )
        batch_table.add_column("File", style="cyan")
        batch_table.add_column("Detected", style="yellow", justify="right")
        batch_table.add_column("Repaired", style="bold green", justify="right")
        batch_table.add_column("Skipped", style="yellow", justify="right")
        batch_table.add_column("Remaining", style="magenta", justify="right")
        batch_table.add_column("Syntax Valid", style="bold")
        if compile_check:
            batch_table.add_column("Compile", style="bold")

        for fitem in dir_results.get("files", []):
            syn_ok = fitem.get("syntax_valid", True)
            syn_cell = "[bold green]PASS[/bold green]" if syn_ok else "[bold red]FAIL[/bold red]"
            row = [
                str(fitem.get("file", "")),
                str(fitem.get("total_detected", 0)),
                str(fitem.get("verified_count", 0)),
                str(fitem.get("skipped_count", 0)),
                str(fitem.get("remaining_findings", 0)),
                syn_cell,
            ]
            if compile_check:
                cc_st = str(fitem.get("compile_status") or "UNAVAILABLE")
                if cc_st == "COMPILE_PASSED":
                    row.append("[bold green]COMPILE_PASSED[/bold green]")
                elif cc_st == "COMPILE_FAILED":
                    row.append("[bold red]COMPILE_FAILED[/bold red]")
                else:
                    row.append("[bold yellow]UNAVAILABLE[/bold yellow]")
            batch_table.add_row(*row)

        if dir_results.get("files"):
            console.print(batch_table)
            console.print()

        console.print(f"[bold green]Repaired Output Directory:[/bold green] [yellow]{os.path.abspath(dir_results['out_dir'])}[/yellow]")
        if report_md:
            write_markdown_audit_report(report_md, target_dir, dir_results)
            console.print(f"[bold green]Markdown Audit Report Exported To:[/bold green] [yellow]{os.path.abspath(report_md)}[/yellow]")
        if json_out:
            write_json_audit_report(json_out, target_dir, dir_results)
            console.print(f"[bold green]JSON Audit Report Exported To:[/bold green] [yellow]{os.path.abspath(json_out)}[/yellow]")
        console.print()

        sys.exit(0 if dir_results.get("success") else 1)

    if not os.path.exists(file):
        console.print(Panel(f"Target file does not exist: {file}", title="[Invalid Input]", border_style="red"))
        sys.exit(1)
    if not os.path.isfile(file):
        console.print(Panel(f"Target path is not a regular file: {file}", title="[Invalid Input]", border_style="red"))
        sys.exit(1)

    norm_lang = None if (lang and lang.strip().lower() == "auto") else lang
    try:
        adapter = get_adapter(file, explicit_lang=norm_lang)
    except ValueError as e:
        console.print(Panel(str(e), title="[Invalid Language]", border_style="red"))
        sys.exit(1)

    is_auto_scan = sink_line is None

    # Config Table
    table = Table(title="Execution Targets", border_style="blue", show_header=True, header_style="bold magenta")
    table.add_column("Parameter", style="cyan")
    table.add_column("Value", style="bold yellow")

    table.add_row("Target File", os.path.abspath(file))
    table.add_row("Language Adapter", f"{adapter.language} (experimental)" if adapter.experimental else adapter.language)
    table.add_row("Sink Line", "Auto-Scan (Full File)" if is_auto_scan else str(sink_line))
    table.add_row("Target CWE", f"Auto-Detect ({cwe}+)" if is_auto_scan else cwe)
    table.add_row("Output Diff Path", os.path.abspath(output))
    if eff_include_dirs:
        table.add_row("Include Dirs (-I)", ", ".join(os.path.abspath(d) for d in eff_include_dirs))
    if save_fixed or repaired_out:
        fixed_preview = (
            os.path.abspath(repaired_out)
            if repaired_out
            else os.path.join(os.path.dirname(os.path.abspath(output)), f"repaired_{os.path.basename(file)}")
        )
        table.add_row("Save Repaired File", fixed_preview)
    table.add_row("Skip Dynamic Verification", str(skip_dynamic or mock))
    if compile_check:
        table.add_row("Compiler Syntax Gate", "Enabled (-fsyntax-only -Wall -Wextra)")

    console.print(table)
    console.print()

    # Pipeline Status Spinner
    spinner_msg = (
        "[bold green]Scanning full file and running 4-stage neuro-symbolic multi-sink repair..."
        if is_auto_scan
        else "[bold green]Executing 4-stage neuro-symbolic repair pipeline..."
    )
    with console.status(spinner_msg, spinner="dots"):
        try:
            results = run_apr_engine(
                file_path=file,
                sink_line=sink_line,
                cwe=cwe,
                output_path=output,
                skip_dynamic=skip_dynamic,
                mock=mock,
                save_fixed=save_fixed or bool(repaired_out),
                fixed_output_path=repaired_out,
                lang=adapter.language,
                include_dirs=eff_include_dirs,
                compile_check=compile_check,
            )
        except Exception as e:
            console.print(Panel(f"Engine crash: {e}", title="Fatal Error", border_style="red"))
            sys.exit(1)

    # Full-File Multi-Sink Output Mode
    if results.get("mode") == "multi":
        sinks = results.get("sinks", [])
        total_detected = results.get("total_detected", 0)
        verified_count = results.get("verified_count", 0)
        skipped_count = results.get("skipped_count", 0)

        if total_detected == 0:
            console.print(Panel(
                "Full-file AST scan completed: No unguarded vulnerable sinks detected.",
                title="[Scan Complete]",
                border_style="green",
            ))
        elif verified_count > 0:
            console.print(Panel(
                f"Full-File Remediation Complete: {verified_count}/{total_detected} vulnerabilities verified & patched "
                f"({skipped_count} skipped).",
                title="[Multi-Sink Repair Complete]",
                border_style="green",
            ))
        else:
            console.print(Panel(
                f"Detected {total_detected} vulnerable sink(s), but 0 passed full verification ({skipped_count} skipped).",
                title="[Repair Incomplete]",
                border_style="yellow",
            ))

        # Summary Table for all detected vulnerabilities
        summary_table = Table(
            title="Full-File Vulnerability Repair Summary",
            border_style="cyan",
            show_header=True,
            header_style="bold magenta",
        )
        summary_table.add_column("Function Name", style="cyan")
        summary_table.add_column("Original Line", style="yellow", justify="right")
        summary_table.add_column("CWE", style="magenta")
        summary_table.add_column("Repair Status", style="bold")
        summary_table.add_column("Verifier Pass/Fail Summary", style="white", min_width=16)

        for item in sinks:
            status = item.get("status", "SKIPPED")
            status_cell = f"[bold green]{status}[/bold green]" if status == "VERIFIED" else f"[bold yellow]{status}[/bold yellow]"
            summary_table.add_row(
                str(item.get("function", "<global>")),
                str(item.get("original_line", "?")),
                str(item.get("cwe", "CWE-120")),
                status_cell,
                str(item.get("verifier_summary", "")),
            )

        if sinks:
            console.print(summary_table)
            console.print()

        if results.get("compile_status") is not None:
            cc_st = results["compile_status"]
            cc_color = "green" if cc_st == "COMPILE_PASSED" else ("red" if cc_st == "COMPILE_FAILED" else "yellow")
            console.print(
                f"[bold {cc_color}]Compiler Syntax Gate:[/bold {cc_color}] [bold {cc_color}]{cc_st}[/bold {cc_color}] "
                f"(compiler={results.get('compiler') or 'none'}, "
                f"errors: {results.get('orig_errors', 0)}->{results.get('patched_errors', 0)} [new: {results.get('new_errors', 0)}], "
                f"warnings: {results.get('orig_warnings', 0)}->{results.get('patched_warnings', 0)} [new: {results.get('new_warnings', 0)}])"
            )
            if cc_st == "COMPILE_FAILED" and results.get("compile_diagnostics"):
                console.print(Panel(
                    Syntax(results["compile_diagnostics"], "text", theme="ansi_dark"),
                    title="Compiler Diagnostics",
                    border_style="red",
                ))

        console.print(f"[bold green]Consolidated Patch Diff Exported To:[/bold green] [yellow]{os.path.abspath(output)}[/yellow]")
        if results.get("fixed_output_path"):
            console.print(f"[bold green]Repaired C Source Exported To:[/bold green] [yellow]{os.path.abspath(results['fixed_output_path'])}[/yellow]")
        if report_md:
            write_markdown_audit_report(report_md, file, results)
            console.print(f"[bold green]Markdown Audit Report Exported To:[/bold green] [yellow]{os.path.abspath(report_md)}[/yellow]")
        if json_out:
            write_json_audit_report(json_out, file, results)
            console.print(f"[bold green]JSON Audit Report Exported To:[/bold green] [yellow]{os.path.abspath(json_out)}[/yellow]")
        console.print()

        diff_text = results.get("diff") or ""
        if diff_text.strip():
            console.print(Panel(
                Syntax(diff_text, "diff", theme="monokai", line_numbers=True),
                title=f"Consolidated Patch Diff ({os.path.basename(output)})",
                border_style="gold1",
            ))

        if results.get("success") and verified_count > 0 and diff_text.strip() and results.get("patched_code"):
            if no_prompt:
                console.print(f"[yellow]--no-prompt set; skipping overwrite of original file:[/yellow] {os.path.abspath(file)}")
            else:
                _confirm_and_apply_overwrite(
                    file,
                    results["patched_code"],
                    auto_approve=yes,
                    preview_diff=preview_diff,
                    fixed_output_path=results.get("fixed_output_path"),
                )

        sys.exit(0 if results.get("success") else 1)

    # Single-Sink Output Mode (exact existing behavior)
    if results.get("success"):
        console.print(Panel("Program Vulnerability Successfully Remediated & Verified!", title="[Repair Complete]", border_style="green"))

        # Summary details
        console.print(f"[bold green]Iterations Required:[/bold green] {results['attempts']}")
        console.print(f"[bold green]Verified Patch Diff Exported To:[/bold green] [yellow]{os.path.abspath(output)}[/yellow]")
        if results.get("fixed_output_path"):
            console.print(f"[bold green]Repaired C Source Exported To:[/bold green] [yellow]{os.path.abspath(results['fixed_output_path'])}[/yellow]")
        if report_md:
            write_markdown_audit_report(report_md, file, results)
            console.print(f"[bold green]Markdown Audit Report Exported To:[/bold green] [yellow]{os.path.abspath(report_md)}[/yellow]")
        if json_out:
            write_json_audit_report(json_out, file, results)
            console.print(f"[bold green]JSON Audit Report Exported To:[/bold green] [yellow]{os.path.abspath(json_out)}[/yellow]")
        console.print()

        # Syntax Highlighted Patch Diff
        diff_text = results.get("diff") or results.get("patch") or ""
        syntax_lang = "diff" if results.get("diff") else "c"

        console.print(Panel(
            Syntax(diff_text, syntax_lang, theme="monokai", line_numbers=True),
            title=f"Verified Patch Diff Output ({os.path.basename(output)})",
            border_style="gold1"
        ))

        # Verification Harness Report Table
        verif_table = Table(title="Multi-Tier Verification Summary", border_style="green", header_style="bold green")
        verif_table.add_column("Verifier Tier", style="cyan")
        verif_table.add_column("Status", style="bold green")
        verif_table.add_column("Diagnostics Summary", style="dim white")

        verif_data = results.get("verification", {})
        san_data = verif_data.get("sanitizer", {})
        is_sim_asan = bool(skip_dynamic or mock or results.get("skip_dynamic") or san_data.get("simulated"))
        asan_status = "[bold yellow]SIMULATED[/bold yellow]" if is_sim_asan else "PASSED"
        verif_table.add_row("Dynamic Sanitizer (Clang ASan/UBSan)", asan_status, san_data.get("logs", "Passed")[:60])
        verif_table.add_row("Static Taint Tracer (Semgrep AST)", "PASSED", verif_data.get("taint_tracer", {}).get("logs", "Passed")[:60])
        verif_table.add_row("Symbolic Prover (Microsoft Z3 SMT)", "PASSED", verif_data.get("smt_prover", {}).get("logs", "Passed")[:60])
        if results.get("compile_status") is not None:
            cc_st = results["compile_status"]
            cc_style = "bold green" if cc_st == "COMPILE_PASSED" else "bold yellow"
            verif_table.add_row(
                "Compiler Syntax Gate (-fsyntax-only)",
                f"[{cc_style}]{cc_st}[/{cc_style}]",
                f"new_errors={results.get('new_errors', 0)}, new_warnings={results.get('new_warnings', 0)}",
            )

        console.print(verif_table)

        if (results.get("diff") or "").strip() and results.get("patched_code"):
            if no_prompt:
                console.print(f"[yellow]--no-prompt set; skipping overwrite of original file:[/yellow] {os.path.abspath(file)}")
            else:
                _confirm_and_apply_overwrite(
                    file,
                    results["patched_code"],
                    auto_approve=yes,
                    preview_diff=preview_diff,
                    fixed_output_path=results.get("fixed_output_path"),
                )

        sys.exit(0)
    else:
        console.print(Panel(
            f"Vulnerability remediation failed.\nError: {results.get('error')}",
            title="[Repair Failed]",
            border_style="red"
        ))
        if results.get("diagnostics"):
            console.print(Panel(
                Syntax(results["diagnostics"], "text", theme="ansi_dark"),
                title="Diagnostic Verification Logs",
                border_style="red"
            ))
        if report_md:
            write_markdown_audit_report(report_md, file, results)
            console.print(f"[bold green]Markdown Audit Report Exported To:[/bold green] [yellow]{os.path.abspath(report_md)}[/yellow]")
        if json_out:
            write_json_audit_report(json_out, file, results)
            console.print(f"[bold green]JSON Audit Report Exported To:[/bold green] [yellow]{os.path.abspath(json_out)}[/yellow]")
        sys.exit(1)


@main.command(name="fix")
@click.argument("path", type=click.Path(path_type=str))
def fix_cmd(path: str):
    """Interactive wizard to scan, stage, preview, and apply C/Python security repairs."""
    header_text = Text()
    header_text.append("CodeProof Interactive Fix Wizard\n", style="bold cyan")
    header_text.append("Non-Destructive Staged Remediation", style="dim white")
    console.print(Panel(header_text, title="[CodeProof Security Suite]", border_style="cyan"))
    rc = run_fix_wizard(path, console=console)
    sys.exit(rc)


if __name__ == "__main__":
    main()
