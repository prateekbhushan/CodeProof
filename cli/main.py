import sys
import os
import shutil
import subprocess
import tempfile
from typing import Optional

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
from engine import run_apr_engine, write_markdown_audit_report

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


@click.command(name="codeproof")
@click.option(
    "--file", "-f",
    required=True,
    type=click.Path(path_type=str),
    help="Path to the vulnerable source file."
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
    "--lang", "-l",
    required=False,
    default=None,
    help="Source language adapter (default: auto-detect from extension, fallback 'c')."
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
def main(
    file: str,
    sink_line: Optional[int],
    cwe: str,
    output: str,
    save_fixed: bool,
    repaired_out: Optional[str],
    skip_dynamic: bool,
    mock: bool,
    yes: bool,
    lang: Optional[str],
    preview_diff: bool,
    report_md: Optional[str],
):
    """
    CodeProof: End-to-end AST-guided neuro-symbolic Automated Program Repair (APR) CLI framework.
    """
    # Header Banner
    header_text = Text()
    header_text.append("CodeProof APR Framework\n", style="bold cyan")
    header_text.append("AST-Guided Neuro-Symbolic Vulnerability Remediation", style="dim white")
    console.print(Panel(header_text, title="[CodeProof Security Suite]", border_style="cyan"))

    if not os.path.exists(file):
        console.print(Panel(f"Target file does not exist: {file}", title="[Invalid Input]", border_style="red"))
        sys.exit(1)
    if not os.path.isfile(file):
        console.print(Panel(f"Target path is not a regular file: {file}", title="[Invalid Input]", border_style="red"))
        sys.exit(1)

    try:
        adapter = get_adapter(file, explicit_lang=lang)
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
    if save_fixed or repaired_out:
        fixed_preview = (
            os.path.abspath(repaired_out)
            if repaired_out
            else os.path.join(os.path.dirname(os.path.abspath(output)), f"repaired_{os.path.basename(file)}")
        )
        table.add_row("Save Repaired File", fixed_preview)
    table.add_row("Skip Dynamic Verification", str(skip_dynamic or mock))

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

        console.print(f"[bold green]Consolidated Patch Diff Exported To:[/bold green] [yellow]{os.path.abspath(output)}[/yellow]")
        if results.get("fixed_output_path"):
            console.print(f"[bold green]Repaired C Source Exported To:[/bold green] [yellow]{os.path.abspath(results['fixed_output_path'])}[/yellow]")
        if report_md:
            write_markdown_audit_report(report_md, file, results)
            console.print(f"[bold green]Markdown Audit Report Exported To:[/bold green] [yellow]{os.path.abspath(report_md)}[/yellow]")
        console.print()

        diff_text = results.get("diff") or ""
        if diff_text.strip():
            console.print(Panel(
                Syntax(diff_text, "diff", theme="monokai", line_numbers=True),
                title=f"Consolidated Patch Diff ({os.path.basename(output)})",
                border_style="gold1",
            ))

        if results.get("success") and verified_count > 0 and diff_text.strip() and results.get("patched_code"):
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

        console.print(verif_table)

        if (results.get("diff") or "").strip() and results.get("patched_code"):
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
        sys.exit(1)


if __name__ == "__main__":
    main()
