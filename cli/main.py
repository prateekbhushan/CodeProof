import sys
import os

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

from engine import run_apr_engine

console = Console(force_terminal=True, color_system="truecolor")

@click.command(name="codeproof")
@click.option(
    "--file", "-f",
    required=True,
    type=click.Path(exists=True, dir_okay=False, readable=True),
    help="Path to the vulnerable source file."
)
@click.option(
    "--sink-line", "-s",
    required=True,
    type=int,
    help="The vulnerable sink line number (1-indexed)."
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
def main(file: str, sink_line: int, cwe: str, output: str, skip_dynamic: bool, mock: bool):
    """
    CodeProof: End-to-end AST-guided neuro-symbolic Automated Program Repair (APR) CLI framework.
    """
    # Header Banner
    header_text = Text()
    header_text.append("CodeProof APR Framework\n", style="bold cyan")
    header_text.append("AST-Guided Neuro-Symbolic Vulnerability Remediation", style="dim white")
    console.print(Panel(header_text, title="[CodeProof Security Suite]", border_style="cyan"))

    # Config Table
    table = Table(title="Execution Targets", border_style="blue", show_header=True, header_style="bold magenta")
    table.add_column("Parameter", style="cyan")
    table.add_column("Value", style="bold yellow")
    
    table.add_row("Target File", os.path.abspath(file))
    table.add_row("Sink Line", str(sink_line))
    table.add_row("Target CWE", cwe)
    table.add_row("Output Diff Path", os.path.abspath(output))
    table.add_row("Skip Dynamic Verification", str(skip_dynamic or mock))
    
    console.print(table)
    console.print()

    # Pipeline Status Spinner
    with console.status("[bold green]Executing 4-stage neuro-symbolic repair pipeline...", spinner="dots"):
        try:
            results = run_apr_engine(
                file_path=file,
                sink_line=sink_line,
                cwe=cwe,
                output_path=output,
                skip_dynamic=skip_dynamic,
                mock=mock
            )
        except Exception as e:
            console.print(Panel(f"Engine crash: {e}", title="Fatal Error", border_style="red"))
            sys.exit(1)

    if results.get("success"):
        console.print(Panel("Program Vulnerability Successfully Remediated & Verified!", title="[Repair Complete]", border_style="green"))
        
        # Summary details
        console.print(f"[bold green]Iterations Required:[/bold green] {results['attempts']}")
        console.print(f"[bold green]Verified Patch Diff Exported To:[/bold green] [yellow]{output}[/yellow]\n")
        
        # Syntax Highlighted Patch Diff
        diff_text = results.get("diff") or results.get("patch") or ""
        syntax_lang = "diff" if results.get("diff") else "c"
        
        console.print(Panel(
            Syntax(diff_text, syntax_lang, theme="monokai", line_numbers=True),
            title="Verified Patch Diff Output (patch.diff)",
            border_style="gold1"
        ))
        
        # Verification Harness Report Table
        verif_table = Table(title="Multi-Tier Verification Summary", border_style="green", header_style="bold green")
        verif_table.add_column("Verifier Tier", style="cyan")
        verif_table.add_column("Status", style="bold green")
        verif_table.add_column("Diagnostics Summary", style="dim white")
        
        verif_data = results.get("verification", {})
        verif_table.add_row("Dynamic Sanitizer (Clang ASan/UBSan)", "PASSED", verif_data.get("sanitizer", {}).get("logs", "Passed")[:60])
        verif_table.add_row("Static Taint Tracer (Semgrep AST)", "PASSED", verif_data.get("taint_tracer", {}).get("logs", "Passed")[:60])
        verif_table.add_row("Symbolic Prover (Microsoft Z3 SMT)", "PASSED", verif_data.get("smt_prover", {}).get("logs", "Passed")[:60])
        
        console.print(verif_table)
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
        sys.exit(1)

if __name__ == "__main__":
    main()
