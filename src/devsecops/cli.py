from __future__ import annotations

import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from devsecops.engine import scan_content, scan_path
from devsecops.models import Severity
from devsecops.policy import evaluate_gate
from devsecops.reporters import to_cyclonedx_sbom, to_json, to_markdown, to_sarif

app = typer.Typer(add_completion=False, help="DevSecOps + AI Security scanner")
console = Console()

_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def _print_table(result) -> None:
    t = Table(title=f"Findings ({result.summary.total})")
    t.add_column("Sev"); t.add_column("Cat"); t.add_column("Rule"); t.add_column("Title"); t.add_column("Location", overflow="fold")
    for f in result.findings:
        loc = f.file_path + (f":{f.line}" if f.line else "")
        t.add_row(
            f"[{_STYLE[f.severity]}]{f.severity.value}[/]",
            f.category.value,
            f.rule_id,
            f.title,
            loc,
        )
    console.print(t)
    console.print(
        f"[dim]files={result.summary.files_scanned} | "
        f"sev={result.summary.by_severity} | cat={result.summary.by_category} | "
        f"{result.summary.duration_seconds}s[/dim]"
    )
    for v in result.policy_violations:
        console.print(f"[yellow]{v}[/yellow]")


_THRESHOLDS = {"none": 99, "critical": 4, "high": 3, "medium": 2, "low": 1}


@app.command()
def scan(
    path: Path = typer.Argument(..., help="Repo / directory to scan"),
    output: str = typer.Option("table", "--output", "-o", help="table|json|markdown|sarif"),
    scanner: list[str] = typer.Option(None, "--scanner", "-s"),
    fail_on: str = typer.Option("high", "--fail-on"),
    out_file: Path = typer.Option(None, "--out-file"),
) -> None:
    """Run all (or selected) scanners over a path."""
    result = scan_path(path, scanners=(list(scanner) if scanner else ["all"]))

    if output == "json":
        rendered = to_json(result)
    elif output == "markdown":
        rendered = to_markdown(result)
    elif output == "sarif":
        rendered = to_sarif(result)
    else:
        _print_table(result)
        rendered = None

    if rendered is not None:
        if out_file:
            out_file.write_text(rendered, encoding="utf-8")
            console.print(f"[green]wrote[/green] {out_file}")
        else:
            print(rendered)

    threshold = _THRESHOLDS.get(fail_on.lower(), 3)
    top = max((f.rank() for f in result.findings), default=0)
    if top >= threshold:
        sys.exit(2)


@app.command()
def check(file: Path) -> None:
    """Scan a single file's content."""
    content = file.read_text(encoding="utf-8", errors="ignore")
    _print_table(scan_content(content, filename=str(file)))


@app.command()
def sbom(
    path: Path = typer.Argument(...),
    out_file: Path = typer.Option(None, "--out-file"),
) -> None:
    """Generate a CycloneDX SBOM for the project."""
    rendered = to_cyclonedx_sbom(path)
    if out_file:
        out_file.write_text(rendered, encoding="utf-8")
        console.print(f"[green]wrote[/green] {out_file}")
    else:
        print(rendered)


@app.command()
def gate(
    path: Path = typer.Argument(...),
    gate_name: str = typer.Option("pre_merge", "--gate"),
) -> None:
    """Run scanners and apply a named pipeline gate (from policies/default.yaml)."""
    result = scan_path(path)
    passed, reasons = evaluate_gate(result, gate_name)
    if passed:
        console.print(f"[green]PASS[/green] gate='{gate_name}'")
        if reasons:
            console.print(f"[dim]{reasons}[/dim]")
        sys.exit(0)
    console.print(f"[red]FAIL[/red] gate='{gate_name}'")
    for r in reasons:
        console.print(f" - {r}")
    sys.exit(2)


if __name__ == "__main__":
    app()
