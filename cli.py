from __future__ import annotations

import json
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sps.advice import advise_password
from sps.breach import DEFAULT_TIMEOUT_S as BREACH_DEFAULT_TIMEOUT_S
from sps.breach import BreachError, check_password_breach
from sps.generator import GenerateError, GenerateOptions, generate_password
from sps.ip_info import DEFAULT_TIMEOUT_S, IPInfoError, get_public_ip_info
from sps.strength import StrengthError, check_strength

app = typer.Typer(add_completion=False, help="Smart Password Security Tool (SPS)")
console = Console()


@app.command("generate")
def generate_cmd(
    length: int = typer.Option(20, "--length", "-l", min=8, help="Password length."),
    lower: bool = typer.Option(True, "--lower/--no-lower", help="Include a-z."),
    upper: bool = typer.Option(True, "--upper/--no-upper", help="Include A-Z."),
    digits: bool = typer.Option(True, "--digits/--no-digits", help="Include 0-9."),
    symbols: bool = typer.Option(True, "--symbols/--no-symbols", help="Include symbols."),
    avoid_ambiguous: bool = typer.Option(
        True,
        "--avoid-ambiguous/--allow-ambiguous",
        help="Avoid ambiguous characters like 0/O and 1/l/I.",
    ),
    exclude: str = typer.Option(
        "",
        "--exclude",
        help="Characters to exclude (e.g. quotes, backticks, spaces).",
    ),
    min_classes: int = typer.Option(
        0,
        "--min-classes",
        min=0,
        max=4,
        help="Minimum distinct character classes to include (0 = auto).",
    ),
    passphrase: bool = typer.Option(
        False,
        "--passphrase",
        help="Generate a multi-word passphrase instead of a symbol password.",
    ),
    words: int = typer.Option(
        4,
        "--words",
        min=3,
        help="Number of words (passphrase mode only).",
    ),
    separator: str = typer.Option(
        "-",
        "--separator",
        help="Word separator (passphrase mode only).",
    ),
    capitalize: bool = typer.Option(
        False,
        "--capitalize/--no-capitalize",
        help="Capitalize words (passphrase mode only).",
    ),
    add_number: bool = typer.Option(
        False,
        "--add-number",
        help="Append a random digit (passphrase mode only).",
    ),
    count: int = typer.Option(
        1,
        "--count",
        "-n",
        min=1,
        max=50,
        help="Generate multiple passwords/passphrases.",
    ),
    format: str = typer.Option(
        "text",
        "--format",
        help="Output format: text or json.",
    ),
) -> None:
    """
    Generate a strong random password.
    """

    try:
        opts = GenerateOptions(
            mode="passphrase" if passphrase else "password",
            length=length,
            lower=lower,
            upper=upper,
            digits=digits,
            symbols=symbols,
            avoid_ambiguous=avoid_ambiguous,
            exclude=exclude,
            min_classes=min_classes,
            words=words,
            separator=separator,
            capitalize=capitalize,
            add_number=add_number,
        )
        pws: list[str] = [generate_password(opts) for _ in range(count)]
    except GenerateError as e:
        console.print(Panel.fit(f"[bold red]Generate failed[/bold red]\n{e}"))
        raise typer.Exit(code=2)

    mode_label = "Passphrase" if passphrase else "Password"
    details = []
    if passphrase:
        details.append(f"Words: [bold]{words}[/bold]")
        details.append(f"Separator: [bold]{separator}[/bold]")
        if capitalize:
            details.append("Capitalize: [bold]yes[/bold]")
        if add_number:
            details.append("Add number: [bold]yes[/bold]")
    else:
        details.append(f"Length: [bold]{length}[/bold]")
        enabled = []
        if lower:
            enabled.append("lower")
        if upper:
            enabled.append("upper")
        if digits:
            enabled.append("digits")
        if symbols:
            enabled.append("symbols")
        details.append(f"Sets: [bold]{', '.join(enabled) if enabled else 'none'}[/bold]")
        details.append(
            f"Ambiguous: [bold]{'avoided' if avoid_ambiguous else 'allowed'}[/bold]"
        )
        if exclude:
            details.append("Excluded: [bold]custom[/bold]")
        if min_classes:
            details.append(f"Min classes: [bold]{min_classes}[/bold]")

    enabled = []
    if not passphrase:
        if lower:
            enabled.append("lower")
        if upper:
            enabled.append("upper")
        if digits:
            enabled.append("digits")
        if symbols:
            enabled.append("symbols")

    fmt = (format or "text").strip().lower()
    if fmt not in {"text", "json"}:
        console.print(Panel.fit(f"[bold red]Invalid format[/bold red]\nUse `text` or `json`. (got: {format!r})"))
        raise typer.Exit(code=2)

    if fmt == "json":
        data = {
            "mode": "passphrase" if passphrase else "password",
            "count": count,
            "generated": pws,
            "policy": {
                "length": length if not passphrase else None,
                "sets": enabled if not passphrase else None,
                "avoid_ambiguous": avoid_ambiguous if not passphrase else None,
                "exclude": exclude if not passphrase else None,
                "min_classes": min_classes if not passphrase else None,
                "words": words if passphrase else None,
                "separator": separator if passphrase else None,
                "capitalize": capitalize if passphrase else None,
                "add_number": add_number if passphrase else None,
            },
        }
        typer.echo(json.dumps(data, ensure_ascii=True))
        return

    # Text format
    body = f"[bold]{mode_label} generated[/bold]\n\n"
    if count == 1:
        body += f"[bold]{pws[0]}[/bold]\n\n"
    else:
        body += "\n".join(f"[bold]{i+1}.[/bold] {pw}" for i, pw in enumerate(pws)) + "\n\n"

    console.print(Panel.fit(body + "\n".join(f"- {d}" for d in details), title="sps generate"))


@app.command("pw")
def pw_cmd(
    length: int = typer.Option(24, "--length", "-l", min=8, help="Password length."),
    lower: bool = typer.Option(True, "--lower/--no-lower", help="Include a-z."),
    upper: bool = typer.Option(True, "--upper/--no-upper", help="Include A-Z."),
    digits: bool = typer.Option(True, "--digits/--no-digits", help="Include 0-9."),
    symbols: bool = typer.Option(True, "--symbols/--no-symbols", help="Include symbols."),
    avoid_ambiguous: bool = typer.Option(
        True,
        "--avoid-ambiguous/--allow-ambiguous",
        help="Avoid ambiguous characters like 0/O and 1/l/I.",
    ),
    exclude: str = typer.Option(
        "",
        "--exclude",
        help="Characters to exclude (e.g. quotes, backticks, spaces).",
    ),
    min_classes: int = typer.Option(
        3,
        "--min-classes",
        min=0,
        max=4,
        help="Minimum distinct character classes to include (0 = auto).",
    ),
    count: int = typer.Option(
        1,
        "--count",
        "-n",
        min=1,
        max=50,
        help="Generate multiple passwords.",
    ),
) -> None:
    """
    Generate a strong password (short alias for `sps generate`).
    """
    generate_cmd(
        length=length,
        lower=lower,
        upper=upper,
        digits=digits,
        symbols=symbols,
        avoid_ambiguous=avoid_ambiguous,
        exclude=exclude,
        min_classes=min_classes,
        passphrase=False,
        words=4,
        separator="-",
        capitalize=False,
        add_number=False,
        count=count,
        format="text",
    )


@app.command("pp")
def pp_cmd(
    words: int = typer.Option(5, "--words", min=3, help="Number of words (passphrase mode)."),
    separator: str = typer.Option("-", "--separator", help="Word separator."),
    capitalize: bool = typer.Option(
        True,
        "--capitalize/--no-capitalize",
        help="Capitalize words.",
    ),
    add_number: bool = typer.Option(
        False,
        "--add-number",
        help="Append a random digit.",
    ),
    count: int = typer.Option(
        1,
        "--count",
        "-n",
        min=1,
        max=50,
        help="Generate multiple passphrases.",
    ),
) -> None:
    """
    Generate a strong passphrase (short alias for `sps generate --passphrase`).
    """
    generate_cmd(
        length=20,
        lower=True,
        upper=True,
        digits=True,
        symbols=True,
        avoid_ambiguous=True,
        exclude="",
        min_classes=0,
        passphrase=True,
        words=words,
        separator=separator,
        capitalize=capitalize,
        add_number=add_number,
        count=count,
        format="text",
    )


def _common_generate_args(
    length: int,
    lower: bool,
    upper: bool,
    digits: bool,
    symbols: bool,
    avoid_ambiguous: bool,
    exclude: str,
    min_classes: int,
    passphrase: bool,
    words: int,
    separator: str,
    capitalize: bool,
    add_number: bool,
) -> GenerateOptions:
    return GenerateOptions(
        mode="passphrase" if passphrase else "password",
        length=length,
        lower=lower,
        upper=upper,
        digits=digits,
        symbols=symbols,
        avoid_ambiguous=avoid_ambiguous,
        exclude=exclude,
        min_classes=min_classes,
        words=words,
        separator=separator,
        capitalize=capitalize,
        add_number=add_number,
    )


@app.command("generate-json")
def generate_json_cmd(
    length: int = typer.Option(20, "--length", "-l", min=8, help="Password length."),
    lower: bool = typer.Option(True, "--lower/--no-lower", help="Include a-z."),
    upper: bool = typer.Option(True, "--upper/--no-upper", help="Include A-Z."),
    digits: bool = typer.Option(True, "--digits/--no-digits", help="Include 0-9."),
    symbols: bool = typer.Option(True, "--symbols/--no-symbols", help="Include symbols."),
    avoid_ambiguous: bool = typer.Option(
        True,
        "--avoid-ambiguous/--allow-ambiguous",
        help="Avoid ambiguous characters like 0/O and 1/l/I.",
    ),
    exclude: str = typer.Option(
        "",
        "--exclude",
        help="Characters to exclude (e.g. quotes, backticks, spaces).",
    ),
    min_classes: int = typer.Option(
        0,
        "--min-classes",
        min=0,
        max=4,
        help="Minimum distinct character classes to include (0 = auto).",
    ),
    passphrase: bool = typer.Option(
        False,
        "--passphrase",
        help="Generate a multi-word passphrase instead of a symbol password.",
    ),
    words: int = typer.Option(
        4,
        "--words",
        min=3,
        help="Number of words (passphrase mode only).",
    ),
    separator: str = typer.Option(
        "-",
        "--separator",
        help="Word separator (passphrase mode only).",
    ),
    capitalize: bool = typer.Option(
        False,
        "--capitalize/--no-capitalize",
        help="Capitalize words (passphrase mode only).",
    ),
    add_number: bool = typer.Option(
        False,
        "--add-number",
        help="Append a random digit (passphrase mode only).",
    ),
    count: int = typer.Option(
        1,
        "--count",
        "-n",
        min=1,
        max=50,
        help="Generate multiple passwords/passphrases.",
    ),
) -> None:
    """
    Generate passwords/passphrases and output JSON.
    """
    try:
        opts = _common_generate_args(
            length=length,
            lower=lower,
            upper=upper,
            digits=digits,
            symbols=symbols,
            avoid_ambiguous=avoid_ambiguous,
            exclude=exclude,
            min_classes=min_classes,
            passphrase=passphrase,
            words=words,
            separator=separator,
            capitalize=capitalize,
            add_number=add_number,
        )
        pws: list[str] = [generate_password(opts) for _ in range(count)]
    except GenerateError as e:
        console.print(Panel.fit(f"[bold red]Generate failed[/bold red]\n{e}"))
        raise typer.Exit(code=2)

    enabled = []
    if not passphrase:
        if lower:
            enabled.append("lower")
        if upper:
            enabled.append("upper")
        if digits:
            enabled.append("digits")
        if symbols:
            enabled.append("symbols")

    data = {
        "mode": "passphrase" if passphrase else "password",
        "count": count,
        "generated": pws,
        "policy": {
            "length": length if not passphrase else None,
            "sets": enabled if not passphrase else None,
            "avoid_ambiguous": avoid_ambiguous if not passphrase else None,
            "exclude": exclude if not passphrase else None,
            "min_classes": min_classes if not passphrase else None,
            "words": words if passphrase else None,
            "separator": separator if passphrase else None,
            "capitalize": capitalize if passphrase else None,
            "add_number": add_number if passphrase else None,
        },
    }
    typer.echo(json.dumps(data, ensure_ascii=True))


@app.command("generate-text")
def generate_text_cmd(
    length: int = typer.Option(20, "--length", "-l", min=8, help="Password length."),
    lower: bool = typer.Option(True, "--lower/--no-lower", help="Include a-z."),
    upper: bool = typer.Option(True, "--upper/--no-upper", help="Include A-Z."),
    digits: bool = typer.Option(True, "--digits/--no-digits", help="Include 0-9."),
    symbols: bool = typer.Option(True, "--symbols/--no-symbols", help="Include symbols."),
    avoid_ambiguous: bool = typer.Option(
        True,
        "--avoid-ambiguous/--allow-ambiguous",
        help="Avoid ambiguous characters like 0/O and 1/l/I.",
    ),
    exclude: str = typer.Option(
        "",
        "--exclude",
        help="Characters to exclude (e.g. quotes, backticks, spaces).",
    ),
    min_classes: int = typer.Option(
        0,
        "--min-classes",
        min=0,
        max=4,
        help="Minimum distinct character classes to include (0 = auto).",
    ),
    passphrase: bool = typer.Option(
        False,
        "--passphrase",
        help="Generate a multi-word passphrase instead of a symbol password.",
    ),
    words: int = typer.Option(
        4,
        "--words",
        min=3,
        help="Number of words (passphrase mode only).",
    ),
    separator: str = typer.Option(
        "-",
        "--separator",
        help="Word separator (passphrase mode only).",
    ),
    capitalize: bool = typer.Option(
        False,
        "--capitalize/--no-capitalize",
        help="Capitalize words (passphrase mode only).",
    ),
    add_number: bool = typer.Option(
        False,
        "--add-number",
        help="Append a random digit (passphrase mode only).",
    ),
    count: int = typer.Option(
        1,
        "--count",
        "-n",
        min=1,
        max=50,
        help="Generate multiple passwords/passphrases.",
    ),
) -> None:
    """
    Generate passwords/passphrases and output human-friendly text.
    """
    try:
        opts = _common_generate_args(
            length=length,
            lower=lower,
            upper=upper,
            digits=digits,
            symbols=symbols,
            avoid_ambiguous=avoid_ambiguous,
            exclude=exclude,
            min_classes=min_classes,
            passphrase=passphrase,
            words=words,
            separator=separator,
            capitalize=capitalize,
            add_number=add_number,
        )
        pws: list[str] = [generate_password(opts) for _ in range(count)]
    except GenerateError as e:
        console.print(Panel.fit(f"[bold red]Generate failed[/bold red]\n{e}"))
        raise typer.Exit(code=2)

    mode_label = "Passphrase" if passphrase else "Password"

    details = []
    if passphrase:
        details.append(f"Words: [bold]{words}[/bold]")
        details.append(f"Separator: [bold]{separator}[/bold]")
        if capitalize:
            details.append("Capitalize: [bold]yes[/bold]")
        if add_number:
            details.append("Add number: [bold]yes[/bold]")
    else:
        details.append(f"Length: [bold]{length}[/bold]")
        enabled = []
        if lower:
            enabled.append("lower")
        if upper:
            enabled.append("upper")
        if digits:
            enabled.append("digits")
        if symbols:
            enabled.append("symbols")
        details.append(f"Sets: [bold]{', '.join(enabled) if enabled else 'none'}[/bold]")
        details.append(
            f"Ambiguous: [bold]{'avoided' if avoid_ambiguous else 'allowed'}[/bold]"
        )
        if exclude:
            details.append("Excluded: [bold]custom[/bold]")
        if min_classes:
            details.append(f"Min classes: [bold]{min_classes}[/bold]")

    body = f"[bold]{mode_label} generated[/bold]\n\n"
    if count == 1:
        body += f"[bold]{pws[0]}[/bold]\n\n"
    else:
        body += "\n".join(f"[bold]{i+1}.[/bold] {pw}" for i, pw in enumerate(pws)) + "\n\n"

    console.print(Panel.fit(body + "\n".join(f"- {d}" for d in details), title="sps generate-text"))


@app.command("check")
def check_cmd(
    password: str = typer.Argument(
        ...,
        help="Password to score (use quotes in your shell).",
    )
) -> None:
    """
    Strength report + suggestions (offline).
    """
    try:
        rep = check_strength(password)
    except StrengthError as e:
        console.print(Panel.fit(f"[bold red]Strength check failed[/bold red]\n{e}"))
        raise typer.Exit(code=2)

    table = Table(title="Strength report", show_lines=False)
    table.add_column("Field", style="bold")
    table.add_column("Value")
    table.add_row("Score (0-4)", str(rep.score))
    if rep.guesses is not None:
        table.add_row("Estimated guesses", f"{rep.guesses:,}")
    if rep.warning:
        table.add_row("Warning", rep.warning)
    if rep.suggestions:
        table.add_row("Suggestions", "\n".join(f"- {s}" for s in rep.suggestions))
    console.print(table)

    raise typer.Exit(code=0 if rep.score >= 3 else 1)


@app.command("advise")
def advise_cmd(
    password: str = typer.Argument(
        ...,
        help="Password to advise on (use quotes in your shell).",
    )
) -> None:
    """
    Actionable, rule-based advice (offline).
    """
    try:
        adv = advise_password(password)
    except StrengthError as e:
        console.print(Panel.fit(f"[bold red]Advice failed[/bold red]\n{e}"))
        raise typer.Exit(code=2)

    bullets = "\n".join(f"- {b}" for b in adv.bullets) or "- No additional suggestions."
    console.print(Panel.fit(f"[bold]{adv.title}[/bold]\n{bullets}"))


@app.command("ip")
def ip_cmd(
    timeout: float = typer.Option(
        DEFAULT_TIMEOUT_S,
        "--timeout",
        min=1.0,
        help="Network timeout (seconds) for IP lookups.",
    ),
    enrich: bool = typer.Option(
        False,
        "--enrich/--no-enrich",
        help="Also attempt geo/ISP/ASN enrichment (network). Default is public IP only.",
    ),
) -> None:
    """
    Show public IP and (optionally) best-effort geo/ASN enrichment.
    """
    try:
        report = get_public_ip_info(timeout_s=timeout, enrich=enrich)
    except IPInfoError as e:
        console.print(Panel.fit(f"[bold red]IP lookup failed[/bold red]\n{e}"))
        raise typer.Exit(code=2)

    info = report.info
    table = Table(title="Public IP (best-effort enrichment)", show_lines=False)
    table.add_column("Field", style="bold")
    table.add_column("Value")

    table.add_row("Public IP", info.ip)
    # Enrichment fields are optional (only present if enrichment succeeded).
    for field_name, value in (
        ("Country", info.country),
        ("Region", info.region),
        ("City", info.city),
        ("Postal", info.postal),
        ("Timezone", info.timezone),
        ("ISP", info.isp),
        ("Org", info.org),
        ("AS", info.asn),
    ):
        if value:
            table.add_row(field_name, value)

    console.print(table)

    if report.enrich_attempted:
        if report.provider_successes:
            console.print(
                Panel.fit(
                    "[bold green]Enrichment succeeded[/bold green]\n"
                    f"Providers: [bold]{', '.join(report.provider_successes)}[/bold]"
                )
            )
        if report.provider_failures:
            lines = "\n".join(f"- {name}: {reason}" for name, reason in report.provider_failures.items())
            console.print(Panel.fit("[bold yellow]Enrichment failures[/bold yellow]\n" + lines))


@app.command("breach")
def breach_cmd(
    password: str = typer.Argument(
        ...,
        help="Password to check against Pwned Passwords (use quotes in your shell).",
    ),
    timeout: float = typer.Option(
        BREACH_DEFAULT_TIMEOUT_S,
        "--timeout",
        min=1.0,
        help="Network timeout (seconds) for breach lookup.",
    ),
    padding: bool = typer.Option(
        True,
        "--padding/--no-padding",
        help="Request padded k-anonymity responses (recommended).",
    ),
) -> None:
    """
    Check if a password appears in known breach corpuses (k-anonymity).
    """
    try:
        result = check_password_breach(password, timeout_s=timeout, add_padding=padding)
    except BreachError as e:
        console.print(Panel.fit(f"[bold red]Breach check failed[/bold red]\n{e}"))
        raise typer.Exit(code=2)

    if result.found:
        seen = result.count if result.count is not None else 0
        console.print(
            Panel.fit(
                f"[bold yellow]Found[/bold yellow]\nSeen [bold]{seen}[/bold] time(s) in Pwned Passwords.\n"
                f"SHA-1 prefix sent (k-anonymity): [bold]{result.sha1_prefix}[/bold]"
            )
        )
        raise typer.Exit(code=1)

    console.print(
        Panel.fit(
            "[bold green]Not found[/bold green]\n"
            "No match in the returned range results.\n"
            f"SHA-1 prefix sent (k-anonymity): [bold]{result.sha1_prefix}[/bold]"
        )
    )


if __name__ == "__main__":
    app()

