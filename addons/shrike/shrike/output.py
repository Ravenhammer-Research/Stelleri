"""Output helpers, using rich when it is available."""

from __future__ import annotations

import os
import sys

try:
    from rich.console import Console
    from rich.table import Table

    # The serial console login gives TERM=unknown, which makes rich disable
    # colors even on a terminal: force ANSI output whenever stdout is a tty.
    # Dark colors need the 256-color palette, plain terminals get 16 colors.
    _colors = "256" if "256color" in os.environ.get("TERM", "") else "standard"
    _console = Console(force_terminal=sys.stdout.isatty(), color_system=_colors)
except ImportError:  # pragma: no cover - rich is vendored, this is a fallback
    Console = None
    Table = None
    _console = None


def print_line(text: str = "") -> None:
    if _console is not None:
        _console.print(text, highlight=False)
    else:
        print(text)


def print_table(title: str, columns: list[str], rows: list[list[str]]) -> None:
    if _console is None or Table is None:
        print(title)
        for row in rows:
            print("  ".join(row))
        return
    table = Table(title=title, title_justify="left")
    for column in columns:
        table.add_column(column)
    for row in rows:
        table.add_row(*row)
    _console.print(table)


# Count of errors printed, so Shell.execute can report success
# or failure to its caller (shrike -c exit status).
error_count = 0


def print_error(text: str) -> None:
    global error_count
    error_count += 1
    if _console is not None:
        _console.print(f"[bold red]{text}[/bold red]", highlight=False)
    else:
        print(text, file=__import__("sys").stderr)
