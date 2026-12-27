"""Command line entry point."""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__, licenses
from .client import StelleriClient
from .output import print_line
from .shell import Shell


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shrike",
        description="Stelleri shell: the configuration CLI of Stelleri instances.",
    )
    parser.add_argument("-c", "--command", help="run one command and exit")
    parser.add_argument(
        "-H", "--host", action="append", default=[], help="Stelleri instance (NETCONF host)"
    )
    parser.add_argument("--socket", help="Stelleri NETCONF unix socket")
    parser.add_argument(
        "--dialect", choices=("cisco", "junos", "frr", "all"),
        help="CLI dialect (default all; also SHRIKE_DIALECT)")
    parser.add_argument(
        "--login", action="store_true", help="behave as a login shell (used by the launcher)"
    )
    return parser


def _source_rc(shell: Shell) -> None:
    path = os.path.expanduser("~/.shrikerc")
    try:
        with open(path, encoding="utf-8") as rc:
            for line in rc:
                shell.execute(line.rstrip("\n"))
    except FileNotFoundError:
        pass


def run_interactive(shell: Shell) -> int:
    try:
        from prompt_toolkit import PromptSession
        from prompt_toolkit.history import FileHistory
        from prompt_toolkit.styles import Style

        from .completion import ShrikeAutoSuggest, ShrikeCompleter

        style = Style.from_dict({"prompt": "bold"})
        session = PromptSession(
            completer=ShrikeCompleter(shell),
            auto_suggest=ShrikeAutoSuggest(shell),
            complete_while_typing=False,
            history=FileHistory(os.path.expanduser("~/.shrike_history")),
        )
        while shell.running:
            try:
                line = session.prompt(shell.prompt_text(), style=style)
            except EOFError:
                break
            except KeyboardInterrupt:
                continue
            shell.execute(line)
    except ImportError:  # prompt_toolkit is vendored, but stay usable without it
        while shell.running:
            try:
                line = input(f"{shell.prompt_text()} ")
            except EOFError:
                break
            except KeyboardInterrupt:
                print()
                continue
            shell.execute(line)
    return 0


def main(argv: list[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)

    login = arguments.login or (bool(sys.argv) and os.path.basename(sys.argv[0]).startswith("-"))
    if login:
        os.chdir(os.path.expanduser("~"))

    client = StelleriClient(
        host=arguments.host[0] if arguments.host else None, socket=arguments.socket
    )
    shell = Shell(client)
    if arguments.dialect:
        shell.dialect = arguments.dialect

    if arguments.command is not None:
        shell.execute(arguments.command)
        return 0

    if login:
        _source_rc(shell)

    if sys.stdin.isatty():
        for line in licenses.banner_lines():
            print_line(line)
        print_line("")
        print_line(f"[bold]Shrike v{__version__}[/] [italic]`help'[/italic] for more information.")
        print_line("")

    if not sys.stdin.isatty():
        for line in sys.stdin:
            shell.execute(line.rstrip("\n"))
            if not shell.running:
                break
        return 0

    return run_interactive(shell)
