"""Command tree, parser and completion candidates."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable


@dataclass(frozen=True)
class Word:
    literal: str | None = None
    param: str | None = None
    help: str = ""


def literal(text: str, help_text: str = "") -> Word:
    return Word(literal=text, help=help_text)


def param(name: str, help_text: str = "") -> Word:
    return Word(param=name, help=help_text)


Handler = Callable[["object", dict[str, str]], None]


DIALECTS = ("cisco", "junos", "frr", "all")
COMMON = frozenset({"common"})


def visible_in_dialect(command: "Command", dialect: str) -> bool:
    """Common commands show in every dialect; "all" shows everything."""
    return dialect == "all" or "common" in command.dialects or dialect in command.dialects


@dataclass(frozen=True)
class Command:
    words: tuple[Word, ...]
    handler: Handler
    modes: frozenset[str]
    help: str = ""
    example: str = ""
    # Dialects this command belongs to: any of cisco/junos/frr, or
    # "common" for commands visible in every dialect.
    dialects: frozenset[str] = COMMON


@dataclass
class Match:
    command: Command
    params: dict[str, str] = field(default_factory=dict)


def _match_words(command: Command, tokens: list[str]) -> dict[str, str] | None:
    """Matches tokens against the command words, None when they diverge."""
    if len(tokens) > len(command.words):
        return None
    params: dict[str, str] = {}
    for word, token in zip(command.words, tokens):
        if word.literal is not None and word.literal != token:
            return None
        if word.param is not None:
            params[word.param] = token
    return params


def parse(tokens: list[str], commands: list[Command], mode: str,
          dialect: str = "all") -> Match | None:
    """Finds the command matching all tokens exactly."""
    best: Match | None = None
    for command in commands:
        if mode not in command.modes or not visible_in_dialect(command, dialect):
            continue
        params = _match_words(command, tokens)
        if params is None or len(tokens) != len(command.words):
            continue
        if best is None or len(command.words) > len(best.command.words):
            best = Match(command, params)
    return best


def is_incomplete(tokens: list[str], commands: list[Command], mode: str,
                  dialect: str = "all") -> bool:
    """True when the tokens are a proper prefix of a command (it needs more words)."""
    if not tokens:
        return False
    for command in commands:
        if mode not in command.modes or not visible_in_dialect(command, dialect):
            continue
        if _match_words(command, tokens) is not None and len(tokens) < len(command.words):
            return True
    return False


def completion_candidates(
    tokens: list[str],
    commands: list[Command],
    mode: str,
    value_sources: dict[str, Callable[[str], list[str]]] | None = None,
    dialect: str = "all",
) -> list[tuple[str, str]]:
    """Completions for the last token: (text, help) pairs.

    ``tokens`` may end with an empty string to complete a fresh word.
    """
    if not tokens:
        tokens = [""]
    prefix, current = tokens[:-1], tokens[-1]

    # "help" completes command names (it takes no parameters): help sh ->
    # show, help show i -> interfaces, ip, ...
    if tokens[0] == "help" and (len(tokens) > 1 or current == ""):
        typed = tokens[1:-1]
        results: list[tuple[str, str]] = []
        seen: set[str] = set()
        for command in commands:
            if mode not in command.modes or not visible_in_dialect(command, dialect):
                continue
            literals = [word.literal for word in command.words]
            if len(typed) >= len(literals):
                continue
            if any(literal != token for literal, token in zip(literals, typed)):
                continue
            candidate = literals[len(typed)]
            if candidate and candidate.startswith(current) and candidate not in seen:
                seen.add(candidate)
                results.append((candidate, command.help))
        return sorted(results)
    sources = value_sources or {}
    results: list[tuple[str, str]] = []
    seen: set[str] = set()

    for command in commands:
        if mode not in command.modes or not visible_in_dialect(command, dialect):
            continue
        params = _match_words(command, prefix)
        if params is None or len(prefix) >= len(command.words):
            continue
        word = command.words[len(prefix)]
        if word.literal is not None:
            if word.literal.startswith(current) and word.literal not in seen:
                seen.add(word.literal)
                results.append((word.literal, word.help or command.help))
        elif word.param is not None:
            source = sources.get(word.param)
            if source is None:
                continue
            for value in source(current):
                if value.startswith(current) and value not in seen:
                    seen.add(value)
                    results.append((value, word.help))
    results.sort()
    return results


def commands_for(commands: list[Command], mode: str,
                 dialect: str = "all") -> list[Command]:
    return [command for command in commands
            if mode in command.modes and visible_in_dialect(command, dialect)]
