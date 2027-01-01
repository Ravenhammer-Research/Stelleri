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


@dataclass(frozen=True)
class Command:
    words: tuple[Word, ...]
    handler: Handler
    modes: frozenset[str]
    help: str = ""
    example: str = ""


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


def parse(tokens: list[str], commands: list[Command], mode: str) -> Match | None:
    """Finds the command matching all tokens exactly."""
    best: Match | None = None
    for command in commands:
        if mode not in command.modes:
            continue
        params = _match_words(command, tokens)
        if params is None or len(tokens) != len(command.words):
            continue
        if best is None or len(command.words) > len(best.command.words):
            best = Match(command, params)
    return best


def is_incomplete(tokens: list[str], commands: list[Command], mode: str) -> bool:
    """True when the tokens are a proper prefix of a command (it needs more words)."""
    if not tokens:
        return False
    for command in commands:
        if mode not in command.modes:
            continue
        if _match_words(command, tokens) is not None and len(tokens) < len(command.words):
            return True
    return False


def completion_candidates(
    tokens: list[str],
    commands: list[Command],
    mode: str,
    value_sources: dict[str, Callable[[str], list[str]]] | None = None,
) -> list[tuple[str, str]]:
    """Completions for the last token: (text, help) pairs.

    ``tokens`` may end with an empty string to complete a fresh word.
    """
    if not tokens:
        tokens = [""]
    prefix, current = tokens[:-1], tokens[-1]

    # "help" completes command names: help sh -> show, help show
    # i -> interfaces, ip, ... Parameters are not typed in a help
    # path (help wireless interface net -> network), but a typed
    # parameter value still aligns (help wireless interface wlan0
    # net -> network).
    if tokens[0] == "help" and (len(tokens) > 1 or current == ""):
        typed = tokens[1:-1]
        results: list[tuple[str, str]] = []
        seen: set[str] = set()
        for command in commands:
            if mode not in command.modes:
                continue
            candidates = []
            literals = [word.literal for word in command.words
                        if word.literal is not None]
            if literals[:len(typed)] == typed \
                    and len(typed) < len(literals):
                candidates.append(literals[len(typed)])
            if _match_words(command, typed) is not None \
                    and len(typed) < len(command.words):
                word = command.words[len(typed)]
                if word.literal is not None:
                    candidates.append(word.literal)
            for candidate in candidates:
                if candidate.startswith(current) \
                        and candidate not in seen:
                    seen.add(candidate)
                    results.append((candidate, command.help))
        return sorted(results)
    sources = value_sources or {}
    results: list[tuple[str, str]] = []
    seen: set[str] = set()

    for command in commands:
        if mode not in command.modes:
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


def commands_for(commands: list[Command], mode: str) -> list[Command]:
    return [command for command in commands if mode in command.modes]


def help_matches(command: Command, words: list[str],
                 skip_params: bool) -> bool:
    """True when help ``words`` name a prefix of ``command``.

    With ``skip_params`` the words are the command's literals only
    (``help wireless interface network`` -- the <interface> and
    <ssid> parameters are not typed). Without it, parameters
    consume one word each, which is how an incomplete typed line
    carrying real values (``set interfaces interface em0
    description``) finds its help.
    """
    if skip_params:
        literals = [word.literal for word in command.words
                    if word.literal is not None]
        return literals[:len(words)] == words
    return _match_words(command, words) is not None


def help_selection(commands: list[Command], mode: str,
                   words: list[str]) -> list[Command]:
    """Commands ``help <words>`` (or an incomplete line) selects:
    literal-only matches first, then parameter-consuming ones."""
    available = commands_for(commands, mode)
    selected = [command for command in available
                if help_matches(command, words, skip_params=True)]
    if selected:
        return selected
    return [command for command in available
            if help_matches(command, words, skip_params=False)]
