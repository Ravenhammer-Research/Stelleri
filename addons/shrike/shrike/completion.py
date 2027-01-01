"""prompt_toolkit integration: inline (dim) suggestions and tab completion."""

from __future__ import annotations

from . import commands as command_module
from . import modes


def tokenize(text: str) -> list[str]:
    """Splits a command line the way the parser does, keeping a trailing
    empty token so a completion after a space has something to attach to."""
    stripped = text.lstrip()
    if not stripped:
        return [""]
    tokens = stripped.split()
    if text.endswith(" "):
        tokens.append("")
    return tokens


def common_prefix(values: list[str]) -> str:
    if not values:
        return ""
    prefix = values[0]
    for value in values[1:]:
        while not value.startswith(prefix):
            prefix = prefix[:-1]
            if not prefix:
                return ""
    return prefix


def schema_candidates(shell, tokens: list[str]) -> list[tuple[str, str]]:
    """Schema-driven candidates beside the friendly grammar:
    set/delete paths in config modes, show paths in any mode
    (only once the qualified <module:node> form is started, so
    friendly show forms keep their own completion), and the
    same paths under ``help``."""
    verb_tokens = tokens
    if tokens and tokens[0] == "help":
        verb_tokens = tokens[1:]
    if not verb_tokens:
        return []
    verb = verb_tokens[0]
    if verb in ("set", "delete"):
        if not modes.is_config(shell.mode):
            return []
    elif verb == "show":
        if len(verb_tokens) > 2 and ":" not in verb_tokens[1]:
            return []
    else:
        return []
    vocabulary = shell.schema_vocabulary()
    if vocabulary is None:
        return []
    return vocabulary.completion_candidates(verb_tokens)


class ShrikeCompleter:
    """Tab completion over the CLI command tree."""

    def __init__(self, shell) -> None:
        self.shell = shell

    def get_completions(self, document, complete_event):
        from prompt_toolkit.completion import Completion

        tokens = tokenize(document.current_line_before_cursor)
        current = tokens[-1]
        candidates = command_module.completion_candidates(
            tokens, self.shell.commands, self.shell.mode, self.shell.value_sources
        )
        seen = {text for text, _ in candidates}
        candidates = candidates + [
            candidate
            for candidate in schema_candidates(self.shell, tokens)
            if candidate[0] not in seen
        ]
        for text, help_text in candidates:
            yield Completion(
                text,
                start_position=-len(current),
                display_meta=help_text,
            )

    async def get_completions_async(self, document, complete_event):
        # prompt_toolkit drives the async variant when one exists.
        for completion in self.get_completions(document, complete_event):
            yield completion


class ShrikeAutoSuggest:
    """Fish-style inline suggestion: the rest of the unique completion in
    dim text, falling back to history."""

    def __init__(self, shell) -> None:
        self.shell = shell

    def get_suggestion(self, buffer, document):
        from prompt_toolkit.auto_suggest import Suggestion

        tokens = tokenize(document.text)
        candidates = [
            text
            for text, _ in command_module.completion_candidates(
                tokens, self.shell.commands, self.shell.mode, self.shell.value_sources
            )
        ]
        candidates += [
            text for text, _ in schema_candidates(self.shell, tokens)
            if text not in candidates
        ]
        prefix = common_prefix(candidates)
        current = tokens[-1]
        if len(prefix) > len(current):
            return Suggestion(prefix[len(current):])
        return None

    async def get_suggestion_async(self, buffer, document):
        # prompt_toolkit drives the async variant when one exists.
        return self.get_suggestion(buffer, document)
