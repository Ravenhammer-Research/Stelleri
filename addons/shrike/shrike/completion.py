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
        if tokens and tokens[0] in ("set", "delete") \
                and modes.is_config(self.shell.mode):
            vocabulary = self.shell.schema_vocabulary()
            if vocabulary is not None:
                seen = {text for text, _ in candidates}
                candidates = candidates + [
                    candidate
                    for candidate in vocabulary.completion_candidates(tokens)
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
        if tokens and tokens[0] in ("set", "delete") \
                and modes.is_config(self.shell.mode):
            vocabulary = self.shell.schema_vocabulary()
            if vocabulary is not None:
                candidates += [
                    text for text, _ in vocabulary.completion_candidates(tokens)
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
