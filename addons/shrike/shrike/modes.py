"""CLI modes and their prompts."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Mode:
    name: str
    prompt: str
    parent: str | None


MODES: dict[str, Mode] = {
    "exec": Mode("exec", ">", None),
    "enable": Mode("enable", "#", "exec"),
    "config": Mode("config", "(config)#", "enable"),
    "config-if": Mode("config-if", "(config-if)#", "config"),
    "config-router": Mode("config-router", "(config-router)#", "config"),
}


def prompt(mode: str) -> str:
    return MODES[mode].prompt + " "


def parent(mode: str) -> str:
    """Mode to return to with ``exit`` (the mode itself at the top)."""
    return MODES[mode].parent or mode


def is_config(mode: str) -> bool:
    return mode.startswith("config")
