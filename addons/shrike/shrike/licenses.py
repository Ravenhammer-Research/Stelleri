"""Copyright banner and third-party credits shown at startup."""

from __future__ import annotations

COPYRIGHT = "Stelleri - Copyright 2026 Ravenhammer Research. All rights reserved."

# (copyright holder, component) for everything bundled with Stelleri. Keep in
# sync with 3rdparty/, FreeBSD base usage and the shrike dependencies.
CREDITS = [
    ("The FreeBSD Project", "FreeBSD base system"),
    ("Yann Collet", "xxHash"),
    ("CESNET", "libyang, libnetconf2"),
    ("Philip Hazel, University of Cambridge", "PCRE2"),
    ("Jonathan Slenders", "prompt_toolkit"),
    ("Wenzel Jakob", "pybind11"),
    ("Vincent Bernat", "lldpd"),
    ("Pavel Kalvoda", "libcbor"),
    ("Will McGugan", "rich"),
    ("Jeff Quast", "wcwidth"),
]


def banner_lines() -> list[str]:
    lines = [COPYRIGHT]
    width = max(len(holder) for holder, _ in CREDITS)
    for holder, components in CREDITS:
        lines.append(f"  {holder.ljust(width)}  {components}")
    return lines
