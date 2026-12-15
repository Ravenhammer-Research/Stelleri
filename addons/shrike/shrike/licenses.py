"""Copyright banner and third-party credits shown at startup."""

from __future__ import annotations

COPYRIGHT = "Stelleri - Copyright 2026 Ravenhammer Research. All rights reserved."

# (copyright holder, component) for everything bundled with Stelleri. Keep in
# sync with 3rdparty/ and the shrike dependencies.
CREDITS = [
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

# The FreeBSD copyright notice as printed by the base system.
FREEBSD_NOTICE = [
    "  FreeBSD base system:",
    "    Copyright (c) 1992-2026 The FreeBSD Project.",
    "    Copyright (c) 1979, 1980, 1983, 1986, 1988, 1989, 1991, 1992, 1993, 1994",
    "            The Regents of the University of California. All rights reserved.",
    "    FreeBSD is a registered trademark of The FreeBSD Foundation.",
]


def banner_lines() -> list[str]:
    lines = [COPYRIGHT]
    lines.extend(FREEBSD_NOTICE)
    width = max(len(holder) for holder, _ in CREDITS)
    for holder, components in CREDITS:
        lines.append(f"  {holder.ljust(width)}  {components}")
    return lines
