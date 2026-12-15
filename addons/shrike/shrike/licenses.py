"""Copyright banner and third-party credits shown at startup."""

from __future__ import annotations

COPYRIGHT = ("[blue on grey11]Stelleri[/] - Copyright (c) 2024-2026 Ravenhammer Research. All rights reserved.")

# (component, copyright notices as written by the upstream license files) for
# the C libraries bundled with Stelleri. Keep in sync with 3rdparty/.
CREDITS = [
    ("xxHash", ["Copyright (c) 2012-2021 Yann Collet"]),
    ("libyang", ["Copyright (c) 2015-2025, CESNET"]),
    ("libnetconf2", ["Copyright (c) 2015-2020, CESNET"]),
    ("PCRE2", [
        "Copyright (c) 1997-2007 University of Cambridge",
        "Copyright (c) 2007-2024 Philip Hazel",
        "Copyright (c) 2010-2024 Zoltan Herczeg",
    ]),
    ("lldpd", ["Copyright (c) 2008-2017, Vincent Bernat <vincent@bernat.im>"]),
    ("libcbor", ["Copyright (c) 2014-2026 Pavel Kalvoda"]),
]


def banner_lines() -> list[str]:
    lines = [COPYRIGHT]
    width = max(len(name) for name, _ in CREDITS)
    for name, notices in CREDITS:
        for index, notice in enumerate(notices):
            label = name.ljust(width) if index == 0 else " " * width
            lines.append(f"  {label}  {notice}")
    return lines
