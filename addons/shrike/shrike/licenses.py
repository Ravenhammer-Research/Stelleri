"""Copyright banner and license summary shown at startup."""

from __future__ import annotations

COPYRIGHT = "Stelleri - Copyright 2026 Ravenhammer Research. All rights reserved."

# (component, license). Keep in sync with 3rdparty/ and compat/.
COMPONENTS = [
    ("FreeBSD base system", "BSD-2-Clause"),
    ("libyang", "BSD-3-Clause"),
    ("libnetconf2", "BSD-3-Clause"),
    ("lldpd (OpenLLDP)", "ISC"),
    ("libcbor", "MIT"),
    ("xxHash", "BSD-2-Clause"),
    ("PCRE2", "BSD-3-Clause"),
    ("pybind11", "BSD-3-Clause"),
    ("prompt_toolkit", "BSD-3-Clause"),
    ("rich", "MIT"),
    ("wcwidth", "MIT"),
    ("OpenZFS headers", "CDDL-1.0"),
]


def banner_lines() -> list[str]:
    lines = [COPYRIGHT]
    width = max(len(name) for name, _ in COMPONENTS)
    for name, license_name in COMPONENTS:
        lines.append(f"  {name.ljust(width)}  {license_name}")
    lines.append("")
    lines.append("  This software includes components under the licenses above.")
    lines.append("  Full license texts are distributed with their sources.")
    return lines
