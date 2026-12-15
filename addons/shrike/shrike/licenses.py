"""Copyright banner and license summary shown at startup."""

from __future__ import annotations

COPYRIGHT = "Stelleri - Copyright 2026 Ravenhammer Research. All rights reserved."

# One entry per license, listing the bundled components it covers. Keep in
# sync with 3rdparty/, compat/ and the shrike dependencies.
LICENSES = [
    ("BSD-2-Clause", ["FreeBSD base system", "xxHash"]),
    ("BSD-3-Clause", ["libyang (CESNET)", "libnetconf2 (CESNET)", "PCRE2",
                      "prompt_toolkit", "pybind11"]),
    ("ISC", ["lldpd (OpenLLDP)"]),
    ("MIT", ["libcbor", "rich", "wcwidth"]),
    ("CDDL-1.0", ["OpenZFS headers"]),
]


def banner_lines() -> list[str]:
    lines = [COPYRIGHT]
    for license_name, components in LICENSES:
        lines.append(f"  {license_name}: {', '.join(components)}")
    lines.append("  Full license texts are distributed with their sources.")
    return lines
