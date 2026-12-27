"""Shrike - the Stelleri shell.

A login shell that speaks the configuration CLI of Stelleri instances:
one grammar borrowing the best spellings from Cisco IOS, Junos, VyOS
and vtysh, inventing its own where none of them fit. There are no
per-vendor dialects to select.
"""

from pathlib import Path
import sys

__version__ = "0.1.0"

# Dependencies are git subtree imports; when running from the source tree
# they are not installed, so their roots are added to sys.path here.
_VENDORED = {
    "prompt_toolkit": Path(__file__).resolve().parent.parent / "3rdparty" / "prompt_toolkit" / "src",
    "wcwidth": Path(__file__).resolve().parent.parent / "3rdparty" / "wcwidth",
    "rich": Path(__file__).resolve().parent.parent / "3rdparty" / "rich",
}
for _path in _VENDORED.values():
    if _path.is_dir() and str(_path) not in sys.path:
        sys.path.insert(0, str(_path))
