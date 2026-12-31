"""Which files of the project belong in a release. The panel asks the same about what it downloads, so this comes along in every kind of release.

The inventory of the Mac this is written on, and the rules of its owner, never do: a release goes to other people.
"""

from __future__ import annotations

from pathlib import Path

SUFFIXES = (".py", ".js", ".css", ".html", ".svg", ".json", ".swift", ".command")
RULE_CODE = ("inventory/schema.py", "inventory/privacy.py", "inventory/readonly.py")          # the first one needs the others


def wanted(name: str) -> bool:
    """Whether a file of the project belongs in a release, so that nothing is left out."""
    rel = Path(name)
    return rel.parts[:1] == ("control_panel",) and rel.suffix in SUFFIXES and not {"tests", "dist", ".claude"} & set(rel.parts) or name in RULE_CODE
