"""Named sets of skills and servers. A setup only remembers which items it holds, never their keys or contents."""

from __future__ import annotations

import json
import re
import secrets
from typing import Any

from .paths import P, Shared, private_dir, set_aside, write_private

FIELDS = ("kind", "name", "id", "path")


class Setups:
    @property
    def _file(self):
        return P.state / "setups.json"

    _busy = Shared("setups")                              # two open panels must not write over each other's changes

    def all(self) -> list[dict[str, Any]]:
        return self._read()[0]

    def _read(self) -> tuple[list[dict[str, Any]], bool]:
        """The setups that can be read, and whether the file held anything else."""
        try:
            data = json.loads(self._file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return [], False
        except (OSError, ValueError):
            return [], True
        good = [s for s in data if _fine(s)] if isinstance(data, list) else []
        return good, not isinstance(data, list) or len(good) != len(data)

    def get(self, setup_id: str) -> dict[str, Any] | None:
        return next((s for s in self.all() if s["id"] == setup_id), None)

    def _sure(self) -> tuple[list[dict[str, Any]], bool]:
        """Read once, for a change. When the file is there but can't be opened, nothing is written: its setups would be lost."""
        try:
            self._file.read_bytes()
        except FileNotFoundError:
            pass
        except OSError as error:
            raise ValueError(f"Your setups can’t be read right now ({error.strerror}), so nothing was changed") from error
        return self._read()

    def _write(self, data: list[dict[str, Any]], odd: bool) -> None:
        private_dir(P.state)
        if odd:                                           # what can't be read is not thrown away
            set_aside(self._file)
        write_private(self._file, json.dumps(sorted(data, key=lambda s: s["name"].lower()), indent=1, ensure_ascii=False))

    def save(self, name: str, places: list[dict[str, Any]], setup_id: str | None = None, stay: list[int] | None = None) -> dict[str, Any]:
        """`stay` are the items of the setup, by number, that are not here right now and are kept as they are."""
        with self._busy:
            return self._save(name, places, setup_id, stay or [])

    def _save(self, name: str, places: list[dict[str, Any]], setup_id: str | None, stay: list[int]) -> dict[str, Any]:
        name = re.sub(r"\s+", " ", name).strip()[:80]
        now, odd = self._sure()
        rest, old = [s for s in now if s["id"] != setup_id], next((s["items"] for s in now if s["id"] == setup_id), [])
        kept = [item for n, item in enumerate(old) if n in stay and not any(p["id"] == item["id"] for p in places)]
        if not name:
            raise ValueError("Give the setup a name")
        if any(s["name"].lower() == name.lower() for s in rest):
            raise ValueError(f"There is already a setup called {name}")
        if not places and not kept:
            raise ValueError("Choose at least one skill or server")
        setup = {"id": setup_id or secrets.token_hex(6), "name": name, "items": [*kept, *({k: p[k] for k in FIELDS} for p in places)]}
        self._write([*rest, setup], odd)
        return setup

    def delete(self, setup_id: str) -> None:
        with self._busy:
            now, odd = self._sure()
            self._write([s for s in now if s["id"] != setup_id], odd)


def _fine(setup: Any) -> bool:
    return isinstance(setup, dict) and all(isinstance(setup.get(k), str) for k in ("id", "name")) and isinstance(setup.get("items"), list) \
        and all(isinstance(i, dict) and all(isinstance(i.get(k), str) for k in FIELDS) for i in setup["items"])


def resolve(item: dict[str, Any], places: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The copy a setup means: the one it was saved from. Another one with the same name can be something else."""
    return next((p for p in places if p["id"] == item["id"] and p["kind"] == item["kind"] and p["status"] in ("ok", "off")), None)
