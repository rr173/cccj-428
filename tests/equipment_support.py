"""Fixtures for equipment lending / transfer tests: three isolated points."""
from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lessonpack.equipment_session import EquipmentSession  # noqa: E402
from lessonpack.model import SigningKey  # noqa: E402

SITE_IDS = ("site-a", "site-b", "site-c")
ROSTERS = {
    "site-a": {"A1", "A2", "A3"},
    "site-b": {"B1", "B2"},
    "site-c": {"C1"},
}


class EquipmentWorld:
    def __init__(self, tmp: str | None = None):
        self.tmp = tmp or tempfile.mkdtemp(prefix="equip-")
        self.site_keys = {sid: self._key("site-" + sid) for sid in SITE_IDS}
        self.main_key = self._key("main")
        self.sess = self.new_session()

    def _key(self, name: str) -> SigningKey:
        path = os.path.join(self.tmp, "keys", name + ".key")
        if os.path.exists(path):
            return SigningKey.load(path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        key = SigningKey.generate()
        key.save(path)
        return key

    def new_session(self, subdir: str = "pool",
                    deliver: bool = True) -> EquipmentSession:
        sess = EquipmentSession(
            os.path.join(self.tmp, subdir), self.site_keys, self.main_key,
            site_rosters=ROSTERS, office_id="equipment-office-1")
        sess.start(deliver=False)
        # Announce every registration already on the main-school journal.
        for reg in sess.office.registrations.values():
            sess.announce_registration(reg)
        if deliver:
            sess.deliver()
        return sess

    def reopen_session(self, subdir: str = "pool") -> EquipmentSession:
        """Rebuild every role from disk, as after a process restart."""
        return self.new_session(subdir)
