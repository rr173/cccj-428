"""Cross-role orchestration for one make-up examination round.

The source teaching points, the exam office and the test centres keep
separate durable directories and exchange only signed documents through a
:class:`lessonpack.mailbox.Mailbox`.  A centre can be disconnected while a
session runs: its attendance record is durable on the centre disk first and
is queued until the office is reachable, where the same ``request_id`` makes
re-delivery idempotent.

The session object is disposable: rebuild it from the same ``root`` and every
role replays its journal, restoring arrangements, pending placements,
credentials and actual attendance.
"""
from __future__ import annotations

import os

from .mailbox import Mailbox
from .makeup_centre import TestCentre
from .makeup_common import centre_endpoint, site_endpoint
from .makeup_office import MakeUpOffice
from .makeup_source import MakeupSource
from .model import SigningKey


class LocalSiteAdapter:
    """Office-side read view over one source site's own durable data."""

    def __init__(self, source: MakeupSource):
        self.source = source

    def course_code_of(self, package_id: str):
        return self.source.course_code_of(package_id)

    def archived_score(self, package_id: str, student_ref: str):
        return self.source.archived_score(package_id, student_ref)


class MakeUpSession:
    def __init__(self, root: str, sites: list | None = None,
                 office_id: str = "makeup-office-1"):
        self.root = os.path.abspath(root)
        os.makedirs(self.root, exist_ok=True)
        self.mail = Mailbox(self.root)
        self.office_id = office_id
        self.sites: dict[str, object] = {}
        self.sources: dict[str, MakeupSource] = {}
        self.centres: dict[str, TestCentre] = {}
        self.centre_keys: dict[str, SigningKey] = {}
        self.office: MakeUpOffice | None = None
        self.office_key = self._load_or_make_key("makeup-office.key")
        for site in sites or []:
            self.add_site(site)
        self._rebuild_office()
        self._wire()

    # -- durable keys ------------------------------------------------------
    def _key_path(self, name: str) -> str:
        return os.path.join(self.root, "keys", name)

    def _load_or_make_key(self, name: str) -> SigningKey:
        path = self._key_path(name)
        if os.path.exists(path):
            return SigningKey.load(path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        key = SigningKey.generate()
        key.save(path)
        return key

    # -- role construction -------------------------------------------------
    def add_site(self, site, score_providers=()) -> MakeupSource:
        self.sites[site.site_id] = site
        source = MakeupSource(site, score_providers)
        source.bind_office(self.office_id, self.office_key.public)
        self.sources[site.site_id] = source
        if self.office is not None:
            self.office.source_publics[site.site_id] = site.site_key.public
            self.office.adapters[site.site_id] = LocalSiteAdapter(source)
            self.office.known_sites.add(site.site_id)
        self.mail.register(site_endpoint(site.site_id),
                           lambda p, s=site.site_id: self._site_in(p, s))
        return source

    def add_centre(self, centre_id: str) -> TestCentre:
        key = self._load_or_make_key("centre-" + centre_id + ".key")
        self.centre_keys[centre_id] = key
        centre = TestCentre(centre_id,
                            os.path.join(self.root, "centre-" + centre_id),
                            key, self.office_key.public)
        self.centres[centre_id] = centre
        if self.office is not None:
            self.office.centre_publics[centre_id] = key.public
            self.office.known_sites.add(centre_id)
        self.mail.register(centre_endpoint(centre_id),
                           lambda p, c=centre_id: self._centre_in(p, c))
        return centre

    def _rebuild_office(self) -> MakeUpOffice:
        centre_pubs = {}
        keys_dir = os.path.join(self.root, "keys")
        if os.path.isdir(keys_dir):
            for name in sorted(os.listdir(keys_dir)):
                if name.startswith("centre-") and name.endswith(".key"):
                    cid = name[len("centre-"):-len(".key")]
                    centre_pubs[cid] = \
                        self._load_or_make_key(name).public
        adapters = {sid: LocalSiteAdapter(src)
                    for sid, src in self.sources.items()}
        self.office = MakeUpOffice(
            self.office_id, os.path.join(self.root, "office"),
            self.office_key,
            {sid: s.site_key.public for sid, s in self.sites.items()},
            centre_pubs, adapters,
            known_sites=set(self.sources) | set(centre_pubs))
        for cid, pub in centre_pubs.items():
            if cid not in self.centres:
                self.centres[cid] = TestCentre(
                    cid, os.path.join(self.root, "centre-" + cid),
                    self._load_or_make_key("centre-" + cid + ".key"),
                    self.office_key.public)
        return self.office

    def _wire(self) -> None:
        for site_id in self.sources:
            self.mail.register(site_endpoint(site_id),
                               lambda p, s=site_id: self._site_in(p, s))
        self.mail.register("office", self._office_in)
        for cid in self.centres:
            self.mail.register(centre_endpoint(cid),
                               lambda p, c=cid: self._centre_in(p, c))

    # -- mailbox handlers --------------------------------------------------
    def _office_in(self, payload: dict):
        kind = payload.get("kind")
        if kind == "makeup-registration":
            reply = self.office.receive_registration(payload)
            self.sources[payload["source_site"]].record_reply(reply)
            return reply
        if kind == "makeup-attendance":
            reply = self.office.record_attendance(payload)
            centre = self.centres[payload["centre_id"]]
            centre.note_office_reply(reply)
            return reply
        raise ValueError(f"unexpected office message {kind}")

    def _site_in(self, payload: dict, site_id: str):
        kind = payload.get("kind")
        if kind in ("makeup-registration-reply",):
            self.sources[site_id].record_reply(payload)
            return {"kind": "site-observed"}
        if kind == "makeup-credential":
            self.sources[site_id].record_credential(payload)
            return {"kind": "site-observed"}
        raise ValueError(f"unexpected site message {kind}")

    def _centre_in(self, payload: dict, centre_id: str):
        kind = payload.get("kind")
        if kind == "makeup-attendance-reply":
            self.centres[centre_id].note_office_reply(payload)
            return {"kind": "centre-observed"}
        raise ValueError(f"unexpected centre message {kind}")

    # -- link control ------------------------------------------------------
    def endpoint(self, name: str) -> str:
        if name in self.mail.handlers:
            return name
        for prefix in ("centre:", "site:"):
            if prefix + name in self.mail.handlers:
                return prefix + name
        if name == self.office_id or name == "office":
            return "office"
        return name

    def disconnect(self, name: str) -> None:
        self.mail.disconnect(self.endpoint(name))

    def connect(self, name: str, deliver: bool = True) -> int:
        return self.mail.connect(self.endpoint(name), deliver=deliver)

    def start(self, deliver: bool = True) -> None:
        for name in self.mail.handlers:
            self.mail.connected[name] = True
        if deliver:
            self.deliver()

    def deliver(self, endpoints=None, duplicates: bool = False) -> int:
        if endpoints is None:
            targets = [n for n, c in self.mail.connected.items() if c]
        else:
            targets = [self.endpoint(n) for n in endpoints]
        total = 0
        for name in targets:
            if self.mail.handlers.get(name) is None:
                continue
            total += self.mail.deliver_pending(name, duplicates=duplicates)
        return total

    def pending(self, endpoint: str) -> list[str]:
        return self.mail.pending_ids(self.endpoint(endpoint))

    # -- admin operations --------------------------------------------------
    def create_round(self, round_id: str, subjects: list,
                     request_id: str) -> dict:
        return self.office.create_round(request_id, round_id, subjects)

    def advance_clock(self, new_clock: int, request_id: str) -> dict:
        return self.office.advance_clock(request_id, new_clock)

    def add_session(self, session_no: str, subject_no: str, site_id: str,
                    start: int, end: int, seats: int,
                    request_id: str, replaces: str | None = None) -> dict:
        return self.office.add_session(request_id, session_no, subject_no,
                                       site_id, start, end, seats, replaces)

    def publish(self, request_id: str) -> dict:
        return self.office.publish(request_id)

    def suspend_and_replace(self, old_no: str, new_no: str, start: int,
                            end: int, seats: int, request_id: str) -> dict:
        return self.office.suspend_and_replace(
            request_id, old_no, new_no, start, end, seats)

    # -- registration flow -------------------------------------------------
    def register(self, site_id: str, round_id: str, student_ref: str,
                 packages: dict, reachable_sites: list, windows: list,
                 request_id: str) -> dict:
        source = self.sources[site_id]
        msg = source.registration_message(
            round_id, student_ref, packages, reachable_sites, windows,
            request_id)
        envelope = self.mail.send(site_endpoint(site_id), "office", msg)
        return envelope.get("result")

    # -- credentials --------------------------------------------------------
    def student_view(self, site_id: str, student_ref: str) -> dict:
        view = self.office.query_student(site_id, student_ref)
        source = self.sources[site_id]
        for entry in view["subjects"]:
            if entry.get("credential") is not None:
                source.record_credential(entry["credential"])
        return view

    # -- attendance flow ---------------------------------------------------
    def check_in(self, centre_id: str, credential: dict,
                 request_id: str, clock: int | None = None) -> dict:
        """Centre signs durably, then the office journals the check-in."""
        centre = self.centres[centre_id]
        clock = self.office.clock if clock is None else clock
        msg = centre.register_attendance(credential, request_id, clock)
        envelope = self.mail.send(centre_endpoint(centre_id), "office", msg)
        return envelope.get("result")

    def flush_centre(self, centre_id: str) -> int:
        """Deliver attendance records queued while the office was down."""
        return self.mail.deliver_pending("office")

    # -- queries ------------------------------------------------------------
    def query_session(self, session_no: str) -> dict:
        return self.office.query_session(session_no)

    def pending_placement(self) -> dict:
        return self.office.pending_placement()

    def overview(self) -> dict:
        return self.office.overview()
