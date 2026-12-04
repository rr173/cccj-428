"""Cross-role orchestration for blind external grading.

Roles live in separate persistent directories and talk only through
:class:`lessonpack.mailbox.Mailbox`.  Each can be disconnected; queued
messages can later be delivered in any order, twice, or one at a time.

A session object may be discarded and rebuilt from the same ``root``; all
three roles reload their journals, so unfinished work continues and replaying
the same operation neither consumes extra capacity nor records a second
official score.
"""
from __future__ import annotations

import os

from .mailbox import Mailbox
from .model import SigningKey
from .review_common import teacher_endpoint, site_endpoint
from .review_office import ExamOffice
from .review_source import GradingSource
from .review_teacher import ExternalTeacher

OFFICE = "office"


class GradingSession:
    def __init__(self, root: str, sites: list, office_id: str = "office-1",
                 batch_id: str = "B1", max_score: int = 100,
                 teacher_capacity: int = 4):
        self.root = os.path.abspath(root)
        os.makedirs(self.root, exist_ok=True)
        self.mail = Mailbox(self.root)
        self.office_id = office_id
        self.batch_id = batch_id
        self.max_score = max_score
        self.teacher_capacity = teacher_capacity
        self.sites: dict[str, object] = {}
        self.sources: dict[str, GradingSource] = {}
        self.teachers: dict[str, ExternalTeacher] = {}
        self.office_key = self._load_or_make_key("office.key")
        self.teacher_keys: dict[str, SigningKey] = {}
        for s in sites:
            self.add_site(s)
        self.office = None
        self._rebuild_office()
        self._wire()

    # -- durable keys ------------------------------------------------------
    def _key_path(self, name: str) -> str:
        return os.path.join(self.root, "keys", name)

    def _load_or_make_key(self, name: str) -> SigningKey:
        path = self._key_path(name)
        if os.path.exists(path):
            return SigningKey.load(path)
        key = SigningKey.generate()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        key.save(path)
        return key

    def office_public(self) -> bytes:
        return self.office_key.public

    # -- role construction -------------------------------------------------
    def add_site(self, site) -> GradingSource:
        self.sites[site.site_id] = site
        src = GradingSource(site, self.batch_id, self.max_score)
        src.bind_office(self.office_id, self.office_key.public)
        self.sources[site.site_id] = src
        return src

    def add_teacher(self, teacher_id: str) -> ExternalTeacher:
        key = self._load_or_make_key("teacher-" + teacher_id + ".key")
        self.teacher_keys[teacher_id] = key
        t = ExternalTeacher(teacher_id,
                            os.path.join(self.root, "teacher-" + teacher_id),
                            key, self.office_key.public)
        self.teachers[teacher_id] = t
        if self.office is None:
            self._rebuild_office()
        else:
            self.office.teacher_publics[teacher_id] = key.public
        self.mail.register(teacher_endpoint(teacher_id),
                           lambda p, tid=teacher_id: self._teacher_in(p, tid))
        return t

    def _rebuild_office(self) -> ExamOffice:
        """Create/reload the office; teacher keys come from durable files."""
        teacher_pubs = {}
        keys_dir = os.path.join(self.root, "keys")
        if os.path.isdir(keys_dir):
            for name in sorted(os.listdir(keys_dir)):
                if name.startswith("teacher-") and name.endswith(".key"):
                    tid = name[len("teacher-"):-len(".key")]
                    teacher_pubs[tid] = self._load_or_make_key(name).public
        self.office = ExamOffice(
            self.office_id, os.path.join(self.root, "office"),
            self.office_key,
            {s_id: s.site_key.public for s_id, s in self.sites.items()},
            teacher_pubs)
        if not os.path.exists(os.path.join(self.root, "office",
                                           "office.jsonl")):
            self.office.set_batch(self.batch_id, self.max_score,
                                  self.teacher_capacity)
        for tid in teacher_pubs:
            if tid not in self.teachers:
                self.teachers[tid] = ExternalTeacher(
                    tid, os.path.join(self.root, "teacher-" + tid),
                    self._load_or_make_key("teacher-" + tid + ".key"),
                    self.office_key.public)
        return self.office

    # -- wiring ------------------------------------------------------------
    def _wire(self) -> None:
        for site_id in self.sources:
            self.mail.register(site_endpoint(site_id),
                               lambda p, s=site_id: self._site_in(p, s))
        self.mail.register(OFFICE, self._office_in)
        for t_id in self.teachers:
            self.mail.register(teacher_endpoint(t_id),
                               lambda p, tid=t_id: self._teacher_in(p, tid))

    def _site_in(self, payload: dict, site_id: str):
        # Claims are request/response: the caller gets the reply directly and
        # applies it.  A queued claim still produces a reply for replay.
        if payload.get("kind") == "claim-reply":
            return {"kind": "claim-reply-observed"}
        raise ValueError(f"unexpected site message {payload.get('kind')}")

    def _office_in(self, payload: dict):
        kind = payload.get("kind")
        if kind == "paper-handoff":
            reply = self.office.receive_handoff(payload)
            self.sources[payload["source_site"]].record_handoff_reply(reply)
            return reply
        if kind == "teacher-score":
            reply = self.office.receive_score(payload)
            if reply.get("accepted"):
                self.teachers[payload["teacher"]].note_callback_acked(
                    payload["assignment_id"])
            return reply
        if kind == "stop-ack":
            reply = self.office.receive_stop_ack(payload)
            if reply.get("duplicate") is False:
                self._deliver_replacement(payload["assignment_id"])
            return reply
        if kind == "score-claim":
            reply = self.office.answer_claim(payload)
            # A claim that was queued while the site was down is answered
            # here; persist the result on the source's own disk immediately.
            self.sources[payload["source_site"]].accept_claim_reply(reply)
            return reply
        raise ValueError(f"unexpected office message {kind}")

    def _teacher_in(self, payload: dict, teacher_id: str):
        kind = payload.get("kind")
        t = self.teachers[teacher_id]
        if kind == "teacher-assignment":
            return t.receive_assignment(payload)
        if kind == "stop-request":
            ack = t.receive_stop(payload)
            self.mail.send(teacher_endpoint(teacher_id), OFFICE, ack)
            return ack
        raise ValueError(f"unexpected teacher message {kind}")

    # -- link control ------------------------------------------------------
    def endpoint(self, name: str) -> str:
        """Accept a role id (``t1``, ``site-a``, ``office``) or an endpoint."""
        if name in self.mail.handlers:
            return name
        for prefix in ("teacher:", "site:", "office:"):
            if prefix + name in self.mail.handlers:
                return prefix + name
        return name

    def disconnect(self, name: str) -> None:
        self.mail.disconnect(self.endpoint(name))

    def connect(self, name: str, deliver: bool = True) -> int:
        return self.mail.connect(self.endpoint(name), deliver=deliver)

    def start(self, endpoints: list[str] | None = None,
              deliver: bool = True) -> None:
        for name in endpoints or list(self.mail.handlers):
            self.mail.register(name, self.mail.handlers[name], connected=True)
        if deliver:
            self.deliver()

    def deliver(self, endpoints: list[str] | None = None,
                order: list[str] | None = None,
                duplicates: bool = False) -> int:
        """Deliver queues.  Explicit endpoints are delivered even if their
        link was marked down (tests use this to model late arrivals)."""
        if endpoints is None:
            targets = [n for n, c in self.mail.connected.items() if c]
            require_up = True
        else:
            targets = [self.endpoint(n) for n in endpoints]
            require_up = False
        total = 0
        for name in targets:
            if self.mail.handlers.get(name) is None:
                continue
            if require_up and not self.mail.connected.get(name):
                continue
            total += self.mail.deliver_pending(name, order=order,
                                               duplicates=duplicates)
        return total

    def deliver_one(self, endpoint: str, msg_id: str) -> int:
        return self.mail.deliver_pending(self.endpoint(endpoint),
                                         only=[msg_id])

    def pending(self, endpoint: str) -> list[str]:
        return self.mail.pending_ids(self.endpoint(endpoint))

    # -- flows -------------------------------------------------------------
    def handoff_package(self, site_id: str, package_id: str) -> dict[str, str]:
        """Hand off every durable submission of a fully collected package.

        If the office is reachable the codes come back immediately; if it is
        down the messages queue and codes appear after :meth:`deliver`
        (see :meth:`blind_codes`).
        """
        src = self.sources[site_id]
        codes = {}
        for ref in src.eligible_refs(package_id):
            msg = src.handoff_message(package_id, ref)
            self.mail.send(site_endpoint(site_id), OFFICE, msg)
            rec = src.handoffs.get((package_id, ref))
            if rec is not None:
                codes[ref] = rec["blind_code"]
        return codes

    def blind_codes(self, site_id: str, package_id: str,
                    refs: list[str] | None = None) -> dict[str, str]:
        """Blind codes the source has learned so far (after delivery)."""
        src = self.sources[site_id]
        refs = refs if refs is not None else src.eligible_refs(package_id)
        out = {}
        for ref in refs:
            rec = src.handoffs.get((package_id, ref))
            if rec is not None:
                out[ref] = rec["blind_code"]
        return out

    def assign_and_send(self, blind_code: str, teacher_id: str,
                        msg_id: str | None = None,
                        batch_id: str | None = None) -> dict:
        """Assign a paper and queue its (privacy-checked) envelope."""
        aid = self.office.assign(batch_id or self.batch_id, blind_code,
                                 teacher_id, msg_id=msg_id)
        env = self.office.assignment_envelope(aid["assignment_id"])
        self.mail.send(OFFICE, teacher_endpoint(teacher_id), env)
        return aid

    def teacher_score(self, teacher_id: str, assignment_id: str, score: int,
                      msg_id: str | None = None) -> dict:
        """Register durably on the teacher; queue the callback."""
        msg = self.teachers[teacher_id].register_score(
            assignment_id, score, msg_id=msg_id)
        self.mail.send(teacher_endpoint(teacher_id), OFFICE, msg)
        return msg

    def transfer(self, blind_code: str, new_teacher: str,
                 msg_id: str | None = None) -> dict:
        """Start a replacement and queue its stop request + stand-in work."""
        new = self.office.start_transfer(blind_code, new_teacher,
                                         msg_id=msg_id)
        old_id = new["supersedes"]
        stop = self.office.stop_request(old_id)
        self.mail.send(OFFICE, teacher_endpoint(self.assignments_teacher(old_id)),
                       stop)
        env = self.office.assignment_envelope(new["assignment_id"])
        self.mail.send(OFFICE, teacher_endpoint(new_teacher), env)
        return new

    def assignments_teacher(self, assignment_id: str) -> str:
        return self.office.assignments[assignment_id]["teacher"]

    def _deliver_replacement(self, old_assignment_id: str) -> None:
        """Queue the replacement's work once the old stop was confirmed."""
        old = self.office.assignments.get(old_assignment_id)
        if old is None:
            return
        repl = self.office.assignments.get(old.get("superseded_by"))
        if repl is None:
            return
        env = self.office.assignment_envelope(repl["assignment_id"])
        self.mail.send(OFFICE, teacher_endpoint(repl["teacher"]), env)

    def withdraw(self, assignment_id: str, reason: str = "teacher left") -> dict:
        return self.office.withdraw(assignment_id, reason)

    def withdraw_teacher(self, teacher_id: str, reason: str = "teacher left"
                         ) -> list[str]:
        """A teacher exits: every still-open unscored assignment is released."""
        released = []
        for aid, a in list(self.office.assignments.items()):
            if a["teacher"] == teacher_id and a["state"] == "open" and \
                    not a["official"]:
                self.office.withdraw(aid, reason)
                released.append(aid)
        return released

    def claim_score(self, site_id: str, package_id: str,
                    student_ref: str) -> dict | None:
        src = self.sources[site_id]
        msg = src.claim_message(package_id, student_ref)
        env = self.mail.send(site_endpoint(site_id), OFFICE, msg)
        reply = env.get("result")
        if reply is None:
            return None
        return src.accept_claim_reply(reply)

    def deliver_claims(self, endpoints: list[str] | None = None) -> int:
        """Deliver queued claims and feed their replies back to the source."""
        total = 0
        for name in endpoints or [OFFICE]:
            for envelope in self.mail.pending(name):
                payload = envelope["payload"]
                if payload.get("kind") != "score-claim":
                    continue
                self._office_in(payload)
                self.mail.reset_msg(name, envelope["msg_id"])
                total += 1
        return total

    def claim_all(self, site_id: str, package_id: str,
                  refs: list[str] | None = None) -> dict[str, dict]:
        """Claim archived scores for every student of a package."""
        src = self.sources[site_id]
        out = {}
        for ref in refs if refs is not None else src.eligible_refs(
                package_id):
            rec = self.claim_score(site_id, package_id, ref)
            if rec is not None:
                out[ref] = src.score_for(package_id, ref)
        return out

    # -- restart -----------------------------------------------------------
    def restart_site(self, site) -> None:
        """Rebind a source site object rebuilt from its own disk."""
        self.add_site(site)
        self._rebuild_office()
        self._wire()

    def status(self) -> dict:
        return {"batch": self.office.batch_overview(self.batch_id),
                "teachers": {t: [self.office.assignments[a]["state"]
                                 for a in self.office.teacher_workload(
                                     t, self.batch_id)]
                             for t in self.teachers}}
