"""Exam-office side of the make-up examination round.

The office owns one make-up round at a time on its own append-only journal:

* subjects (matching original lesson-package course codes) with pass marks;
* exam sessions at teaching points with half-open ``[start, end)`` windows;
* a monotonic, forward-only round clock;
* source-site registrations validated against formally archived scores;
* exactly one official arrangement, then one re-arrangement per disruption;
* per-subject check-in credentials and the authoritative seat-attendance roll;
* a durable request ledger: a re-sent ``request_id`` returns the result stored
  at the time, while the same id with different content is refused.

Arrangement rule (initial publication and every disruption re-arrangement):
an arranged student must have *every* needed subject placed or occupies no new
seat at all; the office maximises the number of fully arranged students, then
prefers earlier accepted registrations, and for an identical selected set
compares students in acceptance order and subjects in subject order, choosing
the earlier-starting session (ties broken by session number).
"""
from __future__ import annotations

import os
from collections import defaultdict

from .canonical import digest_obj
from .model import (
    ConflictError, IntegrityError, SecurityViolation, SigningKey,
    append_jsonl_durable, now_ms, read_jsonl,
)
from .makeup_common import (
    ATTENDANCE, ATTENDANCE_REPLY, CREDENTIAL, REGISTRATION,
    REGISTRATION_REPLY, ROLE_CENTRE, ROLE_OFFICE, ROLE_SITE,
    R_ARRANGED, R_PENDING, R_REARRANGED, R_STILL_UNPLACED,
    R_UNPLACED, S_OPEN, S_SUSPENDED, credential_id, is_int, overlap,
    verify,
)


def reg_key(site_id: str, student_ref: str) -> str:
    return site_id + "\x1f" + student_ref


def split_key(key: str) -> tuple[str, str]:
    site_id, _, student_ref = key.partition("\x1f")
    return site_id, student_ref


class MakeUpOffice:
    def __init__(self, office_id: str, root: str, signing_key: SigningKey,
                 source_publics: dict[str, bytes],
                 centre_publics: dict[str, bytes],
                 site_adapters: dict, known_sites: list[str] | None = None):
        self.office_id = office_id
        self.root = os.path.abspath(root)
        self.key = signing_key
        self.source_publics = dict(source_publics)
        self.centre_publics = dict(centre_publics)
        self.adapters = dict(site_adapters)
        self.known_sites = set(known_sites) if known_sites is not None \
            else set(site_adapters) | set(centre_publics)
        os.makedirs(self.root, exist_ok=True)
        self.round_id: str | None = None
        self.subjects: dict[str, dict] = {}
        self.sessions: dict[str, dict] = {}
        self.used_session_nos: set[str] = set()
        self.registrations: dict[str, dict] = {}
        self.reg_order: list[str] = []
        self.placement: dict[str, dict[str, str]] = {}
        self.seats: dict[str, set[str]] = {}
        self.attendance: dict[tuple[str, str], dict] = {}
        self.requests: dict[str, dict] = {}
        self.clock = 0
        self.published = False
        self.publication_no = 0
        self._reg_seq = 0
        self._lock = self._new_lock()
        self._load()

    @staticmethod
    def _new_lock():
        import threading
        return threading.RLock()

    # -- persistence -------------------------------------------------------
    def _journal(self) -> str:
        return os.path.join(self.root, "makeup-office.jsonl")

    def _load(self) -> None:
        for rec in read_jsonl(self._journal()):
            self._replay(rec)

    def _commit(self, rec: dict) -> None:
        append_jsonl_durable(self._journal(), rec)
        self._replay(rec)

    def _replay(self, rec: dict) -> None:
        kind = rec["kind"]
        if kind == "request":
            self.requests[rec["request_id"]] = {
                "digest": rec["digest"], "response": rec["response"]}
            return
        if kind == "round":
            if self.round_id is not None and self.round_id != rec["round_id"]:
                raise IntegrityError("two rounds on one office journal")
            self.round_id = rec["round_id"]
            for s in rec["subjects"]:
                self.subjects[s["subject_no"]] = dict(s)
            return
        if kind == "clock":
            self.clock = rec["clock"]
            return
        if kind == "session":
            no = rec["session_no"]
            if no in self.sessions:
                raise IntegrityError("session number reused in journal")
            self.used_session_nos.add(no)
            self.sessions[no] = {
                "session_no": no, "subject_no": rec["subject_no"],
                "site_id": rec["site_id"], "start": rec["start"],
                "end": rec["end"], "seats": rec["seats"],
                "state": S_OPEN, "replaces": rec.get("replaces"),
                "replaced_by": None, "added_at": rec.get("at", 0)}
            if rec.get("replaces"):
                old = self.sessions.get(rec["replaces"])
                if old is not None:
                    old["replaced_by"] = no
            return
        if kind == "session-state":
            s = self.sessions[rec["session_no"]]
            s["state"] = rec["state"]
            return
        if kind == "registration":
            key = reg_key(rec["source_site"], rec["student_ref"])
            self.registrations[key] = {
                "key": key, "source_site": rec["source_site"],
                "student_ref": rec["student_ref"],
                "packages": dict(rec["packages"]),
                "needed": list(rec["needed"]),
                "reachable_sites": list(rec["reachable_sites"]),
                "windows": [dict(w) for w in rec["windows"]],
                "state": rec["state"], "seq": rec["seq"],
                "request_id": rec["request_id"]}
            if key not in self.reg_order:
                self.reg_order.append(key)
            self._reg_seq = max(self._reg_seq, rec["seq"])
            return
        if kind in ("publish", "rearrange"):
            self.published = True
            self.publication_no = rec["no"]
            self.placement = {k: dict(v) for k, v in rec["placements"].items()}
            for key, state in rec["states"].items():
                self.registrations[key]["state"] = state
            self._rebuild_seats()
            return
        if kind == "attendance":
            key = reg_key(rec["source_site"], rec["student_ref"])
            self.attendance[(rec["session_no"], key)] = {
                "credential_id": rec["credential_id"],
                "clock": rec["clock"], "request_id": rec["request_id"],
                "at": rec.get("at", 0)}
            return
        raise IntegrityError(f"foreign make-up journal record {kind!r}")

    def _rebuild_seats(self) -> None:
        self.seats = defaultdict(set)
        for key, subjects in self.placement.items():
            for sess_no in subjects.values():
                # Placements never reference suspended sessions, but keep the
                # guard so a damaged journal cannot inflate a voided roll.
                if self.sessions.get(sess_no, {}).get("state") == S_OPEN:
                    self.seats[sess_no].add(key)

    def _remember_request(self, request_id: str, digest: str,
                         response: dict) -> None:
        self._commit({"kind": "request", "request_id": request_id,
                      "digest": digest, "response": response, "at": now_ms()})

    def _replay_or_conflict(self, request_id: str, digest: str):
        prior = self.requests.get(request_id)
        if prior is None:
            return None
        if prior["digest"] != digest:
            raise ConflictError(
                f"request_id {request_id!r} reused with different content")
        return prior["response"]

    # -- round setup -------------------------------------------------------
    def create_round(self, request_id: str, round_id: str,
                     subjects: list[dict]) -> dict:
        """Create the round with its subjects and per-subject pass marks."""
        with self._lock:
            digest = digest_obj({"round_id": round_id, "subjects": subjects})
            cached = self._replay_or_conflict(request_id, digest)
            if cached is not None:
                return cached
            if self.round_id is not None:
                raise ConflictError("a round already exists on this office")
            clean = []
            seen = set()
            for s in subjects:
                no = s.get("subject_no")
                code = s.get("course_code")
                mark = s.get("pass_score")
                if not no or not code or not is_int(mark) or mark < 0:
                    raise ConflictError("each subject needs subject_no, "
                                        "course_code and a non-negative "
                                        "integer pass_score")
                if no in seen:
                    raise ConflictError(f"duplicate subject {no}")
                seen.add(no)
                clean.append({"subject_no": no, "course_code": code,
                              "pass_score": mark})
            self._commit({"kind": "round", "round_id": round_id,
                          "subjects": clean, "at": now_ms()})
            reply = self._signed({"kind": "makeup-round-created",
                                  "round_id": round_id, "subjects": clean,
                                  "request_id": request_id})
            self._remember_request(request_id, digest, reply)
            return reply

    def _require_round(self) -> None:
        if self.round_id is None:
            raise ConflictError("no make-up round has been created")

    def advance_clock(self, request_id: str, new_clock: int) -> dict:
        """Move the round clock strictly forward."""
        with self._lock:
            digest = digest_obj({"clock": new_clock})
            cached = self._replay_or_conflict(request_id, digest)
            if cached is not None:
                return cached
            self._require_round()
            if not is_int(new_clock) or new_clock <= self.clock:
                raise ConflictError(
                    f"the round clock only advances; now {self.clock}, "
                    f"requested {new_clock}")
            self._commit({"kind": "clock", "clock": new_clock,
                          "at": now_ms()})
            reply = self._signed({"kind": "makeup-clock",
                                  "round_id": self.round_id,
                                  "clock": new_clock,
                                  "request_id": request_id})
            self._remember_request(request_id, digest, reply)
            return reply

    def add_session(self, request_id: str, session_no: str, subject_no: str,
                    site_id: str, start: int, end: int, seats: int,
                    replaces: str | None = None) -> dict:
        with self._lock:
            digest = digest_obj({"session_no": session_no,
                                 "subject_no": subject_no, "site_id": site_id,
                                 "start": start, "end": end, "seats": seats,
                                 "replaces": replaces})
            cached = self._replay_or_conflict(request_id, digest)
            if cached is not None:
                return cached
            self._require_round()
            if self.published and replaces is None:
                raise ConflictError(
                    "after publication a session can only be added as the "
                    "replacement for a suspended session")
            self._validate_session_fields(session_no, subject_no, site_id,
                                          start, end, seats)
            self._commit({"kind": "session", "session_no": session_no,
                          "subject_no": subject_no, "site_id": site_id,
                          "start": start, "end": end, "seats": seats,
                          "replaces": replaces, "at": now_ms()})
            reply = self._signed({"kind": "makeup-session-added",
                                  "round_id": self.round_id,
                                  "session_no": session_no,
                                  "subject_no": subject_no, "site_id": site_id,
                                  "start": start, "end": end, "seats": seats,
                                  "replaces": replaces,
                                  "request_id": request_id})
            self._remember_request(request_id, digest, reply)
            return reply

    def _validate_session_fields(self, session_no, subject_no, site_id,
                                 start, end, seats):
        if not session_no:
            raise ConflictError("session_no is required")
        if session_no in self.used_session_nos:
            raise ConflictError(
                f"session number {session_no!r} was already used this round")
        if subject_no not in self.subjects:
            raise ConflictError(f"unknown subject {subject_no}")
        if site_id not in self.known_sites:
            raise ConflictError(f"unknown teaching point {site_id}")
        if not (is_int(start) and is_int(end) and is_int(seats)):
            raise ConflictError("start/end/seats must be integers")
        if start >= end:
            raise ConflictError("session window must be start < end")
        if seats < 1:
            raise ConflictError("a session needs at least one seat")

    # -- registration ------------------------------------------------------
    def receive_registration(self, msg: dict) -> dict:
        with self._lock:
            site_id = msg.get("source_site")
            pub = self.source_publics.get(site_id)
            if pub is None:
                raise SecurityViolation("unknown source site")
            verify(msg, REGISTRATION, pub, ROLE_SITE)
            request_id = msg["request_id"]
            digest = digest_obj(
                {k: v for k, v in msg.items() if k != "sigs"})
            cached = self._replay_or_conflict(request_id, digest)
            if cached is not None:
                return cached
            self._require_round()
            if self.published:
                raise ConflictError(
                    "registration is closed: the official arrangement was "
                    "published")
            if msg.get("round_id") != self.round_id:
                raise ConflictError("registration is for another round")
            ref = msg.get("student_ref")
            if not ref:
                raise ConflictError("student_ref is required")
            key = reg_key(site_id, ref)
            if key in self.registrations:
                raise ConflictError(
                    "this student already has one registration for the round "
                    "at this teaching point")
            packages = msg.get("packages")
            windows = msg.get("windows")
            reachable = msg.get("reachable_sites")
            if not isinstance(packages, dict) or not isinstance(windows, list) \
                    or not isinstance(reachable, list):
                raise ConflictError("packages, windows and reachable_sites "
                                    "are required")
            if set(packages.keys()) != set(self.subjects.keys()):
                raise ConflictError(
                    "one original lesson package per round subject is required")
            for site in reachable:
                if site not in self.known_sites:
                    raise ConflictError(f"unknown reachable site {site}")
            if not reachable:
                raise ConflictError("the student must reach at least one site")
            clean_windows = []
            for w in windows:
                if not isinstance(w, dict):
                    raise ConflictError("bad availability window")
                ws, we, where = w.get("start"), w.get("end"), w.get("site_id")
                if not (is_int(ws) and is_int(we)) or ws >= we:
                    raise ConflictError("window needs integer start < end")
                if where not in reachable:
                    raise ConflictError("window site must be reachable")
                clean_windows.append({"site_id": where, "start": ws,
                                      "end": we})
            adapter = self.adapters[site_id]
            needed = []
            for subject_no in sorted(self.subjects):
                subject = self.subjects[subject_no]
                package_id = packages[subject_no]
                code = adapter.course_code_of(package_id)
                if code is None:
                    raise ConflictError(
                        f"package {package_id} was not issued by {site_id}")
                if code != subject["course_code"]:
                    raise ConflictError(
                        f"package course code {code!r} does not match subject "
                        f"{subject_no} ({subject['course_code']!r})")
                score = adapter.archived_score(package_id, ref)
                if score is None:
                    raise ConflictError(
                        f"no formally archived score for {ref} on "
                        f"{package_id}; registration not accepted")
                if not is_int(score):
                    raise IntegrityError("archived score is not an integer")
                if score < subject["pass_score"]:
                    needed.append(subject_no)
            if not needed:
                raise ConflictError(
                    "the student passes every subject; nothing to re-sit")
            self._reg_seq += 1
            seq = self._reg_seq
            rec = {"kind": "registration", "source_site": site_id,
                   "student_ref": ref, "packages": dict(packages),
                   "needed": needed, "reachable_sites": list(reachable),
                   "windows": clean_windows, "state": R_PENDING, "seq": seq,
                   "request_id": request_id, "at": now_ms()}
            self._commit(rec)
            reply = self.key.sign(
                {"kind": "makeup-registration-reply",
                 "round_id": self.round_id, "source_site": site_id,
                 "student_ref": ref, "needed_subjects": needed,
                 "accepted_order": seq, "state": R_PENDING,
                 "request_id": request_id},
                REGISTRATION_REPLY, ROLE_OFFICE)
            self._remember_request(request_id, digest, reply)
            return reply

    # -- arrangement engine ------------------------------------------------
    def _window_contains(self, sess: dict, reg: dict) -> bool:
        if sess["site_id"] not in reg["reachable_sites"]:
            return False
        for w in reg["windows"]:
            if w["site_id"] == sess["site_id"] and \
                    w["start"] <= sess["start"] and \
                    sess["end"] <= w["end"]:
                return True
        return False

    def _candidate_sessions(self, subject_no: str, reg: dict,
                            taken: dict, chosen: dict,
                            fixed: dict) -> list[str]:
        out = []
        for no, sess in self.sessions.items():
            if sess["subject_no"] != subject_no or sess["state"] != S_OPEN:
                continue
            if len(taken[no]) >= sess["seats"]:
                continue
            if not self._window_contains(sess, reg):
                continue
            clash = False
            for other_no in list(chosen.values()) + list(fixed.values()):
                other = self.sessions[other_no]
                if overlap(sess["start"], sess["end"],
                           other["start"], other["end"]):
                    clash = True
                    break
            if clash:
                continue
            out.append(no)
        return sorted(out, key=lambda no: (self.sessions[no]["start"], no))

    def _solve(self, regs: list[dict], need_of, fixed_of,
               extra_retained: dict | None = None) -> dict[str, dict]:
        """Maximise fully arranged registrations with the spec tie-breaks.

        Sessions are chosen lazily inside the DFS so every capacity check
        sees the seats already taken by earlier registrations on the current
        search path.  A registration is either placed for every needed
        subject (respecting its retained sessions on a re-arrangement) or
        takes no new seat at all.  ``extra_retained`` holds the retained
        seats of registrations that are not themselves candidates (nothing
        of theirs was disrupted); those seats still consume capacity.
        """
        taken: dict[str, set] = defaultdict(set)
        fixed: dict[str, dict] = {}
        for reg in regs:
            fixed[reg["key"]] = dict(fixed_of(reg))
            for no in fixed[reg["key"]].values():
                taken[no].add(reg["key"])
        for key, subjects in (extra_retained or {}).items():
            if key in fixed:
                continue
            for no in subjects.values():
                taken[no].add(key)
        best = {"count": -1, "choices": None}
        current: list[dict | None] = []

        def options_for(reg: dict) -> list[dict[str, str]]:
            subjects = sorted(need_of(reg))
            held = fixed[reg["key"]]
            results: list[dict[str, str]] = []
            chosen: dict[str, str] = {}

            def rec(i: int) -> None:
                if i == len(subjects):
                    results.append(dict(chosen))
                    return
                subject_no = subjects[i]
                if subject_no in held:
                    chosen[subject_no] = held[subject_no]
                    rec(i + 1)
                    del chosen[subject_no]
                    return
                for no in self._candidate_sessions(
                        subject_no, reg, taken, chosen, held):
                    chosen[subject_no] = no
                    taken[no].add(reg["key"])
                    rec(i + 1)
                    taken[no].discard(reg["key"])
                    del chosen[subject_no]

            rec(0)
            results.sort(key=lambda m: tuple(
                (self.sessions[m[s]]["start"], m[s]) for s in subjects))
            return results

        def dfs(i: int, count: int) -> None:
            if count + (len(regs) - i) <= best["count"]:
                return  # an equal solution later loses the deterministic tie
            if i == len(regs):
                if count > best["count"]:
                    best["count"] = count
                    best["choices"] = list(current)
                return
            reg = regs[i]
            for opt in options_for(reg):
                # options_for leaves taken clean; commit the chosen seats.
                for no in opt.values():
                    if no not in fixed[reg["key"]].values():
                        taken[no].add(reg["key"])
                current.append(opt)
                dfs(i + 1, count + 1)
                current.pop()
                for no in opt.values():
                    if no not in fixed[reg["key"]].values():
                        taken[no].discard(reg["key"])
            current.append(None)       # this registration gets no seats
            dfs(i + 1, count)
            current.pop()

        dfs(0, 0)
        return {reg["key"]: (choice or {}) for reg, choice in
                zip(regs, best["choices"])}

    # -- official publication ----------------------------------------------
    def publish(self, request_id: str) -> dict:
        with self._lock:
            digest = digest_obj({"op": "publish", "round_id": self.round_id})
            cached = self._replay_or_conflict(request_id, digest)
            if cached is not None:
                return cached
            self._require_round()
            if self.published:
                raise ConflictError("the official arrangement is already "
                                    "published and can never be republished")
            if not self.sessions:
                raise ConflictError("register at least one session first")
            earliest = min(s["start"] for s in self.sessions.values())
            if self.clock >= earliest:
                raise ConflictError(
                    "publication must happen before any session starts")
            regs = [self.registrations[k] for k in self.reg_order]
            solution = self._solve(
                regs, need_of=lambda r: list(r["needed"]),
                fixed_of=lambda r: {})
            placements: dict[str, dict] = {}
            states: dict[str, str] = {}
            for reg in regs:
                key = reg["key"]
                choice = solution[key]
                if len(choice) == len(reg["needed"]):
                    placements[key] = choice
                    states[key] = R_ARRANGED
                else:
                    # all-or-nothing: an unplaced registration occupies no seat
                    states[key] = R_UNPLACED
            self._commit({"kind": "publish", "no": 1, "clock": self.clock,
                          "placements": placements, "states": states,
                          "at": now_ms()})
            reply = self._publication_reply(
                "makeup-arrangement-published", request_id, placements, states)
            self._remember_request(request_id, digest, reply)
            return reply

    def _publication_reply(self, kind: str, request_id: str,
                           placements: dict, states: dict) -> dict:
        arranged = sorted(k for k, st in states.items()
                          if st in (R_ARRANGED, R_REARRANGED))
        return self._signed({
            "kind": kind, "round_id": self.round_id,
            "publication_no": self.publication_no, "clock": self.clock,
            "arranged_count": len(arranged),
            "arranged": [self._student_view(k, placements.get(k, {}))
                         for k in arranged],
            "unplaced": [self._student_brief(k)
                         for k, st in states.items()
                         if st in (R_UNPLACED, R_STILL_UNPLACED)],
            "request_id": request_id})

    def _student_brief(self, key: str) -> dict:
        site_id, ref = split_key(key)
        return {"source_site": site_id, "student_ref": ref,
                "accepted_order": self.registrations[key]["seq"]}

    def _student_view(self, key: str, subjects: dict) -> dict:
        brief = self._student_brief(key)
        brief["subjects"] = [
            {"subject_no": subj, "session_no": sess_no,
             "site_id": self.sessions[sess_no]["site_id"],
             "start": self.sessions[sess_no]["start"],
             "end": self.sessions[sess_no]["end"]}
            for subj, sess_no in sorted(subjects.items())]
        return brief

    # -- suspension and re-arrangement -------------------------------------
    def suspend_and_replace(self, request_id: str, old_session_no: str,
                            new_session_no: str, start: int, end: int,
                            seats: int) -> dict:
        with self._lock:
            digest = digest_obj({"suspend": old_session_no,
                                 "replace": new_session_no, "start": start,
                                 "end": end, "seats": seats})
            cached = self._replay_or_conflict(request_id, digest)
            if cached is not None:
                return cached
            self._require_round()
            if not self.published:
                raise ConflictError(
                    "suspension is only possible after the official "
                    "arrangement is published")
            old = self.sessions.get(old_session_no)
            if old is None:
                raise ConflictError(f"unknown session {old_session_no}")
            if old["state"] != S_OPEN:
                raise ConflictError("only a live session can be suspended")
            if self.clock >= old["start"]:
                raise ConflictError("a session that has started cannot be "
                                    "suspended")
            subject_no = old["subject_no"]
            self._validate_session_fields(new_session_no, subject_no,
                                          old["site_id"], start, end, seats)
            if self.clock >= start:
                raise ConflictError("the replacement session must not have "
                                    "started yet")
            # 1. void the old session and free the seats it held.
            self._commit({"kind": "session-state",
                          "session_no": old_session_no,
                          "state": S_SUSPENDED, "at": now_ms()})
            # 2. register the replacement for the same subject.
            self._commit({"kind": "session", "session_no": new_session_no,
                          "subject_no": subject_no,
                          "site_id": old["site_id"], "start": start,
                          "end": end, "seats": seats,
                          "replaces": old_session_no, "at": now_ms()})
            # 3. compute retained seats without mutating shared state.
            # Every registration keeps the seats the suspension did not
            # touch; these stay occupied and credentialed throughout.
            retained: dict[str, dict] = {}
            for key, subjects in self.placement.items():
                kept = {s: no for s, no in subjects.items()
                        if no != old_session_no}
                retained[key] = kept
            candidates: list[dict] = []
            for key in self.reg_order:
                reg = self.registrations[key]
                if reg["state"] == R_UNPLACED:
                    continue  # first-publication losers never re-enter
                missing = [s for s in reg["needed"]
                           if s not in retained.get(key, {})]
                if not missing:
                    continue
                candidates.append(reg)
            solution = self._solve(
                candidates,
                need_of=lambda r: [s for s in r["needed"]
                                   if s not in retained.get(r["key"], {})],
                fixed_of=lambda r: dict(retained.get(r["key"], {})),
                extra_retained=retained)
            placements = {k: dict(v) for k, v in retained.items()}
            states = {k: self.registrations[k]["state"]
                      for k in self.registrations}
            completed = []
            for reg in candidates:
                key = reg["key"]
                choice = solution[key]
                missing = [s for s in reg["needed"]
                           if s not in placements.get(key, {})]
                if choice and len(choice) == len(missing):
                    placements.setdefault(key, {}).update(choice)
                    states[key] = R_REARRANGED
                    completed.append(key)
                else:
                    # all-or-nothing: take no new seat; retained seats of
                    # other subjects stay untouched and stay credentialed.
                    states[key] = R_STILL_UNPLACED
            self._commit({"kind": "rearrange",
                          "no": self.publication_no + 1,
                          "clock": self.clock,
                          "suspended_session": old_session_no,
                          "replacement_session": new_session_no,
                          "placements": placements, "states": states,
                          "completed": sorted(completed), "at": now_ms()})
            reply = self._publication_reply(
                "makeup-rearrangement", request_id, placements, states)
            reply["suspended_session"] = old_session_no
            reply["replacement_session"] = new_session_no
            self._remember_request(request_id, digest, reply)
            return reply

    # -- credentials --------------------------------------------------------
    def _credential(self, key: str, subject_no: str, sess_no: str) -> dict:
        site_id, ref = split_key(key)
        sess = self.sessions[sess_no]
        roll = sorted(self.seats.get(sess_no, set()))
        cid = credential_id(self.round_id, ref, site_id, sess_no)
        body = {"kind": "makeup-credential", "round_id": self.round_id,
                "source_site": site_id, "student_ref": ref,
                "subject_no": subject_no, "session_no": sess_no,
                "site_id": sess["site_id"], "start": sess["start"],
                "end": sess["end"], "seat_index": roll.index(key),
                "credential_id": cid}
        return self.key.sign(body, CREDENTIAL, ROLE_OFFICE)

    def verify_credential(self, credential: dict) -> dict:
        """Validate a credential signature and return its binding facts."""
        verify(credential, CREDENTIAL, self.key.public, ROLE_OFFICE)
        if credential.get("round_id") != self.round_id:
            raise SecurityViolation("credential is for another round")
        sess = self.sessions.get(credential["session_no"])
        if sess is None:
            raise SecurityViolation("credential refers to an unknown session")
        if sess["state"] != S_OPEN:
            raise SecurityViolation("this credential is void: its session was "
                                    "suspended")
        key = reg_key(credential["source_site"], credential["student_ref"])
        if self.placement.get(key, {}).get(credential["subject_no"]) != \
                credential["session_no"]:
            raise SecurityViolation("credential does not match the current "
                                    "arrangement")
        expected = credential_id(self.round_id, credential["student_ref"],
                                 credential["source_site"],
                                 credential["session_no"])
        if credential["credential_id"] != expected:
            raise IntegrityError("credential id mismatch")
        return {"session": sess, "key": key,
                "subject_no": credential["subject_no"],
                "credential_id": expected}

    # -- attendance ---------------------------------------------------------
    def record_attendance(self, msg: dict) -> dict:
        with self._lock:
            centre_id = msg.get("centre_id")
            pub = self.centre_publics.get(centre_id)
            if pub is None:
                raise SecurityViolation("unknown test centre")
            verify(msg, ATTENDANCE, pub, ROLE_CENTRE)
            request_id = msg["request_id"]
            digest = digest_obj(
                {k: v for k, v in msg.items() if k != "sigs"})
            cached = self._replay_or_conflict(request_id, digest)
            if cached is not None:
                return cached
            credential = msg.get("credential")
            if not isinstance(credential, dict):
                raise ConflictError("attendance must carry a credential")
            facts = self.verify_credential(credential)
            sess = facts["session"]
            if sess["site_id"] != centre_id:
                raise SecurityViolation("credential is for another test centre")
            if credential["student_ref"] != msg.get("student_ref") or \
                    credential["session_no"] != msg.get("session_no") or \
                    credential["credential_id"] != msg.get("credential_id"):
                raise SecurityViolation("attendance message does not match "
                                        "its credential")
            if not (sess["start"] <= self.clock < sess["end"]):
                raise ConflictError(
                    "attendance is only recorded while the session is in "
                    f"progress (clock={self.clock}, window="
                    f"[{sess['start']},{sess['end']}))")
            seat_key = (sess["session_no"], facts["key"])
            if seat_key in self.attendance:
                raise ConflictError("this seat has already been checked in "
                                    "once; every seat admits one check-in")
            self._commit({"kind": "attendance",
                          "session_no": sess["session_no"],
                          "source_site": credential["source_site"],
                          "student_ref": credential["student_ref"],
                          "subject_no": facts["subject_no"],
                          "credential_id": facts["credential_id"],
                          "centre_id": centre_id, "clock": self.clock,
                          "request_id": request_id, "at": now_ms()})
            reply = self.key.sign(
                {"kind": "makeup-attendance-reply",
                 "round_id": self.round_id, "centre_id": centre_id,
                 "session_no": sess["session_no"],
                 "student_ref": credential["student_ref"],
                 "subject_no": facts["subject_no"],
                 "credential_id": facts["credential_id"],
                 "recorded": True, "clock": self.clock,
                 "request_id": request_id},
                ATTENDANCE_REPLY, ROLE_OFFICE)
            self._remember_request(request_id, digest, reply)
            return reply

    # -- queries ------------------------------------------------------------
    def _signed(self, body: dict) -> dict:
        return self.key.sign(body, "lessonpack/makeup-v1:office", ROLE_OFFICE)

    def round_descriptor(self) -> dict:
        self._require_round()
        return self._signed({
            "kind": "makeup-round", "round_id": self.round_id,
            "clock": self.clock, "published": self.published,
            "publication_no": self.publication_no,
            "subjects": [self.subjects[no] for no in sorted(self.subjects)],
            "sessions": [self._session_view(no)
                         for no in sorted(self.sessions)]})

    def _session_view(self, no: str) -> dict:
        s = self.sessions[no]
        roll = sorted(self.seats.get(no, set()))
        return {"session_no": no, "subject_no": s["subject_no"],
                "site_id": s["site_id"], "start": s["start"], "end": s["end"],
                "seats": s["seats"], "state": s["state"],
                "replaces": s["replaces"], "replaced_by": s["replaced_by"],
                "seats_used": len(roll), "seats_free": s["seats"] - len(roll)}

    def query_student(self, site_id: str, student_ref: str) -> dict:
        key = reg_key(site_id, student_ref)
        reg = self.registrations.get(key)
        if reg is None:
            raise ConflictError("no registration for that student at this site")
        placed = self.placement.get(key, {})
        subjects = []
        for subject_no in reg["needed"]:
            sess_no = placed.get(subject_no)
            entry = {"subject_no": subject_no, "session_no": sess_no}
            if sess_no is not None:
                sess = self.sessions[sess_no]
                entry.update({"site_id": sess["site_id"],
                              "start": sess["start"], "end": sess["end"],
                              "attended": (sess_no, key) in self.attendance,
                              "credential": self._credential(
                                  key, subject_no, sess_no)})
            subjects.append(entry)
        return {"round_id": self.round_id, "source_site": site_id,
                "student_ref": student_ref, "state": reg["state"],
                "accepted_order": reg["seq"],
                "needed_subjects": list(reg["needed"]),
                "subjects": subjects}

    def query_session(self, session_no: str) -> dict:
        if session_no not in self.sessions:
            raise ConflictError(f"unknown session {session_no}")
        view = self._session_view(session_no)
        roll = []
        for key in sorted(self.seats.get(session_no, set())):
            site_id, ref = split_key(key)
            subj = next(s for s, no in self.placement[key].items()
                        if no == session_no)
            cid = credential_id(self.round_id, ref, site_id, session_no)
            roll.append({"source_site": site_id, "student_ref": ref,
                         "subject_no": subj, "credential_id": cid,
                         "attended": (session_no, key) in self.attendance})
        view["roll"] = roll
        return view

    def pending_placement(self) -> dict:
        """Students still missing seats, and which subjects are missing.

        First-publication losers stay visible as ``unplaced`` but never
        re-enter a disruption re-arrangement; only their missing needed
        subjects are reported, never subjects they already passed.
        """
        out = []
        for key in self.reg_order:
            reg = self.registrations[key]
            if reg["state"] in (R_PENDING, R_ARRANGED, R_REARRANGED):
                continue
            placed = self.placement.get(key, {})
            missing = [s for s in reg["needed"] if s not in placed]
            site_id, ref = split_key(key)
            out.append({"source_site": site_id, "student_ref": ref,
                        "state": reg["state"], "missing_subjects": missing})
        return {"round_id": self.round_id, "pending": out}

    def overview(self) -> dict:
        sessions = {no: self._session_view(no)
                    for no in sorted(self.sessions)}
        counts = defaultdict(int)
        for reg in self.registrations.values():
            counts[reg["state"]] += 1
        return {"round_id": self.round_id, "clock": self.clock,
                "published": self.published,
                "publication_no": self.publication_no,
                "subjects": sorted(self.subjects),
                "registrations": len(self.registrations),
                "state_counts": dict(counts),
                "attendance_records": len(self.attendance),
                "sessions": sessions}
