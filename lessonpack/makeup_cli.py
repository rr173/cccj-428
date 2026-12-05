"""Runnable backend and re-run demo for the make-up examination round.

Usage
-----
::

    python3 -m lessonpack.makeup_cli demo --workdir /tmp/makeup --fresh
    python3 -m lessonpack.makeup_cli demo --workdir /tmp/makeup       # resume
    python3 -m lessonpack.makeup_cli status --workdir /tmp/makeup
    python3 -m lessonpack.makeup_cli serve --workdir /tmp/makeup --port 8120

The demo first produces real formally archived blind-grading scores on the
existing workflow (original issuance, submissions, handoff, grading, claims),
then opens a make-up round on top of them and exercises:

1. subject/pass-mark setup and session registration;
2. source-site registration validation (missing scores, code mismatch,
   no failing subject, one registration per student/site are all refused);
3. the single official publication: all-or-nothing placement, maximum number
   of arranged students, acceptance-order and start-time tie-breaks;
4. the forward-only round clock and in-window check-in (one per seat,
   void-credential and foreign-centre refusals);
5. suspending a not-yet-started session, voiding its credentials, registering
   a replacement with a fresh session number, and re-arranging the displaced
   students together with previously unplaced ones;
6. request-id idempotency (re-send returns the stored result; same id with
   new content is refused), a restart from disk and offline centre spooling.

All state lives under ``--workdir``; the ``serve`` command exposes read-only
queries and the same idempotent write operations over plain stdlib HTTP.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .distribution import PackageSpec, prepare
from .makeup_session import MakeUpSession
from .model import (
    ConflictError, EncryptionKey, LessonPackError, SigningKey,
    atomic_write_json,
)
from .review_common import synthetic_paper
from .review_session import GradingSession
from .site import AnswerNode, MainSchool, Network, TeachingSite

MARKER = "makeup-result.json"

SUBJECTS = [
    {"subject_no": "K1", "course_code": "MATH-1", "pass_score": 60},
    {"subject_no": "K2", "course_code": "PHYS-1", "pass_score": 60},
    {"subject_no": "K3", "course_code": "CHEM-1", "pass_score": 60},
]


# ---------------------------------------------------------------------------
# Durable fixture: real first-issued packages with formally archived scores
# ---------------------------------------------------------------------------

def _key(root: str, name: str) -> SigningKey:
    path = os.path.join(root, "keys", name + ".key")
    if os.path.exists(path):
        return SigningKey.load(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    key = SigningKey.generate()
    key.save(path)
    return key


def _build_grading(root: str) -> tuple[GradingSession, dict, list]:
    """Create (or reopen) two source sites whose papers are graded/archived."""
    net = Network()
    # score[student][subject_no]; below 60 means that subject must be re-sat.
    site_specs = {
        "site-a": {
            "refs": ["S1", "S2", "S3", "S4"],
            "scores": {
                "S1": {"K1": 40, "K2": 40, "K3": 88},  # fails K1, K2
                "S2": {"K1": 90, "K2": 91, "K3": 92},  # passes everything
                "S3": {"K1": 55, "K2": 55, "K3": 55},  # fails all three
                "S4": {"K1": 30, "K2": 75, "K3": 30},  # fails K1, K3
            }},
        "site-b": {
            "refs": ["S9", "S10"],
            "scores": {
                "S9": {"K1": 58, "K2": 58, "K3": 80},  # fails K1, K2
                "S10": {"K1": 45, "K2": 45, "K3": 70},  # fails K1, K2
            }},
    }
    sites = []
    prep_info = {}
    for site_id, spec in site_specs.items():
        disk = os.path.join(root, "disk-" + site_id)
        main = MainSchool("main-" + site_id, os.path.join(root, "main-" + site_id),
                          net, _key(root, "main-" + site_id))
        site = TeachingSite(site_id, disk, net, _key(root, "site-" + site_id))
        nodes = [AnswerNode(f"{site_id}-n{i}",
                            os.path.join(root, f"{site_id}-node{i}"), net,
                            _key(root, f"{site_id}-node{i}"),
                            EncryptionKey.generate(),
                            main.authority_key.public, site.site_key.public)
                 for i in range(3)]
        if not os.path.exists(site.roster_journal_path()):
            site.install_roster(
                [{"student_ref": r, "display_name": "学生-" + r}
                 for r in spec["refs"]], main.key.public, 1)
            site.seal_roster(2)
            for subj in SUBJECTS:
                p = PackageSpec(site_id, course_name=subj["subject_no"],
                                course_code=subj["course_code"],
                                exam_uuid=f"exam-{site_id}-{subj['subject_no']}")
                prep = prepare(p, site, main, nodes,
                               {"chapter_1": "公开章节"},
                               {"q": "答案"}, created_at=0)
                package_id = prep["package_id"]
                prep_info[(site_id, subj["subject_no"])] = package_id
                for ref in spec["refs"]:
                    site.submit_paper(
                        ref, synthetic_paper("题", [ref + subj["subject_no"]],
                                             "prompt-1"),
                        package_id)
        else:
            site.restore(main.key.public)
            for subj in SUBJECTS:
                p = PackageSpec(site_id, course_name=subj["subject_no"],
                                course_code=subj["course_code"],
                                exam_uuid=f"exam-{site_id}-{subj['subject_no']}")
                prep_info[(site_id, subj["subject_no"])] = \
                    p.identity()["package_id"]
        sites.append(site)

    grading = GradingSession(os.path.join(root, "grading"), sites,
                             office_id="grading-office-1", batch_id="B1",
                             max_score=100, teacher_capacity=20)
    if "t1" not in grading.teachers:
        grading.add_teacher("t1")
        grading._rebuild_office()
        grading._wire()
    grading.start(deliver=False)
    for site_id, spec in site_specs.items():
        site = next(s for s in sites if s.site_id == site_id)
        for subj in SUBJECTS:
            package_id = prep_info[(site_id, subj["subject_no"])]
            grading.handoff_package(site_id, package_id)
    grading.deliver()
    for blind_code, paper in list(grading.office.papers.items()):
        if paper["official_score"] is None:
            grading.assign_and_send(blind_code, "t1")
    grading.deliver()
    # Determine each paper's student from the source handoff records.
    for site_id, spec in site_specs.items():
        src = grading.sources[site_id]
        for (package_id, ref), rec in list(src.handoffs.items()):
            aid = [a["assignment_id"] for a in
                   grading.office.assignments.values()
                   if a["blind_code"] == rec["blind_code"]][0]
            if not grading.teachers["t1"].has_score(aid):
                subj_no = next(s["subject_no"] for s in SUBJECTS
                               if prep_info[(site_id, s["subject_no"])]
                               == package_id)
                grading.teacher_score(
                    "t1", aid,
                    site_specs[site_id]["scores"][ref][subj_no])
    grading.deliver()
    for site_id in site_specs:
        for subj in SUBJECTS:
            package_id = prep_info[(site_id, subj["subject_no"])]
            grading.claim_all(site_id, package_id)
    return grading, prep_info, sites


# ---------------------------------------------------------------------------
# Make-up round demo
# ---------------------------------------------------------------------------

def _packages_for(prep_info: dict, site_id: str) -> dict:
    return {s["subject_no"]: prep_info[(site_id, s["subject_no"])]
            for s in SUBJECTS}


def _open(root: str, sites) -> MakeUpSession:
    sess = MakeUpSession(root, sites, office_id="makeup-office-1")
    for cid in ("site-a", "site-b", "site-c"):
        if cid not in sess.centres:
            sess.add_centre(cid)
    sess._rebuild_office()
    sess._wire()
    sess.start(deliver=False)
    return sess


def run_demo(root: str) -> dict:
    grading, prep_info, sites = _build_grading(root)
    sources = {s.site_id: grading.sources[s.site_id] for s in sites}
    # Reopen the make-up session wiring the grading score providers in.
    sess = MakeUpSession(os.path.join(root, "makeup"), sites,
                         office_id="makeup-office-1")
    for _site in sites:
        sess.add_site(_site, score_providers=[sources[_site.site_id]])
    for cid in ("site-a", "site-b", "site-c"):
        if cid not in sess.centres:
            sess.add_centre(cid)
    sess._rebuild_office()
    sess._wire()
    sess.start(deliver=False)
    out: dict = {"root": root}

    # 1. round, clock and sessions ------------------------------------------
    req = 1000
    sess.create_round("MR-2026-1", SUBJECTS, f"req-{req}"); req += 1
    sessions = [
        # K1: one room at A (the three site-a students), one at C (site-b).
        ("E101", "K1", "site-a", 100, 200, 3),
        ("E102", "K1", "site-c", 100, 200, 2),
        # K2: two tight rooms, one seat each; five students need K2.
        ("E201", "K2", "site-b", 210, 300, 1),
        ("E202", "K2", "site-c", 210, 300, 1),
        # K3: one room at A (S1 passes K3; S3 and S4 need it).
        ("E301", "K3", "site-a", 310, 400, 4),
    ]
    for no, subj, centre, start, end, seats in sessions:
        sess.add_session(no, subj, centre, start, end, seats,
                         f"req-{req}"); req += 1
    out["sessions_registered"] = len(sessions)

    # 2. registrations -------------------------------------------------------
    pkgs_a = _packages_for(prep_info, "site-a")
    pkgs_b = _packages_for(prep_info, "site-b")
    wide = [{"site_id": "site-a", "start": 0, "end": 1000},
            {"site_id": "site-b", "start": 0, "end": 1000},
            {"site_id": "site-c", "start": 0, "end": 1000}]
    # S1 fails K1+K2; S3 fails K1+K2+K3; S4 fails K1+K3.
    registrations = [
        ("site-a", "S1", pkgs_a, ["site-a", "site-b", "site-c"], wide),
        ("site-a", "S3", pkgs_a, ["site-a", "site-c"], wide),
        ("site-a", "S4", pkgs_a, ["site-a", "site-c"], wide),
        # S9 at site-b fails K1+K2, reaches B and C.
        ("site-b", "S9", pkgs_b, ["site-a", "site-b", "site-c"], wide),
        # S10 fails K1+K2 and reaches every teaching point.
        ("site-b", "S10", pkgs_b, ["site-a", "site-b", "site-c"], wide),
    ]
    accepted = []
    refusals = []

    def expect_refusal(name: str, fn) -> None:
        try:
            fn()
            refusals.append({"case": name, "reason": "NOT REFUSED"})
        except LessonPackError as err:
            refusals.append({"case": name, "reason": str(err)})

    narrow = lambda reach: [w for w in wide if w["site_id"] in reach]

    # Refusals that must happen before the valid registrations are stored.
    # The package bound to K1 carries another subject's course code.
    def code_mismatch():
        source = sess.sources["site-a"]
        msg = source.registration_message(
            "MR-2026-1", "S4", {**pkgs_a, "K1": pkgs_a["K2"]},
            ["site-a", "site-c"], narrow(["site-a", "site-c"]),
            f"req-{req}")
        return sess.office.receive_registration(msg)
    expect_refusal("course-code-mismatch", code_mismatch); req += 1
    # An unknown student has no formally archived score on any package.
    expect_refusal("missing-archived-score", lambda: sess.register(
        "site-a", "MR-2026-1", "NOPE", pkgs_a, ["site-a", "site-c"],
        narrow(["site-a", "site-c"]), f"req-{req}")); req += 1

    for site_id, ref, pkgs, reach, windows in registrations:
        reply = sess.register(site_id, "MR-2026-1", ref, pkgs, reach,
                              narrow(reach), f"req-{req}"); req += 1
        accepted.append({"student": f"{site_id}/{ref}",
                         "needed": reply["needed_subjects"],
                         "order": reply["accepted_order"]})
    out["accepted"] = accepted

    # Refusals judged against the now-stored registrations.
    # Same student, same site, twice.
    expect_refusal("same-student-twice", lambda: sess.register(
        "site-a", "MR-2026-1", "S1", pkgs_a, ["site-a", "site-c"],
        narrow(["site-a", "site-c"]), f"req-{req}")); req += 1
    # A passing student has no failing subject.
    expect_refusal("no-failing-subject", lambda: sess.register(
        "site-a", "MR-2026-1", "S2", pkgs_a, ["site-a", "site-c"],
        narrow(["site-a", "site-c"]), f"req-{req}")); req += 1
    out["refusals"] = refusals

    # 3. official publication -----------------------------------------------
    pub = sess.publish(f"req-{req}"); req += 1
    out["first_publication"] = {
        "arranged_count": pub["arranged_count"],
        "arranged": [a["student_ref"] for a in pub["arranged"]],
        "unplaced": [u["student_ref"] for u in pub["unplaced"]]}
    # Re-sending the same request id returns the stored result unchanged.
    pub_again = sess.publish(f"req-{req - 1}")
    out["request_replay_identical"] = (pub_again == pub)
    # Same id, different payload is refused.
    try:
        sess.advance_clock(50, f"req-{req - 1}")
        out["same_id_new_content"] = "not refused"
    except ConflictError as err:
        out["same_id_new_content"] = "refused: " + str(err)

    # 4. clock and check-in --------------------------------------------------
    sess.advance_clock(99, f"req-{req}"); req += 1
    view = sess.student_view("site-a", "S1")
    k1_cred = next(c for c in view["subjects"] if c["subject_no"] == "K1")
    out["s1_k1_session"] = k1_cred["session_no"]
    # Before the session starts check-in is refused.
    try:
        sess.check_in(k1_cred["credential"]["site_id"],
                      k1_cred["credential"], f"req-{req}"); req += 1
    except ConflictError as err:
        out["early_checkin_refused"] = str(err)
    sess.advance_clock(120, f"req-{req}"); req += 1   # E101/E102 in progress
    ack = sess.check_in(k1_cred["credential"]["site_id"],
                        k1_cred["credential"], f"req-{req}"); req += 1
    out["checkin_recorded"] = ack["recorded"]
    # Re-send: idempotent, one seat one check-in.
    centre = sess.centres[k1_cred["credential"]["site_id"]]
    queued = centre.pending_attendance()
    # The centre journal already blocks a second attempt with a new id.
    try:
        centre.register_attendance(k1_cred["credential"], f"req-{req}", 120)
        out["double_checkin"] = "not refused"
    except ConflictError as err:
        out["double_checkin_refused"] = str(err)
    # Foreign centre cannot use the credential.
    try:
        other = "site-b" if k1_cred["credential"]["site_id"] != "site-b" \
            else "site-c"
        sess.centres[other].observe_credential(k1_cred["credential"])
        out["foreign_centre"] = "not refused"
    except ConflictError as err:
        out["foreign_centre_refused"] = str(err)

    # 5. suspension + replacement + re-arrangement ---------------------------
    # E201 (K2 at site-b, the only K2 seat the site-b students can use besides
    # E202) holds the tightest seat.  Move the clock past the K1 windows but
    # keep every K2 session unstarted, then suspend E201 and open a larger
    # replacement room at site-c that the displaced student and one of the
    # first-publication losers can compete for.
    sess.advance_clock(205, f"req-{req}"); req += 1
    held = sess.query_session("E201")["roll"]
    out["e201_roll_before_suspension"] = [r["student_ref"] for r in held]
    # Capture the credential the suspended session had issued; it must be
    # void afterwards and no longer appear in the student's current view.
    victim_site, victim_ref = held[0]["source_site"], held[0]["student_ref"]
    victim_view_before = sess.student_view(victim_site, victim_ref)
    old_cred = next(c for c in victim_view_before["subjects"]
                    if c["subject_no"] == "K2")["credential"]
    # Replacement: two seats at site-c, still unstarted, fresh session number.
    rr = sess.suspend_and_replace("E201", "E203", 220, 290, 2,
                                  f"req-{req}"); req += 1
    out["rearrangement"] = {
        "suspended": rr["suspended_session"],
        "replacement": rr["replacement_session"],
        "arranged_count": rr["arranged_count"],
        "unplaced": [u["student_ref"] for u in rr["unplaced"]]}
    # The old credential is now void; the student's current K2 credential
    # (if re-arranged) points at the replacement session.
    try:
        sess.office.verify_credential(old_cred)
        out["void_credential"] = "still valid?!"
    except LessonPackError as err:
        out["void_credential_refused"] = str(err)
    victim_view_after = sess.student_view(victim_site, victim_ref)
    out["victim_k2_after"] = next(
        c for c in victim_view_after["subjects"]
        if c["subject_no"] == "K2")
    out["session_number_reuse_refused"] = _session_reuse(sess, req)
    out["pending_placement"] = sess.pending_placement()
    out["overview"] = sess.overview()
    atomic_write_json(os.path.join(root, "makeup", MARKER), out)
    return out


def _session_reuse(sess: MakeUpSession, req: int) -> str:
    try:
        sess.add_session("E202", "K2", "site-c", 500, 600, 2,
                         f"req-{req}x")
        return "reuse was not refused"
    except ConflictError as err:
        return "refused: " + str(err)


def resume_demo(root: str) -> dict:
    grading, prep_info, sites = _build_grading(root)
    sources = {s.site_id: grading.sources[s.site_id] for s in sites}
    sess = MakeUpSession(os.path.join(root, "makeup"), sites,
                         office_id="makeup-office-1")
    for _site in sites:
        sess.add_site(_site, score_providers=[sources[_site.site_id]])
    for cid in ("site-a", "site-b", "site-c"):
        if os.path.isdir(os.path.join(root, "makeup", "centre-" + cid)):
            sess.add_centre(cid)
    sess._rebuild_office()
    sess._wire()
    sess.start()
    # Deliver any attendance queued while the office was disconnected.
    flushed = sess.flush_centre("office")
    return {"root": root, "resumed": True, "flushed_queued_attendance": flushed,
            "overview": sess.overview(),
            "pending_placement": sess.pending_placement(),
            "marker_exists": os.path.exists(
                os.path.join(root, "makeup", MARKER))}


def status(workdir: str) -> dict:
    root = os.path.abspath(workdir)
    grading, _, sites = _build_grading(root)
    sources = {s.site_id: grading.sources[s.site_id] for s in sites}
    sess = MakeUpSession(os.path.join(root, "makeup"), sites,
                         office_id="makeup-office-1")
    for site in sites:
        sess.add_site(site, score_providers=[sources[site.site_id]])
    if os.path.isdir(os.path.join(root, "makeup", "centre-site-c")):
        sess.add_centre("site-c")
    sess._rebuild_office()
    sess._wire()
    return {"overview": sess.overview(),
            "pending_placement": sess.pending_placement(),
            "sessions": {no: sess.query_session(no)
                         for no in sess.office.sessions}}


# ---------------------------------------------------------------------------
# Minimal stdlib HTTP frontend: idempotent writes via request_id
# ---------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    server_version = "lessonpack-makeup/1.0"

    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(length).decode())

    def do_GET(self):  # noqa: N802
        sess: MakeUpSession = self.server.sess  # type: ignore[attr-defined]
        try:
            if self.path.startswith("/overview"):
                return self._send(200, sess.overview())
            if self.path.startswith("/pending"):
                return self._send(200, sess.pending_placement())
            if self.path.startswith("/session/"):
                no = self.path.rsplit("/", 1)[-1]
                return self._send(200, sess.query_session(no))
            if self.path.startswith("/student/"):
                parts = self.path.strip("/").split("/")
                _, site_id, ref = parts[0], parts[1], parts[2]
                return self._send(200, sess.student_view(site_id, ref))
            self._send(404, {"error": "unknown path"})
        except LessonPackError as err:
            self._send(409, {"error": str(err)})

    def do_POST(self):  # noqa: N802
        sess: MakeUpSession = self.server.sess  # type: ignore[attr-defined]
        try:
            body = self._body()
            rid = body.get("request_id")
            if not rid:
                return self._send(400, {"error": "request_id is required"})
            path = self.path
            if path == "/admin/clock":
                return self._send(200, sess.advance_clock(body["clock"], rid))
            if path == "/admin/session":
                return self._send(200, sess.add_session(
                    body["session_no"], body["subject_no"], body["site_id"],
                    body["start"], body["end"], body["seats"], rid,
                    body.get("replaces")))
            if path == "/admin/publish":
                return self._send(200, sess.publish(rid))
            if path == "/admin/suspend":
                return self._send(200, sess.suspend_and_replace(
                    body["old_session_no"], body["new_session_no"],
                    body["start"], body["end"], body["seats"], rid))
            if path == "/registration":
                return self._send(200, sess.register(
                    body["source_site"], body["round_id"],
                    body["student_ref"], body["packages"],
                    body["reachable_sites"], body["windows"], rid))
            if path == "/checkin":
                centre = sess.centres[body["centre_id"]]
                msg = centre.register_attendance(
                    body["credential"], rid, sess.office.clock)
                return self._send(200, sess.office.record_attendance(msg))
            self._send(404, {"error": "unknown path"})
        except LessonPackError as err:
            self._send(409, {"error": str(err)})

    def log_message(self, fmt, *args):  # quiet
        pass


def serve(workdir: str, port: int) -> None:
    root = os.path.abspath(workdir)
    grading, _, sites = _build_grading(root)
    sources = {s.site_id: grading.sources[s.site_id] for s in sites}
    sess = MakeUpSession(os.path.join(root, "makeup"), sites,
                         office_id="makeup-office-1")
    for site in sites:
        sess.add_site(site, score_providers=[sources[site.site_id]])
    for cid in ("site-a", "site-b", "site-c"):
        centre_dir = os.path.join(root, "makeup", "centre-" + cid)
        if os.path.isdir(centre_dir) and cid not in sess.centres:
            sess.add_centre(cid)
    sess._rebuild_office()
    sess._wire()
    httpd = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    httpd.sess = sess  # type: ignore[attr-defined]
    print(f"make-up office serving on http://127.0.0.1:{port}")
    httpd.serve_forever()


def demo(workdir: str, fresh: bool) -> dict:
    root = os.path.abspath(workdir)
    if fresh and os.path.exists(root):
        shutil.rmtree(root)
    os.makedirs(root, exist_ok=True)
    if not fresh and os.path.exists(os.path.join(root, "makeup", MARKER)):
        return resume_demo(root)
    return run_demo(root)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="lessonpack-makeup")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo", help="run the make-up workflow end to end")
    d.add_argument("--workdir", required=True)
    d.add_argument("--fresh", action="store_true")
    s = sub.add_parser("status", help="show persisted make-up state")
    s.add_argument("--workdir", required=True)
    sv = sub.add_parser("serve", help="expose the office over local HTTP")
    sv.add_argument("--workdir", required=True)
    sv.add_argument("--port", type=int, default=8120)
    args = ap.parse_args(argv)
    if args.cmd == "demo":
        print(json.dumps(demo(args.workdir, args.fresh), indent=2,
                         ensure_ascii=False, default=str))
    elif args.cmd == "status":
        print(json.dumps(status(args.workdir), indent=2,
                         ensure_ascii=False, default=str))
    else:
        serve(args.workdir, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
