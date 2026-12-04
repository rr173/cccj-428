"""Runnable backend for blind external grading.

Usage
-----
::

    python3 -m lessonpack.review_cli demo --workdir /tmp/grading --fresh
    python3 -m lessonpack.review_cli demo --workdir /tmp/grading          # resume
    python3 -m lessonpack.review_cli status --workdir /tmp/grading

The demo creates durable role directories (source-site disks, one exam-office
disk, one disk per external teacher) and exercises:

1. handoff of every paper of a fully collected package, including
   byte-identical papers that stay separate;
2. per-paper assignment inside the teacher's capacity;
3. scoring, including a score registered while the teacher is disconnected;
4. a teacher going silent: a stand-in slot is held and a late score is kept;
5. a clean transfer where the old teacher never scores;
6. a restart from disk and a replayed operation;
7. source sites claiming archived scores by their own student refs.

Run it without ``--fresh`` afterwards to resume the same on-disk state: the
unfinished paper is re-checked and queues are shown.  Replaying an operation
never consumes extra capacity or records a second score.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil

from .distribution import PackageSpec, prepare
from .model import EncryptionKey, SigningKey, atomic_write_json
from .review_common import synthetic_paper
from .review_session import GradingSession
from .site import AnswerNode, MainSchool, Network, TeachingSite

PUBLIC = {"chapter_1": "第一章（公开授权）", "chapter_2": "第二章（公开授权）"}
ANSWER = {"q1": "42", "q2": "合成答案要点"}
MARKER = "demo-result.json"


def _key(root: str, name: str) -> SigningKey:
    """Load a role key from disk, or create and save it once."""
    path = os.path.join(root, "keys", name + ".key")
    if os.path.exists(path):
        return SigningKey.load(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    key = SigningKey.generate()
    key.save(path)
    return key


def _build_site(root: str, site_id: str, refs: list[str],
                answers: list[str]):
    """Create or reopen one source site with a sealed, collected package."""
    net = Network()
    main = MainSchool("main-" + site_id,
                      os.path.join(root, "main-" + site_id), net,
                      _key(root, "main-" + site_id))
    site = TeachingSite(site_id, os.path.join(root, "disk-" + site_id), net,
                        _key(root, "site-" + site_id))
    nodes = [AnswerNode(f"{site_id}-n{i}",
                        os.path.join(root, f"{site_id}-node{i}"), net,
                        _key(root, f"{site_id}-node{i}"),
                        EncryptionKey.generate(),
                        main.authority_key.public, site.site_key.public)
             for i in range(3)]
    spec = PackageSpec(site_id, exam_uuid="exam-" + site_id)
    package_id = spec.identity()["package_id"]
    if os.path.exists(site.roster_journal_path()):
        # Reopen the durable disk; do not reissue or re-seal anything.
        site.restore(main.key.public)
        view = site.read_public_offline(package_id)
        return site, {"package_id": package_id,
                      "manifest": view["seal_manifest"]}, main, nodes
    site.install_roster(
        [{"student_ref": r, "display_name": "学生-" + r} for r in refs],
        main.key.public, 1)
    site.seal_roster(2)
    prep = prepare(spec, site, main, nodes, PUBLIC, ANSWER)
    for ref, answer in zip(refs, answers):
        site.submit_paper(
            ref, synthetic_paper("同一道合成题", [answer], "prompt-1"),
            prep["package_id"])
    return site, prep, main, nodes


def _sites(root: str):
    """Two source sites; site-b reuses byte-identical paper text."""
    return _build_site(root, "site-a", ["S1", "S2", "S3"],
                       ["答甲", "答乙", "答丙"])[:2] + \
        _build_site(root, "site-b", ["S9", "S10"], ["答甲", "答乙"])[:2]


def _open_session(root: str, sites) -> GradingSession:
    sess = GradingSession(root, sites, office_id="office-1", batch_id="B1",
                          max_score=100, teacher_capacity=3)
    for t in ("t1", "t2", "t3"):
        sess.add_teacher(t)
    sess.start(deliver=False)
    return sess


def _aid(sess: GradingSession, blind_code: str) -> str:
    return [a["assignment_id"] for a in sess.office.assignments.values()
            if a["blind_code"] == blind_code][0]


def run_demo(root: str) -> dict:
    """First run: walk the whole workflow and persist the result."""
    site_a, prep_a, site_b, prep_b = _sites(root)
    sess = _open_session(root, [site_a, site_b])
    sess.start()
    out: dict = {"root": root, "max_score": 100, "teacher_capacity": 3}

    # -- 1. handoffs -------------------------------------------------------
    codes_a = sess.handoff_package("site-a", prep_a["package_id"])
    codes_b = sess.handoff_package("site-b", prep_b["package_id"])
    sess.deliver()
    out["handoff"] = {"site-a": codes_a, "site-b": codes_b,
                      "distinct_blind_codes":
                          len(set(codes_a.values()) | set(codes_b.values()))}

    # -- 2. assignments ----------------------------------------------------
    sess.assign_and_send(codes_a["S1"], "t1")    # t1 will go silent
    sess.assign_and_send(codes_a["S2"], "t2")
    sess.assign_and_send(codes_a["S3"], "t3")
    sess.assign_and_send(codes_b["S9"], "t2")
    sess.assign_and_send(codes_b["S10"], "t3")
    sess.deliver()
    out["assigned"] = {t: len(sess.office.teacher_workload(t, "B1"))
                       for t in ("t1", "t2", "t3")}

    # -- 3. scores: t3 registers while disconnected ------------------------
    sess.disconnect("t3")
    t3_aid = _aid(sess, codes_a["S3"])
    sess.teacher_score("t2", _aid(sess, codes_a["S2"]), 74)
    sess.teacher_score("t3", t3_aid, 63)
    out["offline_registration"] = {
        "queued_to_office_before_delivery": sess.pending("office"),
        "t3_local_score": sess.teachers["t3"].score_of(t3_aid)}
    sess.deliver()

    # -- 4. t1 goes silent, stand-in held, late score kept -----------------
    sess.disconnect("t1")
    sess.transfer(codes_a["S1"], "t2")
    sess.teacher_score("t1", _aid(sess, codes_a["S1"]), 88)  # before stop
    sess.connect("t3")
    sess.deliver(["office"])          # late score reaches office first
    sess.deliver(["teacher:t1"])      # stop reaches t1, it acks
    sess.deliver(["office"])          # ack is late/duplicate-safe
    st = sess.office.paper_state(codes_a["S1"])
    out["late_score"] = {
        "state": st["state"], "official_score": st["official_score"],
        "t2_capacity_after_release": sess.office.capacity_used("t2", "B1")}
    sess.connect("t1")

    # -- 5. clean transfer: old teacher never scores -----------------------
    sess.transfer(codes_b["S10"], "t1")  # t3's S10 is handed over, unscored
    sess.deliver()
    repl = [a for a in sess.office.assignments.values()
            if a["kind_of"] == "replacement"
            and a["blind_code"] == codes_b["S10"]][0]
    sess.teacher_score("t1", repl["assignment_id"], 57)
    sess.deliver()
    st2 = sess.office.paper_state(codes_b["S10"])
    out["clean_transfer"] = {"state": st2["state"],
                             "official_score": st2["official_score"]}

    # -- 6. restart from disk + replay -------------------------------------
    sess = _open_session(root, [site_a, site_b])
    existing = [a for a in sess.office.assignments.values()
                if a["blind_code"] == codes_a["S2"]][0]
    sess.office.assign("B1", codes_a["S2"], "t2",
                       msg_id=existing["msg_id"])   # replay twice
    sess.office.assign("B1", codes_a["S2"], "t2", msg_id=existing["msg_id"])
    sess.deliver()
    overview = sess.office.batch_overview("B1")
    out["restart_and_replay"] = {"archived": overview["archived"],
                                 "pending_review": overview["pending_review"],
                                 "capacity_t2": sess.office.capacity_used(
                                     "t2", "B1")}

    # -- 7. claims ---------------------------------------------------------
    out["claimed_site_a"] = sess.claim_all("site-a", prep_a["package_id"])
    out["claimed_site_b"] = sess.claim_all("site-b", prep_b["package_id"])
    out["overview"] = sess.office.batch_overview("B1")
    out["teacher_view_has_no_identity"] = _teacher_view_is_blind(sess)
    atomic_write_json(os.path.join(root, MARKER), out)
    return out


def resume_demo(root: str) -> dict:
    """Second run: reopen every role from disk and finish what is queued."""
    site_a, prep_a, site_b, prep_b = _sites(root)
    sess = _open_session(root, [site_a, site_b])
    before = sess.office.batch_overview("B1")
    queued = {e: sess.pending(e) for e in
              ("office", "teacher:t1", "teacher:t2", "teacher:t3")}
    sess.start()                       # deliver any outstanding messages
    after = sess.office.batch_overview("B1")
    claimed = sess.claim_all("site-a", prep_a["package_id"])
    return {"root": root, "resumed": True,
            "queued_before": queued,
            "overview_before": before, "overview_after": after,
            "claimed_site_a": claimed,
            "scores_are_final": _scores_final(sess),
            "teacher_view_has_no_identity": _teacher_view_is_blind(sess)}


def _scores_final(sess: GradingSession) -> bool:
    """One official integer score per archived paper, all in range."""
    for p in sess.office.papers.values():
        if p["state"] != "archived":
            continue
        score = p["official_score"]
        if score is None or not isinstance(score["value"], int):
            return False
        if not (0 <= score["value"] <= p["max_score"]):
            return False
    return True


def _teacher_view_is_blind(sess: GradingSession) -> bool:
    forbidden = ("site-a", "site-b", "S1", "S2", "S3", "S9", "S10",
                 "学生", "package", "manifest", "answer", "roster")
    for teacher in sess.teachers.values():
        for item in teacher.worklist():
            raw = repr(item)
            if any(word in raw for word in forbidden):
                return False
    return True


def status(workdir: str) -> dict:
    root = os.path.abspath(workdir)
    site_a, _, site_b, _ = _sites(root)
    sess = _open_session(root, [site_a, site_b])
    return {"overview": sess.office.batch_overview("B1"),
            "capacity": {t: sess.office.capacity_used(t, "B1")
                         for t in ("t1", "t2", "t3")},
            "queues": {e: sess.pending(e) for e in
                       ("office", "teacher:t1", "teacher:t2",
                        "teacher:t3")}}


def demo(workdir: str, fresh: bool) -> dict:
    root = os.path.abspath(workdir)
    if fresh and os.path.exists(root):
        shutil.rmtree(root)
    os.makedirs(root, exist_ok=True)
    marker = os.path.join(root, MARKER)
    if not fresh and os.path.exists(marker):
        return resume_demo(root)
    return run_demo(root)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="lessonpack-review")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo", help="run the blind grading workflow end to end")
    d.add_argument("--workdir", default=None)
    d.add_argument("--fresh", action="store_true",
                   help="delete an existing workdir first")
    s = sub.add_parser("status", help="show persisted office state")
    s.add_argument("--workdir", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "demo":
        workdir = args.workdir or os.path.join(
            os.getcwd(), "lessonpack-grading-demo")
        print(json.dumps(demo(workdir, args.fresh), indent=2,
                         ensure_ascii=False, default=str))
    else:
        print(json.dumps(status(args.workdir), indent=2,
                         ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
