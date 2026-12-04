"""Blind external grading: handoff, capacity, scoring, replay, restart."""
from __future__ import annotations

import os
import unittest

from support import LessonPackTestCase, simple_spec
from lessonpack import model as model_mod
from lessonpack.distribution import prepare
from lessonpack.review_common import (
    check_teacher_privacy, synthetic_paper,
)
from lessonpack.review_session import GradingSession


class GradingFixture(LessonPackTestCase):
    def site_with_papers(self, refs=("S1", "S2", "S3"), answers=None,
                         site_id="site-a", uuid="u-1"):
        """One sealed package whose roster is fully collected."""
        fx = self.mk(site_id=site_id, students=[
            {"student_ref": r, "display_name": "Name-" + r} for r in refs])
        fx.site.seal_roster(2)
        prep = fx.prepare(simple_spec(site_id=site_id, uuid=uuid))
        answers = answers or [str(i) for i in range(len(refs))]
        for ref, a in zip(refs, answers):
            fx.site.submit_paper(
                ref, synthetic_paper("Prompt", [a], "prompt-1"),
                prep["package_id"])
        return fx, prep

    def session(self, tmp, sites, cap=4, max_score=100, teachers=("t1", "t2")):
        sess = GradingSession(tmp, sites, max_score=max_score,
                              teacher_capacity=cap)
        for t in teachers:
            sess.add_teacher(t)
        sess.start()
        return sess


class HandoffTests(GradingFixture):
    def test_handoff_requires_a_fully_collected_package(self):
        fx = self.mk()
        fx.site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        fx.site.submit_paper("S1", synthetic_paper("P", ["x"], "p1"),
                             prep["package_id"])
        sess = self.session(fx.tmp, [fx.site], teachers=("t1",))
        with self.assertRaisesMsg(model_mod.SecurityViolation, "not complete"):
            sess.sources["site-a"].eligible_refs(prep["package_id"])

    def test_handoff_bytes_must_match_durable_submission(self):
        fx, prep = self.site_with_papers()
        sess = self.session(fx.tmp, [fx.site], teachers=("t1",))
        # Start from a valid handoff, then corrupt the paper on disk.
        sess.sources["site-a"].handoff_message(prep["package_id"], "S1")
        path = fx.site._paper_path(prep["package_id"], "S1")
        with open(path, "wb") as fh:
            fh.write(b'{"kind":"synthetic-paper","responses":["evil"]}')
        with self.assertRaisesMsg(model_mod.IntegrityError, "match"):
            sess.sources["site-a"].handoff_message(prep["package_id"], "S1")

    def test_non_synthetic_paper_is_refused(self):
        fx = self.mk()
        fx.site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        for ref in ("S1", "S2", "S3"):
            fx.site.submit_paper(ref, b"plain|" + ref.encode(),
                                 prep["package_id"])
        sess = self.session(fx.tmp, [fx.site], teachers=("t1",))
        with self.assertRaisesMsg(model_mod.SecurityViolation, "synthetic"):
            sess.sources["site-a"].handoff_message(prep["package_id"], "S1")

    def test_identical_papers_get_separate_codes_and_archives(self):
        same = synthetic_paper("Prompt", ["same"], "prompt-1")
        fx = self.mk()
        fx.site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        for ref in ("S1", "S2", "S3"):
            fx.site.submit_paper(ref, same, prep["package_id"])
        sess = self.session(fx.tmp, [fx.site], teachers=("t1", "t2"))
        codes = sess.handoff_package("site-a", prep["package_id"])
        self.assertEqual(len(codes), 3)
        self.assertEqual(len(set(codes.values())), 3, "one code per paper")
        # Also identical bytes from a *different* package stay separate.
        fx2 = self.mk(site_id="site-b", students=[
            {"student_ref": "S1", "display_name": "Other"}])
        fx2.site.seal_roster(2)
        prep2 = fx2.prepare(simple_spec(site_id="site-b", uuid="u-2"))
        fx2.site.submit_paper("S1", same, prep2["package_id"])
        sess.add_site(fx2.site)
        sess.add_teacher("t3")
        sess._rebuild_office()
        sess._wire()
        sess.office.set_batch("B1", 100, 4)
        sess.start()
        codes2 = sess.handoff_package("site-b", prep2["package_id"])
        self.assertEqual(len(codes2), 1)
        self.assertNotIn(list(codes2.values())[0], set(codes.values()))
        self.assertEqual(len(sess.office.papers), 4)

    def test_teacher_never_sees_source_student_or_answer(self):
        fx, prep = self.site_with_papers()
        sess = self.session(fx.tmp, [fx.site], teachers=("t1",))
        codes = sess.handoff_package("site-a", prep["package_id"])
        code = sorted(codes.values())[0]
        aid = sess.assign_and_send(code, "t1")["assignment_id"]
        sess.deliver()
        teacher_view = {
            "assignment_id": aid,
            "blind_code": code,
            "paper_bytes": sess.teachers["t1"].read_paper(aid),
            "max_score": 100.0,
        }
        raw = repr(teacher_view)
        for secret in ("site-a", "S1", "S2", "S3", "Name-S1",
                       prep["package_id"],
                       fx.site.journal.record_for(
                           prep["package_id"], "S1")["paper_commitment"],
                       "证明略", "q1", "lessonpack/answer"):
            self.assertNotIn(secret, raw)
        # A teacher-facing envelope carrying the student is refused outright.
        with self.assertRaisesMsg(model_mod.SecurityViolation, "student_ref"):
            check_teacher_privacy({"kind": "x", "student_ref": "S1"})
        # And the office will not mint one.
        with self.assertRaisesMsg(model_mod.SecurityViolation, "forbidden"):
            check_teacher_privacy({"package_id": "LP-x"})


class DisconnectedHandoffTests(GradingFixture):
    def test_handoff_queued_while_office_is_down_then_delivered(self):
        fx, prep = self.site_with_papers()
        sess = self.session(fx.tmp, [fx.site], teachers=("t1",))
        sess.disconnect("office")
        codes = sess.handoff_package("site-a", prep["package_id"])
        self.assertEqual(codes, {}, "no codes before the office replies")
        self.assertEqual(len(sess.pending("office")), 3)
        self.assertEqual(len(sess.office.papers), 0)
        sess.connect("office")
        codes = sess.blind_codes("site-a", prep["package_id"])
        self.assertEqual(len(codes), 3)
        self.assertEqual(len(set(codes.values())), 3)
        # Replaying the queue does not mint extra papers.
        sess.deliver(["office"])
        self.assertEqual(len(sess.office.papers), 3)

    def test_claim_queued_while_office_is_down_is_answered_later(self):
        fx, prep = self.site_with_papers()
        sess = self.session(fx.tmp, [fx.site], teachers=("t1",))
        codes = sess.handoff_package("site-a", prep["package_id"])
        sess.deliver()
        for code in codes.values():
            aid = sess.assign_and_send(code, "t1")["assignment_id"]
            sess.deliver()
            sess.teacher_score("t1", aid, 82)
        sess.deliver()
        sess.disconnect("office")
        ref = sorted(codes)[0]
        self.assertIsNone(sess.claim_score("site-a", prep["package_id"], ref))
        self.assertEqual(len(sess.pending("office")), 1)
        sess.connect("office")
        got = sess.sources["site-a"].score_for(prep["package_id"], ref)
        self.assertEqual(got["score"], 82)


class CapacityTests(GradingFixture):
    def test_capacity_counts_open_held_and_scored(self):
        fx, prep = self.site_with_papers()
        sess = self.session(fx.tmp, [fx.site], cap=2, teachers=("t1", "t2"))
        codes = sess.handoff_package("site-a", prep["package_id"])
        sess.deliver()
        a, b, c = sorted(codes.values())
        sess.assign_and_send(a, "t1")
        sess.assign_and_send(b, "t1")
        sess.deliver()
        with self.assertRaisesMsg(model_mod.ConflictError, "capacity"):
            sess.assign_and_send(c, "t1")
        # Scoring one frees nothing (scored papers still count), but a
        # withdrawn unscored assignment frees its slot.
        sess.teacher_score("t1", sess.office.assignments[
            [k for k, v in sess.office.assignments.items()
             if v["blind_code"] == b][0]]["assignment_id"], 70)
        sess.deliver()
        self.assertEqual(sess.office.capacity_used("t1", "B1"), 2)
        sess.withdraw([k for k, v in sess.office.assignments.items()
                       if v["blind_code"] == a][0])
        self.assertEqual(sess.office.capacity_used("t1", "B1"), 1,
                         "withdrawing an unscored task releases its slot")
        sess.assign_and_send(c, "t1")
        self.assertEqual(sess.office.capacity_used("t1", "B1"), 2)

    def test_replayed_assignment_does_not_consume_twice(self):
        fx, prep = self.site_with_papers()
        sess = self.session(fx.tmp, [fx.site], cap=2, teachers=("t1",))
        codes = sess.handoff_package("site-a", prep["package_id"])
        sess.deliver()
        code = sorted(codes.values())[0]
        first = sess.assign_and_send(code, "t1", msg_id="M-A")
        again = sess.office.assign("B1", code, "t1", msg_id="M-A")
        self.assertEqual(first["assignment_id"], again["assignment_id"])
        self.assertEqual(sess.office.capacity_used("t1", "B1"), 1)


class ScoreTests(GradingFixture):
    def _ready(self, cap=4, teachers=("t1", "t2")):
        fx, prep = self.site_with_papers()
        sess = self.session(fx.tmp, [fx.site], cap=cap, teachers=teachers)
        codes = sess.handoff_package("site-a", prep["package_id"])
        sess.deliver()
        return fx, prep, sess, codes

    def test_integer_score_in_range_only(self):
        fx, prep, sess, codes = self._ready()
        aid = sess.assign_and_send(sorted(codes.values())[0], "t1")[
            "assignment_id"]
        sess.deliver()
        with self.assertRaisesMsg(model_mod.ConflictError, "integer"):
            sess.teachers["t1"].register_score(aid, 1.5)
        with self.assertRaisesMsg(model_mod.ConflictError, "between 0 and"):
            sess.teachers["t1"].register_score(aid, 101)
        with self.assertRaisesMsg(model_mod.ConflictError, "between 0 and"):
            sess.teachers["t1"].register_score(aid, -1)
        sess.teacher_score("t1", aid, 100)   # inclusive upper bound
        sess.deliver()
        st = sess.office.paper_state(sorted(codes.values())[0])
        self.assertEqual(st["official_score"], 100)
        self.assertEqual(st["state"], "archived")

    def test_registration_is_durable_offline_and_callback_is_late(self):
        fx, prep, sess, codes = self._ready()
        code = sorted(codes.values())[0]
        aid = sess.assign_and_send(code, "t1")["assignment_id"]
        sess.deliver()
        sess.disconnect("office")
        msg = sess.teacher_score("t1", aid, 61)
        # Offline: registration succeeded on the teacher's disk alone.
        self.assertEqual(sess.teachers["t1"].score_of(aid), 61)
        self.assertEqual(sess.office.paper_state(code)["state"], "pending_review")
        self.assertEqual(sess.pending("office"), [msg["msg_id"]])
        sess.connect("office")
        self.assertEqual(sess.office.paper_state(code)["official_score"], 61)
        self.assertEqual(sess.office.paper_state(code)["state"], "archived")

    def test_replayed_callback_records_one_official_score(self):
        fx, prep, sess, codes = self._ready()
        code = sorted(codes.values())[0]
        aid = sess.assign_and_send(code, "t1")["assignment_id"]
        sess.deliver()
        sess.teacher_score("t1", aid, 75, msg_id="S-1")
        sess.deliver()
        # Replay the identical operation (e.g. after a lost ack).
        sess.teacer = None
        msg = sess.teachers["t1"].register_score(aid, 75, msg_id="S-1")
        sess.mail.send("teacher:t1", "office", msg)
        sess.deliver()
        self.assertEqual(sess.office.paper_state(code)["official_score"], 75)
        self.assertEqual(sess.office.paper_state(code)["state"], "archived")

    def test_second_score_cannot_replace_the_first(self):
        fx, prep, sess, codes = self._ready()
        code = sorted(codes.values())[0]
        aid = sess.assign_and_send(code, "t1")["assignment_id"]
        sess.deliver()
        sess.teacher_score("t1", aid, 40)
        sess.deliver()
        with self.assertRaisesMsg(model_mod.ConflictError, "already"):
            sess.teachers["t1"].register_score(aid, 90)
        sess.office.receive_score(_rag_score(sess, "t1", aid, 90, "other"))
        self.assertEqual(sess.office.paper_state(code)["official_score"], 40)

    def test_source_claims_only_its_own_archived_score(self):
        fx, prep, sess, codes = self._ready()
        for ref, code in codes.items():
            aid = sess.assign_and_send(code, "t1")["assignment_id"]
            sess.deliver()
            sess.teacher_score("t1", aid, 70)
        sess.deliver()
        got = sess.claim_all("site-a", prep["package_id"])
        self.assertEqual(set(got), set(codes))
        for ref, rec in got.items():
            self.assertEqual(rec["score"], 70)
            self.assertEqual(rec["student_ref"], ref)
            self.assertEqual(rec["blind_code"], codes[ref])
        # Claiming an unarchived paper is refused, not silently guessed.
        fx2, prep2 = self.site_with_papers(site_id="site-b", uuid="u-2",
                                           refs=("S9",))
        sess.add_site(fx2.site)
        sess.add_teacher("t3")
        sess._rebuild_office()
        sess._wire()
        sess.office.set_batch("B1", 100, 4)
        sess.start()
        codes2 = sess.handoff_package("site-b", prep2["package_id"])
        self.assertIsNone(sess.claim_score(
            "site-b", prep2["package_id"], "S9"))
        self.assertRaisesMsg(model_mod.ConflictError, "no archived",
                             sess.sources["site-b"].score_for,
                             prep2["package_id"], "S9")


class TransferTests(GradingFixture):
    def _ready(self, cap=2, teachers=("t1", "t2")):
        fx, prep = self.site_with_papers()
        sess = self.session(fx.tmp, [fx.site], cap=cap, teachers=teachers)
        codes = sess.handoff_package("site-a", prep["package_id"])
        sess.deliver()
        code = sorted(codes.values())[0]
        first = sess.assign_and_send(code, "t1")
        sess.deliver()
        return fx, prep, sess, codes, code, first

    def test_replacement_waits_for_stop_confirmation(self):
        fx, prep, sess, codes, code, first = self._ready()
        sess.disconnect("t1")
        sess.transfer(code, "t2")
        self.assertEqual(sess.office.paper_state(code)["state"],
                         "transfer_pending")
        stops = [p for p in sess.mail.queued_payloads("teacher:t1")
                 if p["kind"] == "stop-request"]
        self.assertEqual(len(stops), 1)
        self.assertEqual(stops[0]["assignment_id"], first["assignment_id"])
        # The stand-in slot already occupies t2's capacity.
        self.assertEqual(sess.office.capacity_used("t2", "B1"), 1)
        # No replacement envelope is delivered before the stop ack.
        self.assertFalse(any(p["kind"] == "teacher-assignment" and
                             p["blind_code"] == code
                             for p in sess.mail.queued_payloads("teacher:t2")))

    def test_absent_teacher_score_before_stop_is_kept(self):
        fx, prep, sess, codes, code, first = self._ready()
        sess.disconnect("t1")
        sess.transfer(code, "t2")
        # t1 still accepts this task locally: it registers before the stop.
        sess.teacher_score("t1", first["assignment_id"], 88)
        sess.connect("t2", deliver=False)
        sess.deliver(["office"])      # late score reaches office first
        st = sess.office.paper_state(code)
        self.assertEqual(st["state"], "archived")
        self.assertEqual(st["official_score"], 88)
        # The held stand-in slot is released with no grading on t2.
        self.assertEqual(sess.office.capacity_used("t2", "B1"), 0)
        sess.deliver(["teacher:t1"])  # stop -> ack (late, harmless)
        sess.deliver(["office"])
        self.assertEqual(sess.office.paper_state(code)["official_score"], 88)
        self.assertIsNone(sess.teachers["t2"].score_of(
            [a for a in sess.office.assignments.values()
             if a["kind_of"] == "replacement" and a["blind_code"] == code][0]
            ["assignment_id"]))

    def test_replacement_starts_when_old_stop_is_confirmed(self):
        fx, prep, sess, codes, code, first = self._ready()
        sess.transfer(code, "t2")
        sess.deliver()
        st = sess.office.paper_state(code)
        self.assertEqual(st["state"], "pending_review")
        self.assertTrue(st["stop_acked"])
        repl = [a for a in sess.office.assignments.values()
                if a["kind_of"] == "replacement" and a["blind_code"] == code][0]
        self.assertIn(repl["assignment_id"],
                      [w["assignment_id"]
                       for w in sess.teachers["t2"].worklist()])
        sess.teacher_score("t2", repl["assignment_id"], 55)
        sess.deliver()
        self.assertEqual(sess.office.paper_state(code)["official_score"], 55)
        with self.assertRaisesMsg(model_mod.ConflictError, "stopped"):
            sess.teachers["t1"].register_score(first["assignment_id"], 99)

    def test_late_duplicated_across_acks_reach_the_same_outcome(self):
        fx, prep, sess, codes, code, first = self._ready()
        sess.disconnect("t1")
        sess.transfer(code, "t2")
        sess.teacher_score("t1", first["assignment_id"], 64)
        sess.connect("t1", deliver=False)
        sess.connect("t2", deliver=False)
        # Stop ack routed after the score, delivered twice, then office twice.
        sess.deliver(["teacher:t1"], duplicates=False)
        sess.deliver(["office"], duplicates=True)
        st = sess.office.paper_state(code)
        self.assertEqual(st["official_score"], 64)
        self.assertEqual(st["state"], "archived")
        self.assertEqual(len(sess.office.teacher_workload("t2", "B1")), 0)

    def test_out_of_order_ack_before_score_still_keeps_real_result(self):
        """A stop confirmation may overtake the score it predates."""
        fx, prep, sess, codes, code, first = self._ready()
        sess.disconnect("t1")
        sess.transfer(code, "t2")
        # Registered before the stop reached t1, so its seq <= closed_seq.
        msg = sess.teacher_score("t1", first["assignment_id"], 79)
        sess.connect("t2", deliver=False)
        # Deliver the t1 queue (stop -> ack), but hold the score back by
        # delivering the office queue in reverse: the ack is newest.
        sess.deliver(["teacher:t1"])
        ids = sess.pending("office")
        self.assertIn(msg["msg_id"], ids)
        ack_ids = [e["msg_id"] for e in sess.mail.pending("office")
                   if e["payload"].get("kind") == "stop-ack"]
        self.assertTrue(ack_ids, "the stop confirmation is queued")
        sess.deliver(["office"], order=list(reversed(ids)))
        st = sess.office.paper_state(code)
        self.assertEqual(st["official_score"], 79)
        self.assertEqual(st["state"], "archived")
        self.assertEqual(sess.office.capacity_used("t2", "B1"), 0)

    def test_score_registered_after_close_is_refused_by_the_office(self):
        fx, prep, sess, codes, code, first = self._ready()
        sess.transfer(code, "t2")
        sess.deliver()          # stop ack, replacement live
        forged = _rag_score(sess, "t1", first["assignment_id"], 99, "late-1")
        reply = sess.office.receive_score(forged)
        self.assertFalse(reply["accepted"])
        self.assertIsNone(sess.office.paper_state(code)["official_score"])
        self.assertEqual(sess.office.paper_state(code)["state"],
                         "pending_review")

    def test_never_scored_old_cannot_inject_after_stop(self):
        fx, prep, sess, codes, code, first = self._ready()
        sess.transfer(code, "t2")
        sess.deliver()  # stop ack, replacement starts
        try:
            sess.teachers["t1"].register_score(first["assignment_id"], 99)
            raised = False
        except model_mod.ConflictError:
            raised = True
        self.assertTrue(raised, "closed teacher refuses a new score")
        self.assertIsNone(sess.office.paper_state(code)["official_score"])


class TransferAcrossRestartTests(GradingFixture):
    def test_queued_transfer_completes_after_all_roles_reboot(self):
        fx, prep = self.site_with_papers()
        sess = self.session(fx.tmp, [fx.site], cap=2, teachers=("t1", "t2"))
        codes = sess.handoff_package("site-a", prep["package_id"])
        sess.deliver()
        code = sorted(codes.values())[0]
        sess.assign_and_send(code, "t1")
        sess.deliver()
        sess.disconnect("t1")           # the old teacher goes silent
        sess.transfer(code, "t2")       # only the stop is queued
        # Every in-memory role is dropped, as after a power cut.
        sess2 = GradingSession(fx.tmp, [fx.site], max_score=100,
                               teacher_capacity=2)
        sess2.add_teacher("t1")
        sess2.add_teacher("t2")
        sess2.start(deliver=False)
        self.assertEqual(sess2.office.paper_state(code)["state"],
                         "transfer_pending")
        sess2.start()                   # t1 is reachable again
        st = sess2.office.paper_state(code)
        self.assertEqual(st["state"], "pending_review")
        self.assertTrue(st["stop_acked"])
        repl = [a for a in sess2.office.assignments.values()
                if a["kind_of"] == "replacement"
                and a["blind_code"] == code][0]
        self.assertIn(repl["assignment_id"],
                      [w["assignment_id"]
                       for w in sess2.teachers["t2"].worklist()])
        sess2.teacher_score("t2", repl["assignment_id"], 61)
        sess2.deliver()
        self.assertEqual(sess2.office.paper_state(code)["official_score"], 61)
        ref = [r for r, c in codes.items() if c == code][0]
        got = sess2.claim_all("site-a", prep["package_id"])
        self.assertEqual(got[ref]["score"], 61)


class RestartTests(GradingFixture):
    def test_unfinished_work_survives_restart_and_replay(self):
        fx, prep = self.site_with_papers()
        sess = self.session(fx.tmp, [fx.site], cap=1, teachers=("t1",))
        codes = sess.handoff_package("site-a", prep["package_id"])
        sess.deliver()
        code = sorted(codes.values())[0]
        aid = sess.assign_and_send(code, "t1")["assignment_id"]
        sess.deliver()
        sess.disconnect("office")
        sess.teacher_score("t1", aid, 90, msg_id="M-1")
        # Rebuild every role from disk (as after a crash) and replay.
        sess2 = GradingSession(fx.tmp, [fx.site], max_score=100,
                               teacher_capacity=1)
        sess2.add_teacher("t1")
        sess2.start(deliver=False)
        self.assertEqual(sess2.office.paper_state(code)["state"],
                         "pending_review")
        self.assertEqual(sess2.teachers["t1"].score_of(aid), 90)
        self.assertEqual(sess2.pending("office"), ["M-1"])
        sess2.connect("office")
        self.assertEqual(sess2.office.paper_state(code)["state"], "archived")
        self.assertEqual(sess2.office.paper_state(code)["official_score"], 90)
        # A replayed callback after the reboot changes nothing.
        msg = sess2.teachers["t1"].register_score(aid, 90, msg_id="M-1")
        sess2.mail.send("teacher:t1", "office", msg)
        sess2.deliver()
        self.assertEqual(len(sess2.office.papers), 3)
        self.assertEqual(sess2.office.capacity_used("t1", "B1"), 1)

    def test_source_site_reload_keeps_handoffs_and_scores(self):
        fx, prep = self.site_with_papers()
        sess = self.session(fx.tmp, [fx.site], teachers=("t1",))
        codes = sess.handoff_package("site-a", prep["package_id"])
        aid = sess.assign_and_send(sorted(codes.values())[0], "t1")[
            "assignment_id"]
        sess.deliver()
        sess.teacher_score("t1", aid, 66)
        sess.deliver()
        claimed = sess.claim_all("site-a", prep["package_id"])
        # Reopen the session: the source's own journal still has the codes
        # and the archived score.
        sess2 = GradingSession(fx.tmp, [fx.site], max_score=100,
                               teacher_capacity=4)
        sess2.add_teacher("t1")
        sess2.start(deliver=False)
        ref = [r for r, c in codes.items() if c == sorted(codes.values())[0]][0]
        self.assertEqual(sess2.sources["site-a"].score_for(
            prep["package_id"], ref)["score"], claimed[ref]["score"])


class IdenticalPaperTests(GradingFixture):
    def test_identical_papers_graded_and_archived_independently(self):
        same = synthetic_paper("Prompt", ["same answers"], "prompt-1")
        fx = self.mk(students=[
            {"student_ref": r, "display_name": "N-" + r}
            for r in ("S1", "S2", "S3")])
        fx.site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        for ref in ("S1", "S2", "S3"):
            fx.site.submit_paper(ref, same, prep["package_id"])
        sess = self.session(fx.tmp, [fx.site], teachers=("t1", "t2"))
        codes = sess.handoff_package("site-a", prep["package_id"])
        sess.deliver()
        c1, c2, c3 = codes["S1"], codes["S2"], codes["S3"]
        self.assertEqual(len({c1, c2, c3}), 3)
        for code, value in ((c1, 100), (c2, 0), (c3, 55)):
            aid = sess.assign_and_send(code, "t1")["assignment_id"]
            sess.deliver()
            sess.teacher_score("t1", aid, value)
        sess.deliver()
        for code, value in ((c1, 100), (c2, 0), (c3, 55)):
            st = sess.office.paper_state(code)
            self.assertEqual(st["official_score"], value)
            self.assertEqual(st["state"], "archived")
        claimed = sess.claim_all("site-a", prep["package_id"])
        self.assertEqual({r: rec["score"] for r, rec in claimed.items()},
                         {"S1": 100, "S2": 0, "S3": 55})


def _rag_score(sess, teacher, aid, value, msg_id):
    """A validly signed *other* score for the same assignment."""
    t = sess.teachers[teacher]
    rec = t.assignments[aid]
    body = {"kind": "teacher-score", "msg_id": msg_id,
            "assignment_id": aid, "teacher": teacher,
            "blind_code": rec["blind_code"], "score": value,
            "max_score": rec["max_score"], "registered_at": 0, "seq": 100}
    return t.key.sign(body, "lessonpack/grading-v1:score",
                      "external-teacher")


if __name__ == "__main__":
    unittest.main()
