"""Make-up round: clock, credentials, check-in, suspension and restart."""
from __future__ import annotations

import shutil
import tempfile
import threading
import unittest

from makeup_support import SUBJECTS, MakeupWorld, wide_windows
from lessonpack.model import ConflictError, IntegrityError, SecurityViolation


class ClockAndCheckInTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mk-")
        self.world = MakeupWorld(self.tmp)
        self.sess = self.world.new_session()
        self.sess.create_round("R1", SUBJECTS, "r-create")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _publish_simple(self):
        s = self.sess
        s.add_session("E1", "K1", "site-a", 100, 200, 4, "e1")
        s.add_session("E2", "K2", "site-a", 210, 300, 4, "e2")
        s.add_session("E3", "K3", "site-a", 310, 400, 4, "e3")
        s.register("site-a", "R1", "S1", self.world.packages("site-a"),
                   ["site-a"], wide_windows("site-a"), "reg-s1")
        s.register("site-a", "R1", "S3", self.world.packages("site-a"),
                   ["site-a"], wide_windows("site-a"), "reg-s3")
        s.publish("pub")

    def test_clock_only_moves_forward(self):
        self.sess.advance_clock(10, "c1")
        self.assertEqual(self.sess.office.clock, 10)
        with self.assertRaises(ConflictError):
            self.sess.advance_clock(10, "c2")
        with self.assertRaises(ConflictError):
            self.sess.advance_clock(5, "c3")
        self.sess.advance_clock(11, "c4")
        self.assertEqual(self.sess.office.clock, 11)

    def test_check_in_only_during_session_window_half_open(self):
        self._publish_simple()
        view = self.sess.student_view("site-a", "S1")
        k1 = next(x for x in view["subjects"] if x["subject_no"] == "K1")
        cred = k1["credential"]
        # Before start.
        self.sess.advance_clock(99, "c-before")
        with self.assertRaises(ConflictError) as ctx:
            self.sess.check_in("site-a", cred, "ci-early")
        self.assertIn("not in progress", str(ctx.exception))
        # At start: in progress.
        self.sess.advance_clock(100, "c-start")
        ack = self.sess.check_in("site-a", cred, "ci-ok")
        self.assertTrue(ack["recorded"])
        # At end: window is [start,end), so end is already closed.
        self.sess.advance_clock(200, "c-end")
        cred3_view = self.sess.student_view("site-a", "S3")
        s3_cred = next(x for x in cred3_view["subjects"]
                       if x["subject_no"] == "K1")["credential"]
        with self.assertRaises(ConflictError) as ctx:
            self.sess.check_in("site-a", s3_cred, "ci-late")
        self.assertIn("not in progress", str(ctx.exception))

    def test_one_seat_admits_one_check_in(self):
        self._publish_simple()
        self.sess.advance_clock(120, "c")
        view = self.sess.student_view("site-a", "S1")
        cred = next(x for x in view["subjects"]
                    if x["subject_no"] == "K1")["credential"]
        self.sess.check_in("site-a", cred, "ci-1")
        # Re-sending the same request id is idempotent at the office.
        centre = self.sess.centres["site-a"]
        msg = centre.records["ci-1"]["message"]
        reply = self.sess.office.record_attendance(msg)
        self.assertTrue(reply["recorded"])
        self.assertEqual(self.sess.overview()["attendance_records"], 1)
        # A fresh request for the same seat is refused at the centre itself.
        with self.assertRaises(ConflictError) as ctx:
            centre.register_attendance(cred, "ci-2", 120)
        self.assertIn("already been checked in", str(ctx.exception))

    def test_foreign_centre_cannot_use_credential(self):
        self._publish_simple()
        view = self.sess.student_view("site-a", "S1")
        cred = next(x for x in view["subjects"]
                    if x["subject_no"] == "K1")["credential"]
        with self.assertRaises(ConflictError) as ctx:
            self.sess.centres["site-b"].observe_credential(cred)
        self.assertIn("another test centre", str(ctx.exception))

    def test_credential_binds_person_centre_and_session(self):
        self._publish_simple()
        view = self.sess.student_view("site-a", "S1")
        cred = next(x for x in view["subjects"]
                    if x["subject_no"] == "K1")["credential"]
        facts = self.sess.office.verify_credential(cred)
        self.assertEqual(facts["session"]["site_id"], "site-a")
        tampered = dict(cred)
        tampered["student_ref"] = "S3"
        with self.assertRaises(SecurityViolation):
            self.sess.office.verify_credential(tampered)


class SuspensionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mk-")
        self.world = MakeupWorld(self.tmp)
        self.sess = self.world.new_session()
        self.sess.create_round("R1", SUBJECTS, "r-create")
        s = self.sess
        # K2 is the bottleneck: one seat for the three K2-needing students,
        # so exactly two registrations are unplaced at first publication.
        s.add_session("E1", "K1", "site-a", 100, 200, 4, "e1")
        s.add_session("E2A", "K2", "site-a", 210, 260, 1, "e2a")
        s.add_session("E3", "K3", "site-a", 310, 400, 4, "e3")
        s.register("site-a", "R1", "S1", self.world.packages("site-a"),
                   ["site-a", "site-c"],
                   wide_windows("site-a", "site-c"), "r1")
        s.register("site-a", "R1", "S3", self.world.packages("site-a"),
                   ["site-a", "site-c"],
                   wide_windows("site-a", "site-c"), "r2")
        s.register("site-a", "R1", "S4", self.world.packages("site-a"),
                   ["site-a", "site-c"],
                   wide_windows("site-a", "site-c"), "r3")
        s.publish("pub")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _k2_of(self, site, ref):
        view = self.sess.student_view(site, ref)
        return next(x for x in view["subjects"]
                    if x["subject_no"] == "K2")

    def _arranged_refs(self):
        return [ref for ref in ("S1", "S3", "S4")
                if self.sess.student_view("site-a", ref)["state"]
                in ("arranged", "re-arranged")]

    def test_suspension_voids_credential_and_keeps_other_seats(self):
        s = self.sess
        arranged = self._arranged_refs()
        # S4 needs no K2, so it is fully arranged on K1/K3; among the K2
        # contenders the earliest registration (S1) takes the single seat.
        self.assertEqual(arranged, ["S1", "S4"])
        victim_ref = "S1"
        old_cred = self._k2_of("site-a", victim_ref)["credential"]
        # K1 attendance must survive the disruption.
        s.advance_clock(120, "c1")
        k1_view = s.student_view("site-a", victim_ref)
        k1_cred = next(x for x in k1_view["subjects"]
                       if x["subject_no"] == "K1")["credential"]
        s.check_in("site-a", k1_cred, "ci-k1")
        s.advance_clock(205, "c2")   # K1 ended, K2 not yet started
        s.suspend_and_replace("E2A", "E2C", 220, 250, 2, "sus-1")
        # Old credential is void.
        with self.assertRaises(SecurityViolation) as ctx:
            s.office.verify_credential(old_cred)
        self.assertIn("void", str(ctx.exception))
        # The K1 check-in survived untouched.
        self.assertEqual(s.overview()["attendance_records"], 1)
        after = s.student_view("site-a", victim_ref)
        new_k2 = next(x for x in after["subjects"]
                      if x["subject_no"] == "K2")
        self.assertEqual(new_k2["session_no"], "E2C")
        # Other subjects' credentials are unchanged.
        k1_after = next(x for x in after["subjects"]
                        if x["subject_no"] == "K1")
        self.assertEqual(k1_after["session_no"], "E1")

    def test_session_number_cannot_be_reused(self):
        # In a fresh, unpublished round a duplicate number is refused.
        world = MakeupWorld(tempfile.mkdtemp(prefix="mkn-"))
        self.addCleanup(lambda: shutil.rmtree(world.tmp, ignore_errors=True))
        fresh = world.new_session()
        fresh.create_round("RN", SUBJECTS, "rc")
        fresh.add_session("E1", "K1", "site-a", 100, 200, 2, "first")
        with self.assertRaises(ConflictError) as ctx:
            fresh.add_session("E1", "K2", "site-a", 400, 500, 2,
                              "reuse-before")
        self.assertIn("already used", str(ctx.exception))
        # In the published round, a replacement still cannot reuse the
        # suspended session's own number.
        self.sess.advance_clock(205, "c")
        self.sess.suspend_and_replace("E2A", "E2C", 220, 250, 2, "sus")
        with self.assertRaises(ConflictError) as ctx:
            self.sess.add_session("E2A", "K2", "site-a", 400, 500, 2,
                                  "reuse-after", replaces="E2A")
        self.assertIn("already used", str(ctx.exception))

    def test_ordinary_session_addition_is_closed_after_publication(self):
        with self.assertRaises(ConflictError) as ctx:
            self.sess.add_session("ENEW", "K2", "site-a", 400, 500, 2,
                                  "late-add")
        self.assertIn("only be added as the replacement", str(ctx.exception))

    def test_cannot_suspend_a_session_that_started(self):
        self.sess.advance_clock(220, "c")   # E2A [210,260) in progress
        with self.assertRaises(ConflictError) as ctx:
            self.sess.suspend_and_replace("E2A", "E2C", 230, 250, 2, "sus")
        self.assertIn("started", str(ctx.exception))

    def test_replacement_must_not_have_started(self):
        self.sess.advance_clock(205, "c")
        with self.assertRaises(ConflictError) as ctx:
            self.sess.suspend_and_replace("E2A", "E2C", 200, 250, 2, "sus")
        self.assertIn("replacement session must not have started",
                      str(ctx.exception))

    def test_rearrangement_only_covers_missing_subjects(self):
        s = self.sess
        s.advance_clock(205, "c")
        reply = s.suspend_and_replace("E2A", "E2C", 220, 250, 2, "sus")
        # The displaced student is re-arranged; retained seats are untouched.
        for ref in self._arranged_refs():
            view = s.student_view("site-a", ref)
            k1 = next(x for x in view["subjects"]
                      if x["subject_no"] == "K1")
            self.assertEqual(k1["session_no"], "E1")
            self.assertIn(view["state"],
                          ("arranged", "re-arranged", "still-unplaced"))
        self.assertGreaterEqual(reply["arranged_count"], 1)

    def test_first_publication_losers_never_re_enter_rearrangement(self):
        s = self.sess
        # Make K2 capacity reject one student entirely at first publication.
        # E2A/E2B hold two seats; three students need K2, so one is unplaced.
        pub = s.office
        unplaced = [k for k, r in pub.registrations.items()
                    if r["state"] == "unplaced"]
        self.assertTrue(unplaced)
        s.advance_clock(205, "c")
        s.suspend_and_replace("E2A", "E2C", 220, 250, 4, "sus")
        # Even with a large replacement room, the original loser stays out.
        for key in unplaced:
            self.assertEqual(pub.registrations[key]["state"], "unplaced")


class RestartTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mk-")
        self.world = MakeupWorld(self.tmp)
        self.sess = self.world.new_session()
        self.sess.create_round("R1", SUBJECTS, "r-create")
        s = self.sess
        s.add_session("E1", "K1", "site-a", 100, 200, 4, "e1")
        s.add_session("E2", "K2", "site-a", 210, 300, 4, "e2")
        s.add_session("E3", "K3", "site-a", 310, 400, 4, "e3")
        s.register("site-a", "R1", "S3", self.world.packages("site-a"),
                   ["site-a"], wide_windows("site-a"), "r3")
        s.publish("pub")
        s.advance_clock(120, "c")
        view = s.student_view("site-a", "S3")
        self.cred = next(x for x in view["subjects"]
                         if x["subject_no"] == "K1")["credential"]
        s.check_in("site-a", self.cred, "ci")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_state_survives_restart(self):
        reopened = self.world.reopen_session()
        self.assertEqual(reopened.office.clock, 120)
        view = reopened.student_view("site-a", "S3")
        self.assertEqual(view["state"], "arranged")
        k1 = next(x for x in view["subjects"] if x["subject_no"] == "K1")
        self.assertTrue(k1["attended"])
        self.assertEqual(k1["credential"]["credential_id"],
                         self.cred["credential_id"])
        # The session roll and attendance are queryable after restart.
        roll = reopened.query_session("E1")["roll"]
        self.assertTrue(any(r["student_ref"] == "S3" and r["attended"]
                            for r in roll))

    def test_replayed_write_after_restart_is_still_idempotent(self):
        reopened = self.world.reopen_session()
        centre = reopened.centres["site-a"]
        msg = centre.records["ci"]["message"]
        reply = reopened.office.record_attendance(msg)
        self.assertTrue(reply["recorded"])
        self.assertEqual(reopened.overview()["attendance_records"], 1)


class OfflineCentreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mk-")
        self.world = MakeupWorld(self.tmp)
        self.sess = self.world.new_session()
        self.sess.create_round("R1", SUBJECTS, "r-create")
        s = self.sess
        s.add_session("E1", "K1", "site-a", 100, 200, 4, "e1")
        s.add_session("E2", "K2", "site-a", 210, 300, 4, "e2")
        s.register("site-a", "R1", "S1", self.world.packages("site-a"),
                   ["site-a"], wide_windows("site-a"), "r1")
        s.publish("pub")
        s.advance_clock(120, "c")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_centre_durably_records_while_office_is_down(self):
        s = self.sess
        view = s.student_view("site-a", "S1")
        cred = next(x for x in view["subjects"]
                    if x["subject_no"] == "K1")["credential"]
        # Take the office offline: centre-side durability still succeeds and
        # the signed record is queued for the office.
        s.mail.connected["office"] = False
        centre = s.centres["site-a"]
        msg = centre.register_attendance(cred, "ci-offline", 120)
        self.assertEqual(s.overview()["attendance_records"], 0)
        envelope = s.mail.send("centre:site-a", "office", msg)
        self.assertNotIn("result", envelope)   # not delivered, spooled instead
        self.assertEqual(len(s.pending("office")), 1)
        s.mail.connected["office"] = True
        s.flush_centre("office")
        self.assertEqual(s.overview()["attendance_records"], 1)
        # Re-delivering the queued message does not double-count the seat.
        s.deliver(["office"], duplicates=True)
        self.assertEqual(s.overview()["attendance_records"], 1)


class ConcurrencyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mk-")
        self.world = MakeupWorld(self.tmp)
        self.sess = self.world.new_session()
        self.sess.create_round("R1", SUBJECTS, "r-create")
        s = self.sess
        # A single K1 seat contested by two students.
        s.add_session("E1", "K1", "site-a", 100, 200, 1, "e1")
        s.add_session("E2", "K2", "site-a", 210, 300, 4, "e2")
        s.register("site-a", "R1", "S1", self.world.packages("site-a"),
                   ["site-a"], wide_windows("site-a"), "r1")
        s.register("site-a", "R1", "S3", self.world.packages("site-a"),
                   ["site-a"], wide_windows("site-a"), "r3")
        s.publish("pub")
        s.advance_clock(120, "c")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_concurrent_check_ins_keep_one_attendance_per_seat(self):
        s = self.sess
        winner_view = s.student_view("site-a", "S1")
        loser_view = s.student_view("site-a", "S3")
        # Only one of them actually holds the single E1 seat; find it.
        holder_cred = None
        for view in (winner_view, loser_view):
            k1 = next(x for x in view["subjects"]
                      if x["subject_no"] == "K1")
            if k1.get("credential") is not None and \
                    k1["session_no"] == "E1":
                holder_cred = k1["credential"]
        self.assertIsNotNone(holder_cred)
        errors = []

        def attempt(rid):
            try:
                s.office.record_attendance(
                    s.centres["site-a"].register_attendance(
                        holder_cred, rid, 120))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=attempt, args=(f"ci-{i}",))
                   for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        # Exactly one check-in wins; every other attempt is rejected.
        self.assertEqual(s.overview()["attendance_records"], 1)
        self.assertEqual(len(errors), 7)
        roll = s.query_session("E1")["roll"]
        self.assertEqual(sum(1 for r in roll if r["attended"]), 1)


class QueryAndCredentialTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mk-")
        self.world = MakeupWorld(self.tmp)
        self.sess = self.world.new_session()
        self.sess.create_round("R1", SUBJECTS, "r-create")
        s = self.sess
        s.add_session("E1", "K1", "site-a", 100, 200, 4, "e1")
        s.add_session("E2", "K2", "site-a", 210, 300, 4, "e2")
        s.add_session("E3", "K3", "site-a", 310, 400, 4, "e3")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_each_subject_gets_an_independent_credential(self):
        s = self.sess
        s.register("site-a", "R1", "S3", self.world.packages("site-a"),
                   ["site-a"], wide_windows("site-a"), "r3")
        s.publish("pub")
        view = s.student_view("site-a", "S3")
        creds = [x["credential"] for x in view["subjects"]]
        ids = [c["credential_id"] for c in creds]
        self.assertEqual(len(ids), 3)
        self.assertEqual(len(set(ids)), 3, "one independent credential per "
                                           "subject")
        for c in creds:
            s.office.verify_credential(c)   # all are office-valid

    def test_unplaced_student_can_still_query_the_result(self):
        s = self.sess
        # Remove the K3 room entirely: S3 needs K1/K2/K3 and cannot be
        # completed, so the all-or-nothing rule leaves it with no seat.
        s.office.sessions.pop("E3")
        s.register("site-a", "R1", "S3", self.world.packages("site-a"),
                   ["site-a"], wide_windows("site-a"), "r3")
        s.publish("pub")
        view = s.student_view("site-a", "S3")
        self.assertEqual(view["state"], "unplaced")
        for entry in view["subjects"]:
            self.assertIsNone(entry["session_no"])
            self.assertNotIn("credential", entry)
        # And the pending-placement view reports the missing subjects.
        pending = s.pending_placement()["pending"]
        self.assertEqual(pending[0]["missing_subjects"],
                         ["K1", "K2", "K3"])

    def test_publish_replay_returns_identical_signed_result(self):
        s = self.sess
        s.register("site-a", "R1", "S1", self.world.packages("site-a"),
                   ["site-a"], wide_windows("site-a"), "r1")
        first = s.publish("pub-id")
        again = s.publish("pub-id")
        self.assertEqual(first, again)
        self.assertEqual(s.office.publication_no, 1)


if __name__ == "__main__":
    unittest.main()
