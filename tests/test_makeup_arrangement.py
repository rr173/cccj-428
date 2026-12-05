"""Make-up round: registration validation and the official arrangement."""
from __future__ import annotations

import shutil
import tempfile
import unittest

from makeup_support import SUBJECTS, MakeupWorld, wide_windows
from lessonpack import model as model_mod
from lessonpack.model import ConflictError, IntegrityError, SecurityViolation


class RegistrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mk-")
        self.world = MakeupWorld(self.tmp)
        self.sess = self.world.new_session()
        self.sess.create_round("R1", SUBJECTS, "r-create")
        self.pkgs_a = self.world.packages("site-a")
        self.pkgs_b = self.world.packages("site-b")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _reg(self, site, ref, pkgs=None, reach=None, windows=None, rid=None):
        reach = reach or ("site-a", "site-b", "site-c")
        windows = windows or wide_windows(*reach)
        return self.sess.register(
            site, "R1", ref, pkgs or self.world.packages(site),
            list(reach), windows, rid or f"reg-{site}-{ref}")

    def test_needed_subjects_are_derived_from_archived_scores(self):
        reply = self._reg("site-a", "S1")
        self.assertEqual(reply["needed_subjects"], ["K1", "K2"])
        s3 = self._reg("site-a", "S3")
        self.assertEqual(s3["needed_subjects"], ["K1", "K2", "K3"])
        s4 = self._reg("site-a", "S4")
        self.assertEqual(s4["needed_subjects"], ["K1", "K3"])

    def test_student_without_any_failing_subject_is_refused(self):
        with self.assertRaises(ConflictError) as ctx:
            self._reg("site-a", "S2")
        self.assertIn("nothing to re-sit", str(ctx.exception))

    def test_missing_archived_score_is_refused(self):
        with self.assertRaises(ConflictError) as ctx:
            self._reg("site-a", "GHOST")
        self.assertIn("no formally archived score", str(ctx.exception))

    def test_package_course_code_mismatch_is_refused(self):
        source = self.sess.sources["site-a"]
        msg = source.registration_message(
            "R1", "S4", {**self.pkgs_a, "K1": self.pkgs_a["K2"]},
            ["site-a"], wide_windows("site-a"), "reg-bad-code")
        with self.assertRaises(ConflictError) as ctx:
            self.sess.office.receive_registration(msg)
        self.assertIn("does not match subject", str(ctx.exception))

    def test_one_registration_per_student_per_site_per_round(self):
        self._reg("site-a", "S1")
        with self.assertRaises(ConflictError) as ctx:
            self._reg("site-a", "S1", rid="reg-s1-again")
        self.assertIn("already has a registration", str(ctx.exception))

    def test_window_must_be_within_reachable_sites(self):
        with self.assertRaises(ConflictError) as ctx:
            self._reg("site-a", "S1",
                      reach=("site-a",),
                      windows=wide_windows("site-a", "site-c"),
                      rid="reg-bad-window")
        self.assertIn("reachable", str(ctx.exception))

    def test_registration_closes_after_publication(self):
        self._add_sessions()
        self._reg("site-a", "S1")
        self.sess.publish("pub-1")
        with self.assertRaises(ConflictError) as ctx:
            self._reg("site-a", "S4", rid="reg-late")
        self.assertIn("registration is closed", str(ctx.exception))

    def _add_sessions(self):
        s = self.sess
        s.add_session("E1", "K1", "site-a", 100, 200, 4, "e1")
        s.add_session("E2", "K2", "site-b", 210, 300, 4, "e2")
        s.add_session("E3", "K3", "site-a", 310, 400, 4, "e3")

    def test_request_id_replay_returns_stored_reply(self):
        source = self.sess.sources["site-a"]
        msg = source.registration_message(
            "R1", "S1", self.pkgs_a,
            ["site-a", "site-b", "site-c"],
            wide_windows("site-a", "site-b", "site-c"), "dup-rid")
        first = self.sess.office.receive_registration(msg)
        again = self.sess.office.receive_registration(msg)
        self.assertEqual(first, again)
        self.assertEqual(len(self.sess.office.registrations), 1)

    def test_same_request_id_with_different_content_refused(self):
        self._reg("site-a", "S1", rid="shared-rid")
        with self.assertRaises(ConflictError) as ctx:
            self._reg("site-a", "S4", rid="shared-rid")
        self.assertIn("reused with different content", str(ctx.exception))


class ArrangementTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mk-")
        self.world = MakeupWorld(self.tmp)
        self.sess = self.world.new_session()
        self.sess.create_round("R1", SUBJECTS, "r-create")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _reg(self, site, ref, reach, rid):
        return self.sess.register(
            site, "R1", ref, self.world.packages(site), list(reach),
            wide_windows(*reach), rid)

    def test_every_arranged_student_gets_all_needed_subjects_or_none(self):
        s = self.sess
        # K2 has a single seat but both registered students need K2.
        s.add_session("E1", "K1", "site-a", 100, 200, 4, "e1")
        s.add_session("E2", "K2", "site-a", 210, 300, 1, "e2")
        s.add_session("E3", "K3", "site-a", 310, 400, 4, "e3")
        self._reg("site-a", "S1", ("site-a",), "r1")
        self._reg("site-a", "S3", ("site-a",), "r2")
        pub = s.publish("pub")
        # Exactly one K2-needing student can be fully arranged.
        self.assertEqual(pub["arranged_count"], 1)
        # The loser occupies no seat at all, even though K1/K3 had room.
        for key, reg in s.office.registrations.items():
            subjects = s.office.placement.get(key, {})
            if subjects:
                self.assertEqual(set(subjects), set(reg["needed"]))
            else:
                self.assertEqual(reg["state"], "unplaced")
        # The fully arranged student (S1) uses one K1 and one K2 seat; the
        # loser (S3, who needs K3 too) holds no seat anywhere.
        self.assertEqual(s.query_session("E1")["seats_used"], 1)
        self.assertEqual(s.query_session("E2")["seats_used"], 1)
        self.assertEqual(s.query_session("E3")["seats_used"], 0)

    def test_maximises_number_arranged_and_prefers_earlier_order(self):
        s = self.sess
        # One K2 seat; both S1 (order 1) and S3 (order 2) need it.
        s.add_session("E1", "K1", "site-a", 100, 200, 4, "e1")
        s.add_session("E2", "K2", "site-a", 210, 300, 1, "e2")
        s.add_session("E3", "K3", "site-a", 310, 400, 4, "e3")
        self._reg("site-a", "S1", ("site-a",), "r-s1")
        self._reg("site-a", "S3", ("site-a",), "r-s3")
        pub = s.publish("pub")
        self.assertEqual(pub["arranged_count"], 1)
        # S1 was accepted first, so it wins the single K2 seat.
        arranged = [a["student_ref"] for a in pub["arranged"]]
        self.assertEqual(arranged, ["S1"])

    def test_earlier_starting_session_wins_then_session_number(self):
        s = self.sess
        # Two K1 rooms, same capacity; the earlier start must be chosen.
        s.add_session("ELATE", "K1", "site-a", 150, 200, 4, "e-late")
        s.add_session("EEARLY", "K1", "site-a", 100, 150, 4, "e-early")
        s.add_session("E2", "K2", "site-a", 210, 300, 4, "e2")
        self._reg("site-a", "S1", ("site-a",), "r1")
        s.publish("pub")
        view = s.student_view("site-a", "S1")
        k1 = next(x for x in view["subjects"] if x["subject_no"] == "K1")
        self.assertEqual(k1["session_no"], "EEARLY")

    def test_time_windows_are_half_open_and_must_not_overlap(self):
        s = self.sess
        # Two K1 rooms back-to-back: [100,200) then [200,300) do not
        # overlap.  A K2 room [150,250) overlaps both, so a student needing
        # K1 and K2 cannot be fully arranged.
        s.add_session("EA", "K1", "site-a", 100, 200, 4, "ea")
        s.add_session("EB", "K1", "site-a", 200, 300, 4, "eb")
        s.add_session("EC", "K2", "site-a", 150, 250, 4, "ec")
        self._reg("site-a", "S1", ("site-a",), "r1")
        s.publish("pub")
        key = next(iter(s.office.registrations))
        self.assertEqual(s.office.registrations[key]["state"], "unplaced")
        self.assertEqual(s.office.placement.get(key, {}), {})
        # The back-to-back rooms themselves are bookable together with a
        # non-clashing K2 room: half-open windows touching at 200 are fine.
        world2 = MakeupWorld(tempfile.mkdtemp(prefix="mk2-"))
        self.addCleanup(lambda: shutil.rmtree(world2.tmp, ignore_errors=True))
        s2 = world2.new_session()
        s2.create_round("R2", SUBJECTS, "r2-create")
        s2.add_session("EA", "K1", "site-a", 100, 200, 4, "ea")
        s2.add_session("EB", "K1", "site-a", 200, 300, 4, "eb")
        s2.add_session("ED", "K2", "site-a", 300, 400, 4, "ed")
        s2.register("site-a", "R2", "S1", world2.packages("site-a"),
                    ["site-a"], wide_windows("site-a"), "r1")
        s2.publish("pub2")
        view = s2.student_view("site-a", "S1")
        chosen = {x["subject_no"]: x["session_no"] for x in view["subjects"]}
        self.assertEqual(chosen["K1"], "EA")      # earlier start preferred
        self.assertEqual(chosen["K2"], "ED")

    def test_sessions_must_respect_reachable_sites_and_windows(self):
        s = self.sess
        s.add_session("EA", "K1", "site-a", 100, 200, 4, "ea")
        s.add_session("EB", "K2", "site-b", 210, 300, 4, "eb")
        # S9 can only reach site-c; no usable session exists there.
        self._reg("site-b", "S9", ("site-c",), "r9")
        s.publish("pub")
        self.assertEqual(
            s.office.registrations[next(iter(s.office.registrations))]["state"],
            "unplaced")

    def test_publish_refused_once_a_session_has_started(self):
        s = self.sess
        s.add_session("E1", "K1", "site-a", 100, 200, 4, "e1")
        s.add_session("E2", "K2", "site-a", 210, 300, 4, "e2")
        self._reg("site-a", "S1", ("site-a",), "r1")
        s.advance_clock(100, "clk")
        with self.assertRaises(ConflictError) as ctx:
            s.publish("pub-late")
        self.assertIn("before any session starts", str(ctx.exception))

    def test_publish_is_one_shot(self):
        s = self.sess
        s.add_session("E1", "K1", "site-a", 100, 200, 4, "e1")
        s.add_session("E2", "K2", "site-a", 210, 300, 4, "e2")
        self._reg("site-a", "S1", ("site-a",), "r1")
        s.publish("pub")
        with self.assertRaises(ConflictError) as ctx:
            s.publish("pub-again-different-id")
        self.assertIn("already published", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
