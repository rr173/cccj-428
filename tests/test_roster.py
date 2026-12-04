"""Roster revision tests: rename, replacement, durable submissions protected."""
import unittest

from support import LessonPackTestCase, simple_spec
from lessonpack import model as model_mod


class RosterTests(LessonPackTestCase):
    def test_rename_keeps_durable_submission_counted(self):
        fx = self.mk()
        site = fx.site
        # Async, undecided site: paper recorded while roster is still live.
        site.submit_paper("S1", b"paper-1", "pkg-x")
        fx.main.rename_student(site, "S1", "Annabel", 3)
        self.assertEqual(site.roster.by_ref("S1").display_name, "Annabel")
        self.assertIn("Ann", site.roster.by_ref("S1").aliases)
        self.assertEqual(site.journal.count("pkg-x"), 1)
        self.assertEqual(site.roster.active_refs(), ["S1", "S2", "S3"])

    def test_rename_does_not_change_submitted_ref(self):
        fx = self.mk()
        site = fx.site
        site.submit_paper("S2", b"paper-2", "pkg-x")
        fx.main.rename_student(site, "S2", "Robert", 3)
        self.assertIn("S2", site.journal.durable_refs("pkg-x"))
        self.assertIn("S2", site.roster.protected_refs)

    def test_submitted_student_cannot_be_replaced(self):
        fx = self.mk()
        site = fx.site
        site.submit_paper("S1", b"paper-1", "pkg-x")
        self.assertRaisesMsg(model_mod.ConflictError, "submitted",
                             fx.main.replace_student, site, "S1", "S1b",
                             "New", 3)

    def test_pending_student_can_be_replaced(self):
        fx = self.mk()
        site = fx.site
        site.submit_paper("S1", b"paper-1", "pkg-x")
        fx.main.replace_student(site, "S3", "S3b", "Replacement", 3)
        self.assertFalse(site.roster.by_ref("S3").active)
        self.assertTrue(site.roster.by_ref("S3b").active)
        self.assertEqual(site.roster.by_ref("S3b").replaces, "S3")
        self.assertEqual(site.roster.active_refs(), ["S1", "S2", "S3b"])
        # The replacement may submit; the deactivated original may not.
        site.submit_paper("S3b", b"paper-3", "pkg-x")
        self.assertEqual(site.journal.count("pkg-x"), 2)
        self.assertRaisesMsg(model_mod.ConflictError, "inactive",
                             site.submit_paper, "S3", b"late", "pkg-x")

    def test_rename_of_alias_still_resolves_to_same_ref(self):
        fx = self.mk()
        site = fx.site
        site.submit_paper("S1", b"paper-1", "pkg-x")
        fx.main.rename_student(site, "S1", "A2", 3)
        fx.main.rename_student(site, "S1", "A3", 4)
        self.assertEqual(site.roster.resolve_ref("Ann").student_ref, "S1")
        self.assertEqual(site.roster.resolve_ref("A2").student_ref, "S1")
        self.assertEqual(site.roster.resolve_ref("A3").student_ref, "S1")
        self.assertEqual(site.journal.count("pkg-x"), 1)

    def test_roster_chain_and_signatures_detect_forgery(self):
        fx = self.mk()
        site = fx.site
        fx.main.rename_student(site, "S1", "A2", 3)
        self.assertTrue(site.roster.chain_valid())
        # A forged revision signed by the wrong key is rejected.
        from lessonpack.roster import RosterVersion
        forged = site.roster._next("main-school", "forged", 4)
        forged.students[0].display_name = "Victim"
        forged.sign(fx.site_key, "main-school")  # wrong key
        self.assertRaisesMsg(model_mod.IntegrityError, "", site.roster.apply_version,
                             forged)

    def test_roster_sealed_refuses_revisions(self):
        fx = self.mk()
        site = fx.site
        site.seal_roster(2)
        self.assertRaisesMsg(model_mod.SecurityViolation, "finalized",
                             fx.main.rename_student, site, "S1", "Z", 3)
        self.assertRaisesMsg(model_mod.ConflictError, "sealed",
                             site.roster.rename, fx.main.key, "S1", "Z", 3)

    def test_rename_does_not_lose_later_submissions(self):
        fx = self.mk()
        site = fx.site
        site.submit_paper("S1", b"paper-1", "pkg-x")
        fx.main.rename_student(site, "S1", "A2", 3)
        # The paper already counted; the class count must not drop.
        self.assertGreaterEqual(site.journal.count("pkg-x"), 1)
        self.assertEqual(
            len([s for s in site.roster.students if s.active and
                 s.student_ref in site.journal.durable_refs("pkg-x")]), 1)


class RosterSealTests(LessonPackTestCase):
    def test_barrier_uses_sealed_roster_after_rename(self):
        fx = self.mk()
        site = fx.site
        site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        for ref in ("S1", "S2", "S3"):
            site.submit_paper(ref, f"paper|{ref}".encode(), prep["package_id"])
        event = site.collected_event(prep["package_id"])
        snap = site.roster_snapshot()
        self.assertEqual(event["roster_hash"], snap["roster_hash"])
        self.assertEqual(snap["students"][0]["display_name"], "Ann")
