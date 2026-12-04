"""Restart/durability tests: roster, papers and seals survive power cuts."""
import os
import unittest

from support import ANSWER, LessonPackTestCase, simple_spec
from lessonpack import model as model_mod
from lessonpack.distribution import prepare
from lessonpack.release import fetch_and_recover, reread_answer
from lessonpack.site import TeachingSite


class RestartTests(LessonPackTestCase):
    def _restarted(self, fx) -> TeachingSite:
        site2 = TeachingSite(fx.site.site_id, fx.site.root, fx.net,
                             fx.site_key)
        site2.restore(fx.main_key.public)
        return site2

    def test_rename_history_survives_restart(self):
        fx = self.mk()
        fx.site.submit_paper("S1", b"p1", "pkg-x")
        fx.main.rename_student(fx.site, "S1", "RenameOne", 3)
        fx.main.rename_student(fx.site, "S1", "RenameTwo", 4)
        site2 = self._restarted(fx)
        self.assertEqual(site2.roster.by_ref("S1").display_name, "RenameTwo")
        self.assertEqual(site2.roster.by_ref("S1").aliases,
                         ["Ann", "RenameOne"])
        self.assertTrue(site2.roster.chain_valid())
        self.assertEqual(site2.journal.count("pkg-x"), 1)

    def test_corrupt_roster_journal_is_rejected_on_restart(self):
        fx = self.mk()
        fx.main.rename_student(fx.site, "S1", "X", 3)
        path = fx.site.roster_journal_path()
        with open(path) as fh:
            lines = fh.read().splitlines()
        lines[1] = lines[1].replace('"X"', '"Evil"')
        with open(path, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        self.assertRaisesMsg(model_mod.IntegrityError, "chain",
                             self._restarted, fx)

    def test_public_package_and_first_issuance_survive_restart(self):
        fx = self.mk()
        fx.site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        number = fx.site.ledger.number_for(prep["package_id"])
        site2 = self._restarted(fx)
        self.assertEqual(site2.ledger.number_for(prep["package_id"]), number)
        self.assertTrue(site2.ledger.verify_all())
        view = site2.read_public_offline(prep["package_id"])
        self.assertEqual(view["public_sections"]["chapter_2"], "第二章：几何")
        self.assertEqual(view["first_issuance_number"], number)

    def test_answer_cache_survives_restart_and_rereads_offline(self):
        fx = self.mk()
        fx.site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        for i, ref in enumerate(("S1", "S2", "S3"), start=1):
            fx.site.submit_paper(ref, f"p{i}".encode(), prep["package_id"])
        fetch_and_recover(fx.site, fx.nodes, fx.main, prep["package_id"])
        before = fx.net.traffic()
        site2 = self._restarted(fx)
        self.assertEqual(site2.query_status(prep["package_id"])["state"],
                         "recovered")
        self.assertEqual(reread_answer(site2, prep["package_id"]), ANSWER)
        self.assertEqual(fx.net.traffic(), before, "reread must be offline")

    def test_restored_roster_still_protects_submitted_students(self):
        fx = self.mk()
        fx.site.submit_paper("S2", b"p2", "pkg-x")
        site2 = self._restarted(fx)
        self.assertRaisesMsg(model_mod.ConflictError, "submitted",
                             fx.main.replace_student, site2, "S2", "S2b",
                             "New", 4)

    def test_late_submission_after_seal_counts_only_after_barrier(self):
        """Papers may arrive up to the barrier; the count is event-bound."""
        fx = self.mk()
        fx.site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        fx.site.submit_paper("S1", b"p1", prep["package_id"])
        fx.site.submit_paper("S2", b"p2", prep["package_id"])
        site2 = self._restarted(fx)
        site2.submit_paper("S3", b"p3", prep["package_id"])
        event = site2.collected_event(prep["package_id"])
        self.assertEqual(event["submission_count"], 3)
        out = fetch_and_recover(site2, fx.nodes, fx.main, prep["package_id"])
        self.assertEqual(out["answer"], ANSWER)
