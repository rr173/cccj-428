"""Barrier, count-report privacy and submission durability tests."""
import os
import unittest

from support import LessonPackTestCase, simple_spec
from lessonpack import model as model_mod
from lessonpack.release import fetch_and_recover
from lessonpack.submission import verify_collected_event, COLLECTED_DOMAIN
from lessonpack.canonical import digest_obj


class BarrierTests(LessonPackTestCase):
    def _prepared(self, n_students=3):
        fx = self.mk(students=[
            {"student_ref": f"S{i}", "display_name": f"Name{i}"}
            for i in range(1, n_students + 1)])
        fx.site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        return fx, prep

    def test_no_open_before_everyone_has_submitted(self):
        fx, prep = self._prepared()
        fx.site.submit_paper("S1", b"paper-1", prep["package_id"])
        fx.site.submit_paper("S2", b"paper-2", prep["package_id"])
        self.assertRaisesMsg(model_mod.SecurityViolation, "not complete",
                             fx.main.authorize_open, fx.site,
                             prep["package_id"])
        self.assertRaisesMsg(model_mod.SecurityViolation,
                             "not complete", fx.site.collected_event,
                             prep["package_id"])
        # No token exists, so nodes must refuse to give a share.
        ticketless = {"requester": fx.site.site_id, "manifest": prep["manifest"],
                      "site_encryption_public":
                          fx.site.encryption_key.public}
        with self.assertRaises(model_mod.SecurityViolation):
            fx.nodes[0].handle_open_request(ticketless)

    def test_open_after_last_paper(self):
        fx, prep = self._prepared()
        for i, ref in enumerate(("S1", "S2", "S3"), start=1):
            fx.site.submit_paper(ref, f"paper-{i}".encode(),
                                 prep["package_id"])
        out = fetch_and_recover(fx.site, fx.nodes, fx.main,
                                prep["package_id"])
        self.assertEqual(out["answer"], {"q1": "42", "q2": "证明略"})
        self.assertFalse(os.path.exists(
            os.path.join(fx.site.root, "tokens", "nope")))

    def test_count_report_reveals_no_identities(self):
        fx, prep = self._prepared()
        fx.site.submit_paper("S1", b"paper-1", prep["package_id"])
        report = fx.site.count_report(prep["package_id"])
        text = repr(report)
        for ref in ("S1", "S2", "S3", "Name1", "Name2", "Name3"):
            self.assertNotIn(ref, text)
        self.assertEqual(report["count"], 1)
        self.assertIn("receipt_root", report)

    def test_report_is_signed_and_binds_count(self):
        from lessonpack.model import verify_object_sig
        fx, prep = self._prepared()
        fx.site.submit_paper("S1", b"paper-1", prep["package_id"])
        report = fx.site.count_report(prep["package_id"])
        self.assertTrue(verify_object_sig(
            report, "lessonpack/submission-v1:report",
            fx.site_key.public, role="site"))
        report["count"] = 3
        self.assertFalse(verify_object_sig(
            report, "lessonpack/submission-v1:report",
            fx.site_key.public, role="site"))

    def test_collected_event_verifies_only_for_this_seal(self):
        fx, prep = self._prepared()
        for i, ref in enumerate(("S1", "S2", "S3"), start=1):
            fx.site.submit_paper(ref, f"p{i}".encode(), prep["package_id"])
        event = fx.site.collected_event(prep["package_id"])
        md = digest_obj(prep["manifest"])
        root = fx.site.journal.receipt_root(prep["package_id"])
        self.assertTrue(verify_collected_event(
            event, prep["package_id"], md, fx.site_key.public,
            event["roster_hash"], root))
        self.assertFalse(verify_collected_event(
            event, prep["package_id"], "other-manifest-digest",
            fx.site_key.public, event["roster_hash"], root))
        self.assertEqual(event["submission_count"], 3)

    def test_papers_are_durable_across_site_restart(self):
        fx, prep = self._prepared()
        fx.site.submit_paper("S1", b"paper-1", prep["package_id"])
        # Re-create the site object from the same root, as after a power cut.
        from lessonpack.site import TeachingSite
        site2 = TeachingSite(fx.site.site_id, fx.site.root, fx.net,
                             fx.site_key)
        site2.install_roster(fx.students, fx.main_key.public, 1)
        self.assertEqual(site2.journal.count(prep["package_id"]), 1)
        self.assertEqual(site2.journal.durable_refs(prep["package_id"]),
                         {"S1"})

    def test_tampering_with_submission_journal_is_detected(self):
        fx, prep = self._prepared()
        fx.site.submit_paper("S1", b"paper-1", prep["package_id"])
        path = fx.site.journal.path
        with open(path) as fh:
            rec = __import__("json").loads(fh.readline())
        rec["paper_commitment"] = "00" * 32
        with open(path, "w") as fh:
            import json
            fh.write(json.dumps(rec) + "\n")
        with self.assertRaises(model_mod.IntegrityError):
            fx.site.journal.__init__(fx.site.site_id, path,
                                     fx.site_key, fx.site_key.public)

    def test_duplicate_submission_refused(self):
        fx, prep = self._prepared()
        fx.site.submit_paper("S1", b"paper-1", prep["package_id"])
        self.assertRaisesMsg(model_mod.ConflictError, "already",
                             fx.site.submit_paper, "S1", b"again",
                             prep["package_id"])
