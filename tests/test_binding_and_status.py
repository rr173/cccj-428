"""Package-binding, state reporting and end-to-end protocol tests."""
import json
import os
import unittest

from support import ANSWER, LessonPackTestCase, simple_spec
from lessonpack import model as model_mod
from lessonpack import vault as V
from lessonpack.distribution import PackageSpec, prepare, collect_and_open
from lessonpack.release import fetch_and_recover, reread_answer
from lessonpack.canonical import digest_obj


class BindingTests(LessonPackTestCase):
    def test_same_course_name_at_other_site_cannot_use_this_seal(self):
        fx = self.mk()
        fx.site.seal_roster(2)
        spec_a = simple_spec(site_id=fx.site.site_id, code="MATH-8", uuid="a1")
        prep = fx.prepare(spec_a)
        # A different training site with the *same course name* builds an
        # identical-looking identity except for site id / uuid.
        spec_b = simple_spec(site_id="site-b", code="MATH-8", uuid="a1")
        ident_b = spec_b.identity()
        self.assertRaisesMsg(model_mod.SecurityViolation, "identity",
                             V.check_package_binding, prep["manifest"],
                             ident_b)
        # And the package ids differ even with identical course metadata.
        self.assertNotEqual(ident_b["package_id"], spec_a.identity()["package_id"])

    def test_seal_material_from_other_course_is_rejected(self):
        fx = self.mk(students=[{"student_ref": "S1", "display_name": "A"}])
        fx.site.seal_roster(2)
        man1 = fx.prepare(simple_spec(code="MATH-8", uuid="u1"))["manifest"]
        man2 = fx.prepare(simple_spec(code="MATH-9", uuid="u2"))["manifest"]
        ident1 = man1["identity"]
        self.assertRaisesMsg(model_mod.SecurityViolation, "identity",
                             V.check_package_binding, man2, ident1)
        # Fingerprints that would let a careless loader confuse them differ.
        self.assertNotEqual(man1["exam_commitment"],
                            man2["exam_commitment"])
        self.assertNotEqual(man1["package_id"], man2["package_id"])

    def test_share_envelopes_are_package_bound(self):
        fx = self.mk(students=[{"student_ref": "S1", "display_name": "A"}])
        fx.site.seal_roster(2)
        prep = fx.prepare(simple_spec(uuid="u1"))
        env = prep["manifest"]
        self.assertEqual(env["package_id"], prep["package_id"])
        # Copying an envelope but relabelling it to another package fails.
        other = dict(env)
        other["package_id"] = "LP-other"
        raw = _share_envelope_file(fx, prep)
        # Loading it for another package is refused outright.
        self.assertRaisesMsg(model_mod.SecurityViolation, "another package",
                             V.open_share_envelope, raw,
                             fx.nodes[0].decrypt_key.private, "LP-other")
        # Relabelled bytes no longer open: the AEAD binds the package id.
        forged = _share_envelope_file(fx, prep)
        forged["package_id"] = "LP-other"
        self.assertRaisesMsg(model_mod.IntegrityError, "failed to open",
                             V.open_share_envelope, forged,
                             fx.nodes[0].decrypt_key.private)


class StatusTests(LessonPackTestCase):
    def test_state_transitions(self):
        fx = self.mk()
        site = fx.site
        site.seal_roster(2)
        spec = simple_spec()
        prep = fx.prepare(spec)
        self.assertEqual(site.query_status(prep["package_id"])["state"],
                         "sealed_not_opened")
        self.assertTrue(site.query_status(prep["package_id"])
                        ["sealed_not_opened"])
        self.assertFalse(site.query_status(prep["package_id"])["can_refetch"])
        for i, ref in enumerate(("S1", "S2", "S3"), start=1):
            site.submit_paper(ref, f"p{i}".encode(), prep["package_id"])
        fetch_and_recover(site, fx.nodes, fx.main, prep["package_id"])
        st = site.query_status(prep["package_id"])
        self.assertEqual(st["state"], "recovered")
        self.assertTrue(st["recovered"])
        self.assertTrue(st["can_refetch"])
        self.assertIn("reread_answer", dir(__import__(
            "lessonpack.release", fromlist=["reread_answer"])))
        self.assertEqual(reread_answer(site, prep["package_id"]), ANSWER)

    def test_status_never_leaks_answer(self):
        fx = self.mk()
        site = fx.site
        site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        for i, ref in enumerate(("S1", "S2", "S3"), start=1):
            site.submit_paper(ref, f"p{i}".encode(), prep["package_id"])
        fetch_and_recover(site, fx.nodes, fx.main, prep["package_id"])
        dump = json.dumps(site.query_status(prep["package_id"]),
                          ensure_ascii=False)
        self.assertNotIn("证明略", dump)
        self.assertNotIn("42", dump)

    def test_unknown_package_reports_unknown(self):
        fx = self.mk()
        self.assertEqual(fx.site.query_status("LP-nope")["state"], "unknown")


class EndToEndTests(LessonPackTestCase):
    def test_three_sites_isolated_disks_offline_until_barrier(self):
        fixtures = []
        for sid in ("site-a", "site-b", "site-c"):
            fx = self.mk(site_id=sid)
            fx.site.seal_roster(2)
            prep = fx.prepare(simple_spec(site_id=sid, uuid="exam-" + sid))
            fixtures.append((fx, prep))
            self.assertEqual(fx.site.root, os.path.abspath(
                os.path.join(fx.tmp, "site")))
        for fx, prep in fixtures:
            self.assertTrue(fx.site.read_public_offline(
                prep["package_id"])["public_sections"])
        # No site can open its own answers yet.
        for fx, prep in fixtures:
                self.assertRaisesMsg(model_mod.SecurityViolation, "not complete",
                                 fx.main.authorize_open, fx.site,
                                 prep["package_id"])
        # Each site collects and opens independently.
        for fx, prep in fixtures:
            for i, ref in enumerate(("S1", "S2", "S3"), start=1):
                fx.site.submit_paper(ref, f"{fx.site.site_id}-{i}".encode(),
                                     prep["package_id"])
            out = fetch_and_recover(fx.site, fx.nodes, fx.main,
                                    prep["package_id"])
            self.assertEqual(out["answer"], ANSWER)
            self.assertEqual(fx.site.query_status(
                prep["package_id"])["state"], "recovered")

    def test_wire_carries_no_answer_or_plaintext_share(self):
        fx = self.mk()
        fx.site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        for i, ref in enumerate(("S1", "S2", "S3"), start=1):
            fx.site.submit_paper(ref, f"p{i}".encode(), prep["package_id"])
        fetch_and_recover(fx.site, fx.nodes, fx.main, prep["package_id"])
        leaks = fx.net.plaintext_leak()
        self.assertEqual(leaks, [])
        self.assertNotIn("证明略", json.dumps(fx.net.traffic(),
                                              ensure_ascii=False))


def _share_envelope_file(fx, prep):
    p = os.path.join(fx.nodes[0].root, "shares",
                     prep["package_id"] + ".json")
    with open(p) as fh:
        return json.load(fh)
