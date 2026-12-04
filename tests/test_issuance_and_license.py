"""Wire format, license, and first-issuance numbering tests."""
import json
import os
import unittest

from support import LessonPackTestCase, simple_spec
from lessonpack.distribution import prepare
from lessonpack.issuance import IssuanceLedger, ISSUANCE_DOMAIN
from lessonpack.model import SigningKey, verify_object_sig, package_id_for


class PublicPackageTests(LessonPackTestCase):
    def test_package_has_two_licensed_chapters_and_answer_seal(self):
        fx = self.mk()
        site = fx.site
        site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        disk = site.read_public_offline(prep["package_id"])
        self.assertEqual(sorted(disk["public_sections"]),
                         ["chapter_1", "chapter_2"])
        manifest = disk["seal_manifest"]
        self.assertIn("answer_envelope_digest", manifest)
        self.assertIn("answer_commitment", manifest)
        # The ciphertext blob ships beside the manifest, not inside it.
        self.assertEqual(disk["answer_envelope"]["kind"], "answer-envelope")
        # The answer plaintext must never be in the public package.
        raw = json.dumps(disk, ensure_ascii=False)
        self.assertNotIn("证明略", raw)

    def test_public_chapters_readable_with_no_network(self):
        fx = self.mk()
        site = fx.site
        site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        # Simulate a fully offline site: dump the network, then read disk.
        fx.net.transcript.clear()
        view = site.read_public_offline(prep["package_id"])
        self.assertEqual(view["public_sections"]["chapter_1"],
                         "第一章：函数")
        self.assertEqual(len(fx.net.transcript), 0)

    def test_first_issuance_numbers_are_monotonic_and_never_reused(self):
        fx = self.mk()
        site = fx.site
        site.seal_roster(2)
        ids = []
        for i in range(3):
            prep = fx.prepare(simple_spec(uuid=f"exam-{i}"))
            ids.append(prep["package_id"])
            gen = site.ledger.number_for(prep["package_id"])
            self.assertEqual(gen, i + 1)
        self.assertEqual(len(set(ids)), 3)
        self.assertTrue(site.ledger.verify_all())

    def test_republish_does_not_allocate_a_new_number(self):
        fx = self.mk()
        site = fx.site
        site.seal_roster(2)
        spec = simple_spec()
        prep = fx.prepare(spec)
        n1 = site.ledger.number_for(prep["package_id"])
        with self.assertRaises(exception_types["conflict"]):
            fx.prepare(spec)
        self.assertEqual(site.ledger.number_for(prep["package_id"]), n1)
        self.assertEqual(len(site.ledger.records), 1)

    def test_ledger_rejects_a_deleted_middle_entry(self):
        tmp_dir = self.mk().tmp
        key = SigningKey.generate()
        path = os.path.join(tmp_dir, "ledger", "issuance.jsonl")
        ledger = IssuanceLedger("s", path, key)
        ident_a = {"site_id": "s", "exam_uuid": "a"}
        ident_b = {"site_id": "s", "exam_uuid": "b"}
        ledger.issue("pkg-a", ident_a, 1)
        ledger.issue("pkg-b", ident_b, 2)
        # Remove record 1: reload must fail (gap / broken chain).
        with open(path, "rb") as fh:
            lines = fh.read().splitlines()
        with open(path, "w") as fh:
            fh.write(lines[1].decode() + "\n")
        with self.assertRaises(exception_types["integrity"]):
            IssuanceLedger("s", path, key)

    def test_ledger_rejects_tampered_number(self):
        tmp_dir = self.mk().tmp
        key = SigningKey.generate()
        path = os.path.join(tmp_dir, "ledger2", "issuance.jsonl")
        ledger = IssuanceLedger("s", path, key)
        ledger.issue("pkg-a", {"site_id": "s", "exam_uuid": "a"}, 1)
        with open(path) as fh:
            rec = json.loads(fh.readline())
        rec["number"] = 7
        with open(path, "w") as fh:
            fh.write(json.dumps(rec) + "\n")
        with self.assertRaises(exception_types["integrity"]):
            IssuanceLedger("s", path, key)


from lessonpack import model as model_mod

exception_types = {"conflict": model_mod.ConflictError,
                   "integrity": model_mod.IntegrityError}
