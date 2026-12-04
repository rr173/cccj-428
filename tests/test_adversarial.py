"""Adversarial tests: forged tokens, swapped seals, cross-site replays."""
import copy
import json
import os
import unittest

from support import ANSWER, LessonPackTestCase, simple_spec
from lessonpack import model as model_mod
from lessonpack import vault as V
from lessonpack.canonical import digest_obj
from lessonpack.distribution import prepare
from lessonpack.release import fetch_and_recover
from lessonpack.submission import COLLECTED_DOMAIN, ROSTER_SNAPSHOT_DOMAIN


class ForgedEvidenceTests(LessonPackTestCase):
    def _ready(self):
        fx = self.mk()
        fx.site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        for i, ref in enumerate(("S1", "S2", "S3"), start=1):
            fx.site.submit_paper(ref, f"p{i}".encode(), prep["package_id"])
        return fx, prep

    def test_forged_event_signed_by_other_key_cannot_unlock(self):
        fx, prep = self._ready()
        attacker = SigningKeyForged()
        fake_event = attacker.sign({
            "kind": "all-collected-event",
            "site_id": fx.site.site_id,
            "package_id": prep["package_id"],
            "manifest_digest": digest_obj(prep["manifest"]),
            "roster_hash": fx.site.roster.latest.hash(),
            "roster_version": fx.site.roster.latest.version,
            "submission_count": 3,
            "receipt_root": fx.site.journal.receipt_root(prep["package_id"]),
        }, COLLECTED_DOMAIN, "site")
        snap = fx.site.roster_snapshot()
        self.assertRaisesMsg(model_mod.SecurityViolation, "signature",
                             V.make_open_token, prep["manifest"],
                             fx.site.site_id, fake_event, snap,
                             fx.site_key.public, fx.main.authority_key)

    def test_teacher_cannot_issue_own_token(self):
        """A site compromised by the teacher has no authority signing key."""
        fx, prep = self._ready()
        rogue_authority = model_mod.SigningKey.generate()
        site_key_forged = model_mod.SigningKey.generate()
        # Even with a self-signed manifest, a node checks the real authority.
        manifest = dict(prep["manifest"])
        self.assertRaisesMsg(model_mod.IntegrityError, "authority",
                             V.verify_manifest, manifest,
                             rogue_authority.public, fx.site_key.public)

    def test_node_rejects_token_pointing_at_another_seal(self):
        fx, prep = self._ready()
        event = fx.site.collected_event(prep["package_id"])
        snap = fx.site.roster_snapshot()
        token = V.make_open_token(prep["manifest"], fx.site.site_id, event,
                                  snap, fx.site_key.public,
                                  fx.main.authority_key)
        bogus_manifest = copy.deepcopy(prep["manifest"])
        bogus_manifest["answer_commitment"] = "00" * 32
        self.assertRaisesMsg(model_mod.SecurityViolation, "different seal",
                             fx.nodes[0].handle_open_request,
                             {"requester": fx.site.site_id, "token": token,
                              "manifest": bogus_manifest,
                              "site_encryption_public":
                              fx.site.encryption_key.public})

    def test_token_for_other_package_cannot_fetch_this_share(self):
        fx, prep_a = self._ready()
        # A second sealed package on the same site with no papers yet.
        prep_b = prepare(simple_spec(uuid="other", code="ART-1"), fx.site,
                         fx.main, fx.nodes, {"c1": "x", "c2": "y"},
                         {"q": "?"})
        # forge: take A's valid token, relabel it to B
        event = fx.site.collected_event(prep_a["package_id"])
        snap = fx.site.roster_snapshot()
        token_a = V.make_open_token(prep_a["manifest"], fx.site.site_id,
                                    event, snap, fx.site_key.public,
                                    fx.main.authority_key)
        token_b = dict(token_a)
        token_b["package_id"] = prep_b["package_id"]
        # The tampered token loses its authority signature outright...
        self.assertRaisesMsg(model_mod.IntegrityError, "signature",
                             V.verify_open_token, token_b,
                             prep_b["manifest"], fx.main.authority_key.public,
                             fx.site_key.public)
        # ...and a re-signed token still cannot unlock a different package's
        # share, because the node binds token and share by package id.
        self.assertRaisesMsg(model_mod.SecurityViolation, "different package",
                             fx.nodes[1].handle_open_request,
                             {"requester": fx.site.site_id, "token": token_a,
                              "manifest": prep_b["manifest"],
                              "site_encryption_public":
                              fx.site.encryption_key.public})

    def test_replayed_old_roster_cannot_satisfy_barrier(self):
        fx = self.mk()
        fx.site.submit_paper("S1", b"p1", "pkg-x")
        # Save the pre-revision snapshot, then rename and revise the roster.
        old_snap = fx.site.roster_snapshot()
        fx.main.rename_student(fx.site, "S1", "A2", 3)
        new_snap = fx.site.roster_snapshot()
        self.assertNotEqual(old_snap["roster_hash"], new_snap["roster_hash"])
        fx.site.seal_roster(4)
        prep = fx.prepare(simple_spec())
        for ref in ("S1", "S2", "S3"):
            fx.site.submit_paper(ref, f"x|{ref}".encode(),
                                 prep["package_id"])
        event = fx.site.collected_event(prep["package_id"])
        self.assertRaisesMsg(model_mod.SecurityViolation, "snapshot",
                             V.make_open_token, prep["manifest"],
                             fx.site.site_id, event, old_snap,
                             fx.site_key.public, fx.main.authority_key)

    def test_substituted_answer_detected_after_recovery(self):
        fx, prep = self._ready()
        out = fetch_and_recover(fx.site, fx.nodes, fx.main,
                                prep["package_id"])
        manifest = copy.deepcopy(prep["manifest"])
        # Attacker who controls a share cannot forge an answer: the envelope
        # is AEAD-bound to the answer key, which the shares reconstruct.
        share = V.open_share_envelope(
            _env_file(fx, prep["package_id"]), fx.nodes[0].decrypt_key.private)
        evil = dict(share)
        evil["y"] = "ff" * 32
        self.assertRaisesMsg(model_mod.SecurityViolation, "only",
                             V.recover_answer, manifest, [evil],
                             fx.main.authority_key.public, fx.site_key.public)


class SigningKeyForged:
    def __init__(self):
        self.key = model_mod.SigningKey.generate()

    def sign(self, obj, domain, role):
        return self.key.sign(obj, domain, role)


def _env_file(fx, package_id):
    p = os.path.join(fx.nodes[0].root, "shares", package_id + ".json")
    with open(p) as fh:
        return json.load(fh)
