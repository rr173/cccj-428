"""Threshold sharing, single-node isolation and node-loss recovery tests."""
import json
import os
import unittest

from support import ANSWER, LessonPackTestCase, simple_spec
from lessonpack import model as model_mod
from lessonpack import vault as V
from lessonpack.crypto import (
    InsufficientShares, secret_commitment, shamir_combine, shamir_split,
)
from lessonpack.release import fetch_and_recover, reread_answer


class Iso:
    """A completely isolated single answer node with its full transcript."""

    def __init__(self, fx, node):
        self.fx = fx
        self.node = node
        self.transcript = []

    def disk(self):
        d = os.path.join(self.node.root, "shares")
        out = {}
        for name in os.listdir(d):
            with open(os.path.join(d, name)) as fh:
                out[name] = fh.read()
        return out

    def whole_conversation(self):
        # Only messages this node sent or received, plus its signing/decrypt
        # keys and its share file (disk() above).
        return [m for m in self.fx.net.transcript
                if m["sender"] == self.node.node_id
                or m["recipient"] == self.node.node_id]


class ShareMathTests(LessonPackTestCase):
    def test_any_k_shares_reconstruct(self):
        secret = os.urandom(32)
        shares = shamir_split(secret, 5, 3, "set")
        for combo in ((0, 1, 2), (0, 2, 4), (1, 3, 4), (2, 3, 4)):
            picked = [shares[i] for i in combo]
            self.assertEqual(
                shamir_combine(picked, "set", 3,
                               secret_commitment(secret)), secret)

    def test_k_minus_one_shares_are_insufficient(self):
        secret = os.urandom(32)
        shares = shamir_split(secret, 3, 2, "set")
        with self.assertRaises(InsufficientShares):
            shamir_combine(shares[:1], "set", 2, secret_commitment(secret))

    def test_tampered_share_is_rejected(self):
        secret = os.urandom(32)
        shares = shamir_split(secret, 3, 2, "set")
        bad = dict(shares[1])
        bad["y"] = "00" * 32
        with self.assertRaises(ValueError):
            shamir_combine([shares[0], bad], "set", 2,
                           secret_commitment(secret))

    def test_share_tags_are_bound_to_share_set(self):
        secret = os.urandom(32)
        shares = shamir_split(secret, 3, 2, "set-a")
        with self.assertRaises(ValueError):
            shamir_combine(shares[:2], "set-b", 2,
                           secret_commitment(secret))


class NodeIsolationTests(LessonPackTestCase):
    def _sealed_and_submitted(self):
        fx = self.mk()
        fx.site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        for ref in ("S1", "S2", "S3"):
            fx.site.submit_paper(ref, f"paper|{ref}".encode(),
                                 prep["package_id"])
        return fx, prep

    def test_single_node_disk_plus_conversation_cannot_recover_answer(self):
        fx, prep = self._sealed_and_submitted()
        # Run a release so the whole conversation exists.
        out = fetch_and_recover(fx.site, fx.nodes, fx.main, prep["package_id"])
        self.assertEqual(out["answer"], ANSWER)
        manifest = prep["manifest"]
        node = fx.nodes[0]
        iso = Iso(fx, node)
        # Everything a single compromised node could ever see:
        assert len(iso.disk()) == 1
        assert len(iso.whole_conversation()) >= 1

        env = _read_share(os.path.join(node.root, "shares",
                                      prep["package_id"] + ".json"))
        share = V.open_share_envelope(env, node.decrypt_key.private)
        # Share alone is below threshold.
        self.assertRaisesMsg(model_mod.SecurityViolation, "only",
                             V.recover_answer, manifest, [share],
                             fx.main.authority_key.public,
                             fx.site_key.public)
        # No answer plaintext was ever in the conversation.
        dump = json.dumps(iso.whole_conversation(), ensure_ascii=False)
        self.assertNotIn("证明略", dump)

    def test_losing_one_node_still_recovers(self):
        fx, prep = self._sealed_and_submitted()
        # Node 1's disk is lost forever before any release.
        import shutil
        shutil.rmtree(fx.nodes[1].root)
        fx.nodes[1].shares.clear()
        out = fetch_and_recover(fx.site, fx.nodes, fx.main,
                                prep["package_id"])
        self.assertEqual(out["answer"], ANSWER)
        self.assertEqual(sorted(out["receipt"]["shares_used"]), [1, 3])

    def test_losing_two_of_three_blocks_recovery(self):
        fx, prep = self._sealed_and_submitted()
        import shutil
        for idx in (1, 2):
            shutil.rmtree(fx.nodes[idx].root)
            fx.nodes[idx].shares.clear()
        self.assertRaisesMsg(model_mod.SecurityViolation, "open blocked",
                             fetch_and_recover, fx.site, fx.nodes,
                             fx.main, prep["package_id"])
        # The site still knows it is sealed but not recovered.
        self.assertEqual(fx.site.query_status(prep["package_id"])["state"],
                         "sealed_not_opened")

    def test_single_node_refuses_early_release(self):
        fx = self.mk()
        fx.site.seal_roster(2)
        prep = fx.prepare(simple_spec())
        fx.site.submit_paper("S1", b"p1", prep["package_id"])
        # Invitation "open" attempt without a token is refused by the node.
        node = fx.nodes[0]
        with self.assertRaises(model_mod.SecurityViolation):
            node.handle_open_request({
                "requester": fx.site.site_id,
                "manifest": prep["manifest"],
                "site_encryption_public": fx.site.encryption_key.public,
            })


def _read_share(path: str) -> dict:
    with open(path) as fh:
        return json.load(fh)
