"""Shared fixtures for the LessonPack protocol tests."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lessonpack.crypto.ed25519 import (  # noqa: E402
    ed25519_keypair, ed25519_public_key, ed25519_sign, ed25519_verify,
)
from lessonpack.crypto.aes import AES256, AES256GCM  # noqa: E402
from lessonpack.distribution import PackageSpec, prepare  # noqa: E402
from lessonpack.model import EncryptionKey, SigningKey  # noqa: E402
from lessonpack.site import (  # noqa: E402
    AnswerNode, MainSchool, Network, TeachingSite,
)


PUBLIC = {"chapter_1": "第一章：函数", "chapter_2": "第二章：几何"}
ANSWER = {"q1": "42", "q2": "证明略"}


class SiteFixture:
    """Three isolated nodes + one site + main school on a temp directory."""

    def __init__(self, site_id: str = "site-a", students=None, n: int = 3,
                 k: int = 2, prefix: str = "lp-"):
        self.tmp = tempfile.mkdtemp(prefix=prefix)
        self.net = Network()
        self.site_key = SigningKey.generate()
        self.main_key = SigningKey.generate()
        self.main = MainSchool("main-school", os.path.join(self.tmp, "main"),
                               self.net, self.main_key)
        self.authority_pub = self.main.authority_key.public
        self.site = TeachingSite(site_id, os.path.join(self.tmp, "site"),
                                 self.net, self.site_key)
        self.nodes = [
            AnswerNode(f"node-{i}", os.path.join(self.tmp, f"node-{i}"),
                       self.net, SigningKey.generate(),
                       EncryptionKey.generate(), self.authority_pub,
                       self.site_key.public)
            for i in range(n)
        ]
        self.k = k
        self.students = students if students is not None else [
            {"student_ref": "S1", "display_name": "Ann"},
            {"student_ref": "S2", "display_name": "Bob"},
            {"student_ref": "S3", "display_name": "Cai"},
        ]
        self.site.install_roster(self.students, self.main_key.public, 1)

    def seal_roster(self, at: int = 2):
        return self.site.seal_roster(at)

    def prepare(self, spec: PackageSpec | None = None, answer=None):
        spec = spec or PackageSpec(self.site.site_id)
        return prepare(spec, self.site, self.main, self.nodes, PUBLIC,
                       answer if answer is not None else ANSWER)

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def simple_spec(site_id="site-a", code="MATH-8", uuid="u-1", term="T1"):
    return PackageSpec(site_id, course_name="Mathematics",
                       course_code=code, term=term, exam_uuid=uuid)


class LessonPackTestCase(unittest.TestCase):
    def mk(self, **kw) -> SiteFixture:
        fx = SiteFixture(**kw)
        self.addCleanup(fx.cleanup)
        return fx

    def assertRaisesMsg(self, exc, msg, fn=None, *a, **kw):
        """Assert ``exc`` with ``msg`` in it, either as a context manager
        (``with self.assertRaisesMsg(E, "m"):``) or around a call."""
        outer = self

        class _Ctx:
            def __enter__(self_):
                return self_

            def __exit__(self_, exc_type, err, tb):
                if err is None:
                    raise AssertionError(f"{exc.__name__} was not raised")
                if not issubclass(exc_type, exc):
                    return False
                outer.assertTrue(msg in str(err),
                                 f"expected {msg!r} in {str(err)!r}")
                return True

        if fn is not None:
            try:
                fn(*a, **kw)
            except exc as err:
                self.assertTrue(msg in str(err), f"{msg!r} not in {str(err)!r}")
                return
            raise AssertionError(f"{exc.__name__} was not raised")
        return _Ctx()
