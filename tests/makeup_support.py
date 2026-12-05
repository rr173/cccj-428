"""Fixtures for make-up examination tests: real packages + archived scores."""
from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lessonpack.distribution import PackageSpec, prepare  # noqa: E402
from lessonpack.makeup_session import MakeUpSession  # noqa: E402
from lessonpack.model import EncryptionKey, SigningKey  # noqa: E402
from lessonpack.review_common import synthetic_paper  # noqa: E402
from lessonpack.review_session import GradingSession  # noqa: E402
from lessonpack.site import AnswerNode, MainSchool, Network, TeachingSite  # noqa: E402

SUBJECTS = [
    {"subject_no": "K1", "course_code": "MATH-1", "pass_score": 60},
    {"subject_no": "K2", "course_code": "PHYS-1", "pass_score": 60},
    {"subject_no": "K3", "course_code": "CHEM-1", "pass_score": 60},
]

# scores[site][student][subject_no]
SCORES = {
    "site-a": {
        "S1": {"K1": 40, "K2": 40, "K3": 90},   # needs K1, K2
        "S2": {"K1": 90, "K2": 90, "K3": 90},   # passes all
        "S3": {"K1": 55, "K2": 55, "K3": 55},   # needs all three
        "S4": {"K1": 30, "K2": 80, "K3": 30},   # needs K1, K3
    },
    "site-b": {
        "S9": {"K1": 58, "K2": 58, "K3": 80},   # needs K1, K2
    },
}


class MakeupWorld:
    """Builds two source sites with formally archived scores on disk."""

    def __init__(self, tmp: str | None = None):
        self.tmp = tmp or tempfile.mkdtemp(prefix="makeup-")
        self.net = Network()
        self.sites = {}
        self.mains = {}
        self._build_sites()
        self.grading = self._build_grading()
        self.prep = self._prep_info

    def _key(self, name: str) -> SigningKey:
        path = os.path.join(self.tmp, "keys", name + ".key")
        if os.path.exists(path):
            return SigningKey.load(path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        key = SigningKey.generate()
        key.save(path)
        return key

    def _build_sites(self) -> None:
        self._prep_info = {}
        for site_id, spec in SCORES.items():
            main = MainSchool("main-" + site_id,
                              os.path.join(self.tmp, "main-" + site_id),
                              self.net, self._key("main-" + site_id))
            site = TeachingSite(site_id,
                                os.path.join(self.tmp, "disk-" + site_id),
                                self.net, self._key("site-" + site_id))
            nodes = [AnswerNode(f"{site_id}-n{i}",
                                os.path.join(self.tmp, f"{site_id}-node{i}"),
                                self.net, self._key(f"{site_id}-node{i}"),
                                EncryptionKey.generate(),
                                main.authority_key.public,
                                site.site_key.public)
                     for i in range(3)]
            site.install_roster(
                [{"student_ref": r, "display_name": "Name-" + r}
                 for r in spec], main.key.public, 1)
            site.seal_roster(2)
            for subj in SUBJECTS:
                p = PackageSpec(site_id, course_name=subj["subject_no"],
                                course_code=subj["course_code"],
                                exam_uuid=f"exam-{site_id}-{subj['subject_no']}")
                prep = prepare(p, site, main, nodes,
                               {"chapter_1": "pub"}, {"q": "ans"})
                self._prep_info[(site_id, subj["subject_no"])] = \
                    prep["package_id"]
                for ref in spec:
                    site.submit_paper(
                        ref, synthetic_paper("p", [ref], "pr"),
                        prep["package_id"])
            self.sites[site_id] = site
            self.mains[site_id] = main

    def _build_grading(self) -> GradingSession:
        sites = list(self.sites.values())
        g = GradingSession(os.path.join(self.tmp, "grading"), sites,
                           office_id="grading-office", batch_id="B1",
                           max_score=100, teacher_capacity=50)
        g.add_teacher("t1")
        g._rebuild_office()
        g._wire()
        g.start(deliver=False)
        for site_id in SCORES:
            for subj in SUBJECTS:
                pkg = self._prep_info[(site_id, subj["subject_no"])]
                g.handoff_package(site_id, pkg)
        g.deliver()
        for code, paper in list(g.office.papers.items()):
            if paper["official_score"] is None:
                g.assign_and_send(code, "t1")
        g.deliver()
        for site_id, spec in SCORES.items():
            src = g.sources[site_id]
            for (pkg, ref), rec in list(src.handoffs.items()):
                aid = [a["assignment_id"] for a in
                       g.office.assignments.values()
                       if a["blind_code"] == rec["blind_code"]][0]
                if not g.teachers["t1"].has_score(aid):
                    subj = next(s["subject_no"] for s in SUBJECTS
                                if self._prep_info[(site_id, s["subject_no"])]
                                == pkg)
                    g.teacher_score("t1", aid, spec[ref][subj])
        g.deliver()
        for site_id in SCORES:
            for subj in SUBJECTS:
                pkg = self._prep_info[(site_id, subj["subject_no"])]
                g.claim_all(site_id, pkg)
        return g

    def packages(self, site_id: str) -> dict:
        return {s["subject_no"]:
                self._prep_info[(site_id, s["subject_no"])]
                for s in SUBJECTS}

    def new_session(self, subdir: str = "makeup",
                    office_id: str = "makeup-office-1"):
        sites = list(self.sites.values())
        sess = MakeUpSession(os.path.join(self.tmp, subdir), sites,
                             office_id=office_id)
        for site in sites:
            sess.add_site(
                site,
                score_providers=[self.grading.sources[site.site_id]])
        for cid in ("site-a", "site-b", "site-c"):
            sess.add_centre(cid)
        sess._rebuild_office()
        sess._wire()
        sess.start(deliver=False)
        return sess

    def reopen_session(self, subdir: str = "makeup",
                       office_id: str = "makeup-office-1"):
        """Rebuild every role from disk, as after a process restart."""
        sites = list(self.sites.values())
        for site in sites:
            site.restore(self.mains[site.site_id].key.public)
        sess = MakeUpSession(os.path.join(self.tmp, subdir), sites,
                             office_id=office_id)
        for site in sites:
            sess.add_site(
                site,
                score_providers=[self.grading.sources[site.site_id]])
        for cid in ("site-a", "site-b", "site-c"):
            centre_dir = os.path.join(self.tmp, subdir, "centre-" + cid)
            if os.path.isdir(centre_dir):
                sess.add_centre(cid)
        sess._rebuild_office()
        sess._wire()
        sess.start(deliver=False)
        return sess


def wide_windows(*sites) -> list[dict]:
    return [{"site_id": s, "start": 0, "end": 1000} for s in sites]
