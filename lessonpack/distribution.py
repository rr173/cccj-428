"""End-to-end package distribution for one teaching site."""
from __future__ import annotations

import os
from dataclasses import dataclass, field

from .model import package_id_for, package_identity
from .release import distribute_envelopes, fetch_and_recover, reread_answer
from .site import AnswerNode, MainSchool, TeachingSite


@dataclass
class PackageSpec:
    site_id: str
    course_name: str = "Mathematics"
    course_code: str = "MATH-8"
    term: str = "2026-spring"
    exam_uuid: str = field(default_factory=lambda: os.urandom(16).hex())

    def identity(self) -> dict:
        ident = package_identity(self.site_id, self.course_name,
                                 self.course_code, self.term, self.exam_uuid)
        ident["package_id"] = package_id_for(ident)
        return ident


def prepare(spec: PackageSpec, site: TeachingSite, main: MainSchool,
            nodes: list[AnswerNode], public_sections: dict, answer_doc: dict,
            created_at: int = 0) -> dict:
    """Seal the package, publish it to the site disk, distribute node shares.

    The roster must be finalized first (``site.seal_roster()``); no papers
    need to exist yet.
    """
    identity = spec.identity()
    package_id = identity["package_id"]
    pub = site.publish(
        package_id, identity, public_sections, answer_doc,
        main.authority_key, [n.node_id for n in nodes],
        {n.node_id: n.decrypt_key.public for n in nodes},
        n=len(nodes), created_at=created_at)
    distribute_envelopes(nodes, pub["share_envelopes"])
    return {"package_id": package_id, "identity": identity,
            "manifest": pub["manifest"]}


def collect_and_open(spec: PackageSpec, site: TeachingSite,
                     main: MainSchool, nodes: list[AnswerNode],
                     package_id: str, submit_refs: list[str] | None = None,
                     issued_at: int = 0) -> dict:
    """Submit every active paper, then trigger the barrier and recover."""
    refs = submit_refs if submit_refs is not None else site.roster.active_refs()
    for i, ref in enumerate(refs):
        package_ref = ref
        site.submit_paper(package_ref, f"paper|{ref}|{i}".encode(), package_id)
    opened = fetch_and_recover(site, nodes, main, package_id,
                               issued_at=issued_at)
    return opened
