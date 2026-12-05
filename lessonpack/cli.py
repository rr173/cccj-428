"""Small offline CLI to demonstrate and inspect the distribution."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import tempfile

from .distribution import PackageSpec, collect_and_open, prepare
from .model import EncryptionKey, SigningKey
from .release import fetch_and_recover, reread_answer
from .site import AnswerNode, MainSchool, Network, TeachingSite


PUBLIC = {"chapter_1": "第一章（公开授权）", "chapter_2": "第二章（公开授权）"}
ANSWER = {"q1": "42", "q2": "合成答案要点"}


def demo(workdir: str, sites: int) -> dict:
    root = os.path.abspath(workdir)
    if os.path.exists(root):
        raise SystemExit(f"refusing to overwrite {root}; use a new path")
    os.makedirs(root)
    net = Network()
    main = MainSchool("main-school", os.path.join(root, "main"), net,
                      SigningKey.generate())
    result = {}
    for i in range(sites):
        site_id = f"site-{chr(ord('a') + i)}"
        site = TeachingSite(site_id, os.path.join(root, site_id, "disk"),
                            net, SigningKey.generate())
        nodes = [AnswerNode(f"{site_id}-node{j}",
                            os.path.join(root, site_id, f"node{j}"),
                            net, SigningKey.generate(),
                            EncryptionKey.generate(),
                            main.authority_key.public, site.site_key.public)
                 for j in range(3)]
        site.install_roster(
            [{"student_ref": f"S{k}", "display_name": f"学生{k}"}
             for k in (1, 2, 3)], main.key.public, 1)
        site.seal_roster(2)
        spec = PackageSpec(site_id, exam_uuid=f"exam-{site_id}")
        prep = prepare(spec, site, main, nodes, PUBLIC, ANSWER)
        collect_and_open(spec, site, main, nodes, prep["package_id"])
        result[site_id] = {
            "package_id": prep["package_id"],
            "first_issuance_number":
                site.ledger.number_for(prep["package_id"]),
            "state": site.query_status(prep["package_id"])["state"],
            "answer": reread_answer(site, prep["package_id"]),
            "wire_leaks": net.plaintext_leak(),
        }
    return result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="lessonpack")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo", help="run three isolated sites end to end")
    d.add_argument("--workdir", default=None)
    d.add_argument("--sites", type=int, default=3)
    g = sub.add_parser("grade-demo",
                       help="run the blind external-grading workflow")
    g.add_argument("--workdir", default=None)
    g.add_argument("--fresh", action="store_true")
    m = sub.add_parser("makeup-demo",
                       help="run the make-up examination arrangement workflow")
    m.add_argument("--workdir", default=None)
    m.add_argument("--fresh", action="store_true")
    e = sub.add_parser("equipment-demo",
                       help="run the shared-equipment lending/transfer workflow")
    e.add_argument("--workdir", default=None)
    e.add_argument("--fresh", action="store_true")
    args = ap.parse_args(argv)
    if args.cmd == "grade-demo":
        from . import review_cli
        workdir = args.workdir or tempfile.mkdtemp(
            prefix="lessonpack-grading-demo-")
        print(json.dumps(review_cli.demo(workdir, args.fresh),
                         ensure_ascii=False, indent=2, default=str))
        return 0
    if args.cmd == "makeup-demo":
        from . import makeup_cli
        workdir = args.workdir or tempfile.mkdtemp(
            prefix="lessonpack-makeup-demo-")
        print(json.dumps(makeup_cli.demo(workdir, args.fresh),
                         ensure_ascii=False, indent=2, default=str))
        return 0
    if args.cmd == "equipment-demo":
        from . import equipment_cli
        workdir = args.workdir or tempfile.mkdtemp(
            prefix="lessonpack-equipment-demo-")
        print(json.dumps(equipment_cli.demo(workdir, args.fresh),
                         ensure_ascii=False, indent=2, default=str))
        return 0
    workdir = args.workdir or tempfile.mkdtemp(prefix="lessonpack-demo-")
    print(json.dumps(demo(workdir, args.sites), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
