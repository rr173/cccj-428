"""Equipment pool: registration, lending and the hand-over loop."""
from __future__ import annotations

import os
import shutil
import tempfile
import threading
import unittest

from equipment_support import EquipmentWorld, ROSTERS
from lessonpack.model import (
    ConflictError, IntegrityError, LessonPackError, SecurityViolation,
)


class EquipmentCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="eq-")
        self.world = EquipmentWorld(self.tmp)
        self.s = self.world.new_session()
        self.reg = self.s.register_item("EQ-1", "site-a", "显微镜",
                                        registered_at=1)
        self.s.deliver()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def assertRefused(self, exc, fn, *a, **kw):
        with self.assertRaises(exc) as ctx:
            fn(*a, **kw)
        return ctx.exception


class RegistrationTest(EquipmentCase):
    def test_item_gets_unique_number_and_initial_custodian(self):
        self.assertEqual(self.reg["item_no"], "EQ-1")
        self.assertEqual(self.reg["initial_custodian"], "site-a")
        # Only the initial custodian starts holding it.
        self.assertEqual(self.s.site_status("site-a", "EQ-1")["status"],
                         "in_stock")
        for other in ("site-b", "site-c"):
            self.assertEqual(self.s.site_status(other, "EQ-1")["status"],
                             "not_held")

    def test_duplicate_number_is_refused(self):
        self.assertRefused(ConflictError, self.s.register_item,
                           "EQ-1", "site-b", "另一台", registered_at=2)

    def test_unknown_initial_custodian_is_refused(self):
        self.assertRefused(ConflictError, self.s.register_item,
                           "EQ-9", "site-z", "x", registered_at=1)

    def test_registration_is_signed_by_the_main_school(self):
        from lessonpack.equipment_common import check_registration
        check_registration(self.reg, self.world.main_key.public)
        tampered = dict(self.reg)
        tampered["initial_custodian"] = "site-b"
        with self.assertRaises(SecurityViolation):
            check_registration(tampered, self.world.main_key.public)


class LendingTest(EquipmentCase):
    def test_only_current_custodian_lends_to_own_student(self):
        self.assertRefused(LessonPackError, self.s.lend,
                           "site-b", "EQ-1", "B1", "l-foreign")
        self.assertRefused(ConflictError, self.s.lend,
                           "site-a", "EQ-1", "B1", "l-student")
        ok = self.s.lend("site-a", "EQ-1", "A1", "l-ok")
        self.assertEqual(ok["status"], "lent")
        self.assertEqual(ok["borrow"]["student_ref"], "A1")

    def test_lent_item_cannot_be_lent_or_transferred(self):
        self.s.lend("site-a", "EQ-1", "A1", "l-1")
        self.assertRefused(ConflictError, self.s.lend,
                           "site-a", "EQ-1", "A2", "l-2")
        self.assertRefused(ConflictError, self.s.dispatch,
                           "site-a", "EQ-1", "site-b", "x-1")

    def test_return_only_at_the_lending_point(self):
        b = self.s.lend("site-a", "EQ-1", "A1", "l-1")
        self.assertRefused(SecurityViolation, self.s.return_item,
                           "site-b", b["borrow"], "r-foreign")
        self.s.return_item("site-a", b["borrow"], "r-1")
        self.assertRefused(ConflictError, self.s.return_item,
                           "site-a", b["borrow"], "r-again")
        self.assertEqual(self.s.site_status("site-a", "EQ-1")["status"],
                         "in_stock")

    def test_rename_keeps_the_open_borrow(self):
        b = self.s.lend("site-a", "EQ-1", "A1", "l-1")
        # A rename changes display data only; the borrow records the stable
        # student ref and the reconciler reports that ref as still open.
        self.s.sites["site-a"].roster_refs = {"A1", "A2", "A3"}
        open_borrows = self.s.office.unsettled_borrows()["open_borrows"]
        self.assertEqual(len(open_borrows), 1)
        self.assertEqual(open_borrows[0]["student_ref"], "A1")
        self.assertEqual(self.s.site_status("site-a", "EQ-1")["status"],
                         "lent")

    def test_lend_replay_is_idempotent_and_content_change_refused(self):
        first = self.s.lend("site-a", "EQ-1", "A1", "l-1")
        again = self.s.lend("site-a", "EQ-1", "A1", "l-1")
        self.assertEqual(first, again)
        self.assertRefused(ConflictError, self.s.lend,
                           "site-a", "EQ-1", "A2", "l-1")


class TransferTest(EquipmentCase):
    def _dispatch_to_b(self):
        b = self.s.lend("site-a", "EQ-1", "A1", "l-1")
        self.s.return_item("site-a", b["borrow"], "r-1")
        out = self.s.dispatch("site-a", "EQ-1", "site-b", "x-1")
        return out

    def test_transfer_document_binds_item_sender_and_receiver(self):
        out = self._dispatch_to_b()
        ticket = out["ticket"]
        self.assertEqual(ticket["item_no"], "EQ-1")
        self.assertEqual(ticket["from_site"], "site-a")
        self.assertEqual(ticket["to_site"], "site-b")
        self.assertEqual(ticket["handover_no"], 1)
        self.assertEqual(ticket["prev_ticket"], self.reg["registration_id"])
        # In transit: neither point may lend it.
        self.assertRefused(ConflictError, self.s.lend,
                           "site-a", "EQ-1", "A1", "l-2")
        self.assertRefused(LessonPackError, self.s.lend,
                           "site-b", "EQ-1", "B1", "l-b")

    def test_receiver_must_confirm_the_physical_arrival(self):
        out = self._dispatch_to_b()
        self.assertRefused(ConflictError, self.s.receive,
                           "site-b", out["ticket"], "rc-0",
                           verify_physical=False)
        # Wrong receiver cannot take it into stock.
        self.assertRefused(ConflictError, self.s.receive,
                           "site-c", out["ticket"], "rc-wrong")
        rc = self.s.receive("site-b", out["ticket"], "rc-1")
        self.assertEqual(rc["status"], "in_stock")
        self.assertEqual(self.s.site_status("site-b", "EQ-1")["status"],
                         "in_stock")

    def test_ticket_for_another_item_or_receiver_is_refused(self):
        self.s.register_item("EQ-2", "site-a", "电子秤", registered_at=1)
        self.s.deliver()
        out = self._dispatch_to_b()
        ticket = out["ticket"]
        forged_item = dict(ticket)
        forged_item["item_no"] = "EQ-2"
        forged_receiver = dict(ticket)
        forged_receiver["to_site"] = "site-c"
        self.assertRefused(SecurityViolation, self.s.receive,
                           "site-b", forged_item, "rc-x")
        self.assertRefused(SecurityViolation, self.s.receive,
                           "site-b", forged_receiver, "rc-y")

    def test_old_ticket_cannot_stock_the_item_twice(self):
        out = self._dispatch_to_b()
        self.s.receive("site-b", out["ticket"], "rc-1")
        self.assertRefused(ConflictError, self.s.receive,
                           "site-b", out["ticket"], "rc-2")

    def test_receiver_can_lend_and_transfer_again_including_home(self):
        out = self._dispatch_to_b()
        self.s.receive("site-b", out["ticket"], "rc-1")
        b = self.s.lend("site-b", "EQ-1", "B1", "l-b")
        self.s.return_item("site-b", b["borrow"], "r-b")
        back = self.s.dispatch("site-b", "EQ-1", "site-a", "x-back")
        self.s.receive("site-a", back["ticket"], "rc-back",
                       documents=self.s.chain_for("site-b", "EQ-1"))
        self.assertEqual(self.s.site_status("site-a", "EQ-1")["status"],
                         "in_stock")
        self.assertEqual(self.s.site_status("site-b", "EQ-1")["status"],
                         "not_held")

    def test_incomplete_chain_cannot_be_received(self):
        # site-c genuinely knows nothing of the A->B->C chain: a fresh point
        # with its own empty directory is offered only the last hop.
        from lessonpack.equipment_site import EquipmentSite
        a_to_b = self._dispatch_to_b()
        self.s.receive("site-b", a_to_b["ticket"], "rc-1")
        self.s.dispatch("site-b", "EQ-1", "site-c", "x-bc")
        b_to_c = self.s.sites["site-b"].pending_outbound()[-1]
        fresh = EquipmentSite(
            "site-c", os.path.join(self.tmp, "fresh-c"),
            self.world.site_keys["site-c"], self.world.main_key.public,
            self.s.site_pubs, roster_refs=ROSTERS["site-c"])
        fresh.learn_registration(self.reg)
        with self.assertRaises(ConflictError) as ctx:
            fresh.stock_in(b_to_c, "rc-c", documents=[])
        self.assertIn("missing", str(ctx.exception))
        # Supplying the preceding hop lets the receiver verify the chain.
        fresh.stock_in(b_to_c, "rc-c2",
                       documents=self.s.chain_for("site-b", "EQ-1"))
        self.assertEqual(fresh.status_of("EQ-1")["status"], "in_stock")

    def test_nobody_lends_while_in_transit(self):
        out = self._dispatch_to_b()
        self.assertRefused(LessonPackError, self.s.lend,
                           "site-b", "EQ-1", "B1", "l-b")
        # They may only lend after the receipt is confirmed.
        self.s.receive("site-b", out["ticket"], "rc-1")
        ok = self.s.lend("site-b", "EQ-1", "B1", "l-b2")
        self.assertEqual(ok["status"], "lent")


class ConcurrencyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="eq-")
        self.world = EquipmentWorld(self.tmp)
        self.s = self.world.new_session()
        self.s.register_item("EQ-1", "site-a", "x", registered_at=1)
        self.s.deliver()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_concurrent_lends_of_one_item_choose_exactly_one(self):
        winners, failures = [], []

        def attempt(ref):
            try:
                winners.append(self.s.lend("site-a", "EQ-1", ref,
                                           "l-" + ref))
            except LessonPackError as err:
                failures.append(err)

        threads = [threading.Thread(target=attempt, args=(ref,))
                   for ref in sorted(ROSTERS["site-a"])]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(winners), 1)
        self.assertEqual(len(failures), 2)
        self.assertEqual(self.s.office.item_status("EQ-1")["open_borrows"],
                         [{"borrow_id": winners[0]["borrow"]["borrow_id"],
                           "student_ref": winners[0]["student_ref"],
                           "site_id": "site-a", "handover_no": 0,
                           "borrowed_at": winners[0]["borrow"]["borrowed_at"]}])

    def test_concurrent_dispatch_and_lend_choose_exactly_one(self):
        outcomes, failures = [], []

        def lend():
            try:
                outcomes.append(self.s.lend("site-a", "EQ-1", "A1", "l-1"))
            except LessonPackError as err:
                failures.append(err)

        def dispatch():
            try:
                outcomes.append(
                    self.s.dispatch("site-a", "EQ-1", "site-b", "x-1"))
            except LessonPackError as err:
                failures.append(err)

        threads = [threading.Thread(target=lend),
                   threading.Thread(target=dispatch)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(len(failures), 1)


if __name__ == "__main__":
    unittest.main()
