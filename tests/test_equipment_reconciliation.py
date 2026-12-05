"""Equipment pool: offline work, reconciliation, restart and idempotency."""
from __future__ import annotations

import os
import shutil
import tempfile
import threading
import unittest

from equipment_support import EquipmentWorld, ROSTERS
from lessonpack.equipment_common import make_borrow, make_transfer
from lessonpack.model import (
    ConflictError, IntegrityError, LessonPackError, SecurityViolation,
)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="eq-")
        self.world = EquipmentWorld(self.tmp)
        self.s = self.world.new_session()
        self.reg = self.s.register_item("EQ-1", "site-a", "显微镜",
                                        registered_at=1)
        self.s.deliver()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def bike(self, item="EQ-1", to="site-b", after_borrow="A1", tag="1"):
        b = self.s.lend("site-a", item, after_borrow, "l-" + tag)
        self.s.return_item("site-a", b["borrow"], "r-" + tag)
        out = self.s.dispatch("site-a", item, to, "x-" + tag)
        return out


class OfflineTest(Base):
    def test_offline_point_can_receive_and_lend_without_the_main_school(self):
        out = self.bike()
        self.s.disconnect("office")
        self.s.disconnect("site-b")
        # The document and physical item travel with the chain (shared
        # offline, e.g. by hand); the receiver works with no link at all.
        rc = self.s.receive("site-b", out["ticket"], "rc-1",
                            documents=self.s.chain_for("site-a", "EQ-1"))
        self.assertEqual(self.s.site_status("site-b", "EQ-1")["status"],
                         "in_stock")
        b = self.s.lend("site-b", "EQ-1", "B1", "l-b")
        self.assertEqual(self.s.site_status("site-b", "EQ-1")["status"],
                         "lent")
        # The main school has the transfer but not yet the receipt.
        self.assertEqual(self.s.office.item_status("EQ-1")["state"],
                         "in_transit")
        self.assertGreaterEqual(len(self.s.pending("office")), 2)
        self.s.connect("site-b")
        self.s.connect("office")
        self.s.deliver()
        self.assertEqual(self.s.office.item_status("EQ-1")["state"], "lent")
        self.assertEqual(len(self.s.office.unsettled_borrows()["open_borrows"]),
                         1)
        self.assertEqual(b["borrow"]["student_ref"], "B1")

    def test_points_exchange_transfer_documents_without_the_office(self):
        # A receive at B needs no round-trip through the main school, because
        # B verifies the whole chain locally.
        self.s.disconnect("office")
        out = self.bike()
        rc = self.s.receive("site-b", out["ticket"], "rc-1",
                            documents=self.s.chain_for("site-a", "EQ-1"))
        self.assertEqual(rc["status"], "in_stock")
        self.s.connect("office")
        self.s.deliver()
        self.assertEqual(self.s.office.item_status("EQ-1")["state"],
                         "in_stock")

    def test_old_document_replayed_offline_cannot_stock_again(self):
        out = self.bike()
        self.s.receive("site-b", out["ticket"], "rc-1")
        self.assertRaises(ConflictError, self.s.receive,
                          "site-b", out["ticket"], "rc-2")


class ReconciliationTest(Base):
    def test_late_and_duplicate_records_are_reconciled(self):
        out = self.bike()
        rc = self.s.receive("site-b", out["ticket"], "rc-1")
        self.s.deliver()
        self.assertEqual(self.s.office.item_status("EQ-1")["state"],
                         "in_stock")
        # Deliver everything again: only notes duplicates, no state change.
        for doc in (out["ticket"], rc["receipt"]):
            self.s.office.receive(doc, "site-b")
        self.assertGreaterEqual(
            len(self.s.office.duplicates), 2)
        self.assertEqual(self.s.office.item_status("EQ-1")["state"],
                         "in_stock")

    def test_out_of_order_converges_to_the_same_state(self):
        out = self.bike()
        rc = self.s.receive("site-b", out["ticket"], "rc-1", report=False)
        b_borrow = self.s.lend("site-b", "EQ-1", "B1", "l-b")
        # Deliver the receipt before the transfer, and the borrow before both.
        # A borrow can only be chained once its epoch's receipt reconciled,
        # so the second pass reconciles it in order.
        for doc in (b_borrow["borrow"], rc["receipt"], out["ticket"]):
            self.s.office.receive(doc, "site-b")
        status = self.s.office.item_status("EQ-1")
        self.assertEqual(status["state"], "lent")
        self.assertFalse(status["needs_review"])
        # Now close the borrow and re-deliver from a restart.
        self.s.return_item("site-b", b_borrow["borrow"], "r-b")
        self.assertEqual(self.s.office.item_status("EQ-1")["state"],
                         "in_stock")
        self.assertEqual(self.s.office.item_status("EQ-1")["custodian"],
                         "site-b")

    def test_unlinkable_record_is_pending_with_last_reconciled_position(self):
        # A correctly signed transfer whose predecessor is absent.
        forged = make_transfer("EQ-1", "site-b", "site-c", 6,
                               "EQ-REG-not-on-chain", "req-forged", 1,
                               self.world.site_keys["site-b"])
        self.s.office.receive(forged, "site-b")
        status = self.s.office.item_status("EQ-1")
        self.assertTrue(status["needs_review"])
        self.assertEqual(status["state"], "in_stock")
        self.assertEqual(status["custodian"], "site-a")
        self.assertEqual(status["last_reconciled"]["handover_no"], 0)
        pending = self.s.office.pending_review()["pending"]
        self.assertEqual(len(pending), 1)
        self.assertIn("predecessor", pending[0]["pending"][0]["reason"])
        # The point offered only this hop refuses to take it into stock.
        self.s.sites["site-c"].learn_registration(self.reg)
        self.assertRaises(ConflictError, self.s.sites["site-c"].stock_in,
                          forged, "rc-c", documents=[])

    def test_withheld_receipt_shows_in_transit_with_pending_receipt(self):
        out = self.bike()
        rc = self.s.receive("site-b", out["ticket"], "rc-1", report=False)
        self.s.report_record("site-a", out["ticket"])
        self.s.deliver()
        status = self.s.office.item_status("EQ-1")
        self.assertEqual(status["state"], "in_transit")
        self.assertEqual(status["custodian"], "site-b")
        self.assertFalse(status["needs_review"])
        self.s.report_record("site-b", rc["receipt"])
        self.s.deliver()
        status = self.s.office.item_status("EQ-1")
        self.assertEqual(status["state"], "in_stock")
        self.assertFalse(status["needs_review"])

    def test_old_records_never_roll_the_item_back(self):
        out = self.bike()
        rc = self.s.receive("site-b", out["ticket"], "rc-1")
        b = self.s.lend("site-b", "EQ-1", "B1", "l-b")
        r = self.s.return_item("site-b", b["borrow"], "r-b")
        # Replay the now-closed borrow and the first return, then an obsolete
        # transfer document for the sender again.
        self.s.office.receive(b["borrow"], "site-b")
        self.s.office.receive(r["return"], "site-b")
        self.s.office.receive(out["ticket"], "site-a")
        status = self.s.office.item_status("EQ-1")
        self.assertEqual(status["state"], "in_stock")
        self.assertEqual(status["custodian"], "site-b")
        self.assertEqual(status["handover_no"], 1)

    def test_duplicate_borrow_records_do_not_double_count(self):
        b = self.s.lend("site-a", "EQ-1", "A1", "l-1")
        self.s.report_record("site-a", b["borrow"])
        self.s.deliver()
        self.s.office.receive(b["borrow"], "site-a")
        status = self.s.office.item_status("EQ-1")
        self.assertEqual(len(status["open_borrows"]), 1)


class RestartTest(Base):
    def test_restart_keeps_state_and_resends_finished_records(self):
        out = self.bike()
        rc = self.s.receive("site-b", out["ticket"], "rc-1")
        b = self.s.lend("site-b", "EQ-1", "B1", "l-b")
        self.s.disconnect("office")
        reopened = self.world.reopen_session()
        # The restarted process can re-send every finished record.
        resent = reopened.resend_all("site-b")
        self.assertGreaterEqual(resent, 2)
        reopened.deliver()
        status = reopened.office.item_status("EQ-1")
        self.assertEqual(status["state"], "lent")
        self.assertEqual(status["custodian"], "site-b")
        # Local custody survived: B's item is still lent, not re-opened.
        self.assertEqual(reopened.site_status("site-b", "EQ-1")["status"],
                         "lent")
        # And re-sending the same request returns the stored answer.
        again = reopened.lend("site-b", "EQ-1", "B1", "l-b")
        self.assertEqual(again, b)

    def test_restart_cannot_recover_custody_already_given_away(self):
        out = self.bike()
        self.s.receive("site-b", out["ticket"], "rc-1")
        reopened = self.world.reopen_session()
        self.assertEqual(reopened.site_status("site-a", "EQ-1")["status"],
                         "not_held")
        self.assertRaises(LessonPackError, reopened.lend,
                          "site-a", "EQ-1", "A1", "l-after-restart")
        # The pending outbound document is still re-sendable and idempotent.
        # site-a's dispatch was confirmed by site-b's receipt, so it is no
        # longer pending; it can still re-send the finished records instead.
        self.assertGreaterEqual(reopened.resend_all("site-a"), 2)
        reopened.deliver()
        self.assertEqual(reopened.office.item_status("EQ-1")["state"],
                         "in_stock")


class RequestIdentityTest(Base):
    def test_same_id_new_content_is_refused_for_every_write(self):
        b = self.s.lend("site-a", "EQ-1", "A1", "req-1")
        self.assertRaises(ConflictError, self.s.lend,
                          "site-a", "EQ-1", "A2", "req-1")
        self.s.return_item("site-a", b["borrow"], "req-2")
        self.assertRaises(ConflictError, self.s.dispatch,
                          "site-a", "EQ-1", "site-b", "req-1")

    def test_receive_replay_returns_the_recorded_receipt(self):
        out = self.bike()
        first = self.s.receive("site-b", out["ticket"], "rc-1")
        again = self.s.receive("site-b", out["ticket"], "rc-1")
        self.assertEqual(first, again)
        self.assertRaises(ConflictError, self.s.receive,
                          "site-b", out["ticket"], "rc-1",
                          documents=self.s.chain_for("site-a", "EQ-1"))


if __name__ == "__main__":
    unittest.main()
