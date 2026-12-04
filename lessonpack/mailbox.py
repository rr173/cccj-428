"""Durable local mailboxes: a simulated courier between roles.

Every role (source site, exam office, external teacher) keeps its own
persistent directory.  Messages between them are ordinary signed documents
handed to a :class:`Mailbox`; when either endpoint is disconnected the
message is written durably to the recipient's queue and can be delivered
later, twice, or in a deliberately wrong order.

The mailbox never signs anything itself: callers put the ``msg_id`` into the
signed payload so a redelivered copy is recognisable.  Receiving roles make
their state durable *before* they report success, so a crash between the two
never loses an acknowledged operation.
"""
from __future__ import annotations

import copy
import hashlib
import os
import secrets
from typing import Callable

from .model import (
    LessonPackError, atomic_write_json, now_ms, read_json,
)


class LinkDown(LessonPackError):
    """Raised when an operation needs a live link but the link is down."""


class Mailbox:
    """Shared spool with per-endpoint durable queues.

    ``root/mailboxes/<endpoint>/pending/*.json`` holds undelivered messages.
    Delivered messages are moved to ``.../delivered/`` for audit and for
    optional duplicate delivery (same message id, same payload).
    """

    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        self.handlers: dict[str, Callable[[dict], object]] = {}
        self.connected: dict[str, bool] = {}
        self.delivery_log: list[dict] = []

    # -- endpoint registration / link state --------------------------------
    def register(self, name: str, handler: Callable[[dict], object],
                 connected: bool = True) -> None:
        if not name:
            raise ValueError("endpoint name required")
        self.handlers[name] = handler
        self.connected[name] = connected

    def disconnect(self, name: str) -> None:
        self.connected[name] = False

    def connect(self, name: str, deliver: bool = True) -> int:
        self.connected[name] = True
        return self.deliver_pending(name) if deliver else 0

    def is_connected(self, name: str) -> bool:
        return bool(self.connected.get(name)) and name in self.handlers

    # -- queue paths -------------------------------------------------------
    def _dirs(self, endpoint: str) -> tuple[str, str]:
        pending = os.path.join(self.root, "mailboxes", endpoint, "pending")
        delivered = os.path.join(self.root, "mailboxes", endpoint, "delivered")
        os.makedirs(pending, exist_ok=True)
        os.makedirs(delivered, exist_ok=True)
        return pending, delivered

    def _pending_paths(self, endpoint: str) -> list[str]:
        pending, _ = self._dirs(endpoint)
        return sorted(os.path.join(pending, n)
                      for n in os.listdir(pending) if n.endswith(".json"))

    def _queue(self, envelope: dict) -> None:
        endpoint = envelope["recipient"]
        pending, _ = self._dirs(endpoint)
        tag = hashlib.sha256(envelope["msg_id"].encode()).hexdigest()[:20]
        for path in self._pending_paths(endpoint):
            if path.endswith(tag + ".json"):
                old = read_json(path)
                if old.get("payload") != envelope.get("payload"):
                    raise LinkDown(
                        f"msg_id {envelope['msg_id']!r} reused for a "
                        f"different payload")
                return
        path = os.path.join(
            pending, f"{len(self._pending_paths(endpoint)):06d}-{tag}-"
                     f"{secrets.token_hex(4)}.json")
        atomic_write_json(path, envelope)

    def send(self, sender: str, recipient: str, payload: dict,
             msg_id: str | None = None) -> dict:
        """Send a signed payload; queue it if either endpoint is offline."""
        msg_id = msg_id or payload.get("msg_id") or secrets.token_hex(12)
        envelope = {"kind": "mail-envelope", "sender": sender,
                    "recipient": recipient, "msg_id": msg_id,
                    "sent_at": now_ms(),
                    "payload": copy.deepcopy(payload)}
        if self.is_connected(sender) and self.is_connected(recipient):
            envelope["result"] = self._deliver(envelope)
        else:
            self._queue(envelope)
        return envelope

    # -- delivery ----------------------------------------------------------
    def _deliver(self, envelope: dict) -> object:
        handler = self.handlers[envelope["recipient"]]
        result = handler(envelope["payload"])
        self.delivery_log.append({"at": now_ms(),
                                  "sender": envelope["sender"],
                                  "recipient": envelope["recipient"],
                                  "msg_id": envelope["msg_id"]})
        return result

    def pending(self, endpoint: str) -> list[dict]:
        return [read_json(p) for p in self._pending_paths(endpoint)]

    def pending_ids(self, endpoint: str) -> list[str]:
        return [e["msg_id"] for e in self.pending(endpoint)]

    def queued_payloads(self, endpoint: str) -> list[dict]:
        """Inspect queued messages without delivering them."""
        return [e["payload"] for e in self.pending(endpoint)]

    def deliver_pending(self, endpoint: str, order: list[str] | None = None,
                        duplicates: bool = False,
                        only: list[str] | None = None) -> int:
        """Deliver queued messages for ``endpoint``.

        ``order`` optionally lists message ids to impose a (possibly wrong)
        delivery sequence.  ``duplicates`` delivers every selected message
        twice.  ``only`` delivers just the listed ids, for late arrivals.
        """
        entries = self.pending(endpoint)
        if only is not None:
            wanted = set(only)
            entries = [e for e in entries if e["msg_id"] in wanted]
        if order:
            rank = {mid: i for i, mid in enumerate(order)}
            entries.sort(key=lambda e: (rank.get(e["msg_id"], len(rank) + 1),
                                        e.get("sent_at", 0)))
        delivered = 0
        _, delivered_dir = self._dirs(endpoint)
        for envelope in entries:
            src = self._find_pending(endpoint, envelope["msg_id"])
            if src is None:
                continue
            if self.handlers.get(endpoint) is not None:
                self._deliver(envelope)
                delivered += 1
                if duplicates:
                    self._deliver(envelope)
                    delivered += 1
            dst = os.path.join(
                delivered_dir,
                f"{len(os.listdir(delivered_dir)):06d}-"
                f"{hashlib.sha256(envelope['msg_id'].encode()).hexdigest()[:12]}"
                f".json")
            atomic_write_json(dst, envelope)
            os.unlink(src)
        return delivered

    def _find_pending(self, endpoint: str, msg_id: str) -> str | None:
        for path in self._pending_paths(endpoint):
            if read_json(path)["msg_id"] == msg_id:
                return path
        return None

    def traffic(self) -> list[dict]:
        """Every delivery that actually happened, oldest first."""
        return copy.deepcopy(self.delivery_log)

    def reset_endpoint_queue(self, endpoint: str) -> None:
        """Drop queued messages (used by the demo to reset a clean run)."""
        pending, _ = self._dirs(endpoint)
        for path in self._pending_paths(endpoint):
            os.unlink(path)

    def reset_msg(self, endpoint: str, msg_id: str) -> bool:
        """Move one queued message to delivered without calling its handler."""
        src = self._find_pending(endpoint, msg_id)
        if src is None:
            return False
        envelope = read_json(src)
        _, delivered_dir = self._dirs(endpoint)
        dst = os.path.join(
            delivered_dir,
            f"{len(os.listdir(delivered_dir)):06d}-"
            f"{hashlib.sha256(msg_id.encode()).hexdigest()[:12]}.json")
        atomic_write_json(dst, envelope)
        os.unlink(src)
        return True
