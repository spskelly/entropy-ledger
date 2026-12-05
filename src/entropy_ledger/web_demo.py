"""Phase 5 interactive localhost demo UI wrapping the UI-agnostic Endpoint facade.

Strictly bound to 127.0.0.1, zero external frontend dependencies, includes an
interactive first-time guided walkthrough + live public state-machine feed, and
makes the TEST vs RESEARCH profile distinction impossible to confuse.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from entropy_ledger.authentication import compute_tag
from entropy_ledger.framing import (
    DIR_A_TO_B,
    DIR_B_TO_A,
    FRAME_SIZE,
    PacketHeader,
    build_packet,
)
from entropy_ledger.otp import xor_exact
from entropy_ledger.protocol import Endpoint, PublicTraceEvent
from entropy_ledger.provisioning import (
    PROFILE_RESEARCH,
    ROLE_A,
    ROLE_B,
    ProvisioningError,
    provision_test_pair,
)
from entropy_ledger.relay import InMemoryRelay


class DemoSession:
    """Single owning in-process sandbox holding Alice, Bob, and an untrusted Relay."""

    def __init__(self, workdir: Path | None = None, initial_slots: int = 16, max_r: int = 8) -> None:
        self._workdir_arg = workdir
        self._initial_slots = initial_slots
        self._max_r = max_r
        self._lock = threading.RLock()
        self._tmp: tempfile.TemporaryDirectory[str] | None = None
        self._init_sandbox()

    def _init_sandbox(self) -> None:
        self._tmp = (
            tempfile.TemporaryDirectory() if self._workdir_arg is None else None
        )
        self._root = (
            Path(self._tmp.name) if self._tmp is not None else Path(self._workdir_arg)  # type: ignore[arg-type]
        )
        self._root.mkdir(parents=True, exist_ok=True)
        self._relay = InMemoryRelay()
        self._epoch_seq = 0
        self._events: list[dict[str, Any]] = []

        def _record_event(ev: PublicTraceEvent) -> None:
            self._events.append(ev.to_dict())
            if len(self._events) > 120:
                self._events = self._events[-120:]

        self.alice = Endpoint(
            self._root / "alice_ledger",
            local_role=ROLE_A,
            install_id_path=self._root / "install_a.id",
            max_attempts_r=self._max_r,
            on_event=_record_event,
        )
        self.bob = Endpoint(
            self._root / "bob_ledger",
            local_role=ROLE_B,
            install_id_path=self._root / "install_b.id",
            max_attempts_r=self._max_r,
            on_event=_record_event,
        )
        self._provision_and_import_pair(self._initial_slots, set_default=True)

    def reset(self) -> dict[str, Any]:
        """Reset the in-memory/temp demo sandbox to a clean fresh Epoch 1."""
        with self._lock:
            self.alice.close()
            self.bob.close()
            if self._tmp is not None:
                self._tmp.cleanup()
                self._tmp = None
            self._init_sandbox()
            return {"reset": True, "slots": self._initial_slots}

    def close(self) -> None:
        with self._lock:
            self.alice.close()
            self.bob.close()
            if self._tmp is not None:
                self._tmp.cleanup()
                self._tmp = None

    def _provision_and_import_pair(self, slots: int, *, set_default: bool) -> dict[str, Any]:
        self._epoch_seq += 1
        pair = provision_test_pair(self._root / f"prov_{self._epoch_seq}", slots=slots)
        self.alice.import_epoch(pair.alice_path, set_as_default_send=set_default)
        self.bob.import_epoch(pair.bob_path, set_as_default_send=set_default)
        return {"epoch_id_hex": pair.epoch_id.hex(), "slots": pair.slots, "profile": pair.profile}

    def _endpoint(self, who: str) -> Endpoint:
        if who == "alice":
            return self.alice
        if who == "bob":
            return self.bob
        raise ValueError(f"Unknown endpoint: {who!r}")

    def _peer(self, who: str) -> str:
        return "bob" if who == "alice" else "alice"

    def _build_inbox_with_gaps(self, ep: Endpoint) -> list[dict[str, Any]]:
        """Render inbox per (epoch_id, direction) in slot order with explicit visual gaps."""
        raw_inbox = ep.get_inbox()
        grouped: dict[tuple[str, int], dict[int, dict[str, Any]]] = {}
        for item in raw_inbox:
            key = (item["epoch_id_hex"], item["direction"])
            grouped.setdefault(key, {})[item["slot_index"]] = item

        result: list[dict[str, Any]] = []
        for ep_info in ep.list_epochs():
            eid_hex = ep_info["epoch_id_hex"]
            eid_bytes = bytes.fromhex(eid_hex)
            rdir = ep_info["recv_dir"]
            slots_map = grouped.get((eid_hex, rdir), {})
            # Include any touched rx_slots (e.g. LOCKED or REJECTED_AUTHENTICATED_FORMAT)
            max_seen = max(slots_map.keys()) if slots_map else -1
            for probe in range(ep_info["slots"]):
                row = ep.ledger.get_rx_slot(eid_bytes, rdir, probe)
                if row is not None and row["state"] != "OPEN":
                    max_seen = max(max_seen, probe)

            entries: list[dict[str, Any]] = []
            for idx in range(max_seen + 1):
                if idx in slots_map:
                    entries.append({"kind": "MESSAGE", **slots_map[idx]})
                else:
                    rx_row = ep.ledger.get_rx_slot(eid_bytes, rdir, idx)
                    state = rx_row["state"] if rx_row else "GAP"
                    attempts = int(rx_row["attempt_count"]) if rx_row else 0
                    entries.append(
                        {
                            "kind": "GAP" if state in ("OPEN", "GAP") else state,
                            "epoch_id_hex": eid_hex,
                            "direction": rdir,
                            "slot_index": idx,
                            "attempt_count": attempts,
                        }
                    )
            result.append({"epoch_id_hex": eid_hex, "recv_dir": rdir, "entries": entries})
        return result

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            def _queue_summary(recipient: str) -> list[dict[str, Any]]:
                items = []
                for idx, blob in enumerate(self._relay.peek_all(recipient)):
                    items.append(
                        {
                            "queue_index": idx,
                            "length": len(blob),
                            "epoch_prefix": blob[8:14].hex() if len(blob) >= 32 else "invalid",
                            "direction": blob[5] if len(blob) >= 32 else None,
                            "slot_index": int.from_bytes(blob[24:32], "big") if len(blob) >= 32 else None,
                            "wire_preview_hex": blob[:16].hex() + "..." + blob[-8:].hex(),
                        }
                    )
                return items

            return {
                "profile_banner": {
                    "active_profile": "TEST",
                    "research_enabled": False,
                    "warning": "TEST PROFILE — SYNTHETIC KEYS ONLY. NOT FOR REAL SECRETS. RESEARCH PROFILE REQUIRES HUMAN CRYPTOGRAPHIC REVIEW (D-15 / D-20 / D-21).",
                },
                "alice": {
                    "status": self.alice.get_status(),
                    "outbox": self.alice.get_outbox(),
                    "inbox_views": self._build_inbox_with_gaps(self.alice),
                },
                "bob": {
                    "status": self.bob.get_status(),
                    "outbox": self.bob.get_outbox(),
                    "inbox_views": self._build_inbox_with_gaps(self.bob),
                },
                "relay": {
                    "to_bob": _queue_summary("bob"),
                    "to_alice": _queue_summary("alice"),
                },
                "trace_events": list(reversed(self._events[-100:])),
            }

    def send(self, sender: str, text: str, epoch_hex: str | None = None) -> dict[str, Any]:
        with self._lock:
            ep = self._endpoint(sender)
            eid = bytes.fromhex(epoch_hex) if epoch_hex else None
            res = ep.send(text, epoch_id=eid, transport=self._relay, recipient=self._peer(sender))
            return res.to_dict()

    def receive_all(self, recipient: str) -> list[dict[str, Any]]:
        with self._lock:
            ep = self._endpoint(recipient)
            outcomes = ep.receive_from_relay(self._relay, recipient)
            return [o.to_dict() for o in outcomes]

    def retry(self, sender: str) -> dict[str, Any]:
        with self._lock:
            ep = self._endpoint(sender)
            count = ep.retry_outbox(self._relay, self._peer(sender))
            return {"retransmitted": count}

    def relay_mutate(self, recipient: str, action: str) -> dict[str, Any]:
        with self._lock:
            items = self._relay.peek_all(recipient)
            if action == "drop_first" and items:
                items = items[1:]
                self._relay.replace_queue(recipient, items)
            elif action == "duplicate_first" and items:
                items = [items[0]] + items
                self._relay.replace_queue(recipient, items)
            elif action == "reverse" and len(items) >= 2:
                items = list(reversed(items))
                self._relay.replace_queue(recipient, items)
            elif action == "deliver_first" and items:
                first = items[0]
                self._relay.replace_queue(recipient, items[1:])
                out = self._endpoint(recipient).receive_packet(first)
                return {"action": action, "outcome": out.to_dict()}
            return {"action": action, "remaining": self._relay.peek_count(recipient)}

    def inject_bad_tag(self, recipient: str, epoch_hex: str, slot_index: int, count: int = 1) -> dict[str, Any]:
        with self._lock:
            direction = DIR_A_TO_B if recipient == "bob" else DIR_B_TO_A
            eid = bytes.fromhex(epoch_hex)
            for _ in range(max(1, min(count, 32))):
                hdr = PacketHeader(direction=direction, epoch_id=eid, slot_index=slot_index)
                pkt = build_packet(hdr, os.urandom(FRAME_SIZE), os.urandom(16))
                self._relay.submit(recipient, pkt)
            return {"injected": count, "recipient": recipient, "slot_index": slot_index}

    def inject_forged_bad_frame_fixture(self, recipient: str, epoch_hex: str, slot_index: int) -> dict[str, Any]:
        """TEST-only fixture demonstrating critical REJECTED_AUTHENTICATED_FORMAT alarm (D-28)."""
        with self._lock:
            ep = self._endpoint(recipient)
            eid = bytes.fromhex(epoch_hex)
            direction = DIR_A_TO_B if recipient == "bob" else DIR_B_TO_A
            vault = ep.get_vault_reader(eid)
            if vault is None:
                raise ValueError("Target epoch is not ACTIVE")
            secrets = vault.read_slot(direction, slot_index)
            bad_frame = bytes([99, 0, 0]) + b"\x00" * 1021
            ct = xor_exact(bad_frame, secrets.pad)
            hdr = PacketHeader(direction=direction, epoch_id=eid, slot_index=slot_index)
            auth_in = build_packet(hdr, ct, b"\x00" * 16)[:1056]
            tag = compute_tag(secrets.seed, secrets.mask, auth_in)
            pkt = build_packet(hdr, ct, tag)
            self._relay.submit(recipient, pkt)
            return {"injected_fixture": "VALID_MAC_BAD_FRAME", "recipient": recipient, "slot_index": slot_index}

    def provision_new_epoch(self, slots: int = 8, profile: str = "TEST") -> dict[str, Any]:
        with self._lock:
            if profile.upper() == PROFILE_RESEARCH:
                provision_test_pair(self._root / "refused_research", slots=slots, profile=PROFILE_RESEARCH)
            return self._provision_and_import_pair(slots, set_default=False)

    def switch_send_epoch(self, who: str, epoch_hex: str) -> dict[str, Any]:
        with self._lock:
            self._endpoint(who).set_send_epoch(bytes.fromhex(epoch_hex))
            return {"endpoint": who, "default_send_epoch_hex": epoch_hex}

    def retire_epoch(self, who: str, epoch_hex: str) -> dict[str, Any]:
        with self._lock:
            self._endpoint(who).retire_epoch(bytes.fromhex(epoch_hex))
            return {"endpoint": who, "retired_epoch_hex": epoch_hex}


_DEMO_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Entropy Ledger — Interactive Protocol Walkthrough (TEST Profile)</title>
<style>
  :root { --bg:#0b1120; --panel:#162033; --sub:#0f172a; --border:#2b3b55; --accent:#38bdf8; --text:#e2e8f0; --muted:#94a3b8; }
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 0; background: var(--bg); color: var(--text); line-height: 1.45; }
  .banner { background: #b45309; color: #fffbeb; padding: 9px 16px; font-weight: 700; text-align: center; font-size: 12.5px; letter-spacing: 0.02em; }
  .wrap { max-width: 1520px; margin: 0 auto; padding: 14px; }
  .topbar { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 12px; }
  .title-block h1 { margin: 0; font-size: 21px; color: #f8fafc; }
  .title-block p { margin: 2px 0 0 0; font-size: 13px; color: var(--muted); }
  .intro-box { background: linear-gradient(135deg, #172554 0%, #1e293b 100%); border: 1px solid #3b82f6; border-radius: 10px; padding: 14px 16px; margin-bottom: 12px; }
  .intro-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-top: 8px; font-size: 12.5px; color: #cbd5e1; }
  .intro-item { background: rgba(15, 23, 42, 0.65); border: 1px solid #334155; border-radius: 8px; padding: 10px; }
  .intro-item strong { color: #7dd3fc; display: block; margin-bottom: 3px; }
  .tour { background: #132238; border: 2px solid #38bdf8; border-radius: 10px; padding: 14px 16px; margin-bottom: 14px; box-shadow: 0 0 24px rgba(56, 189, 248, 0.12); }
  .tour-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
  .step-badge { background: #0284c7; color: #fff; font-weight: 700; font-size: 11px; padding: 3px 9px; border-radius: 999px; letter-spacing: 0.04em; text-transform: uppercase; }
  .tour-title { font-size: 16px; font-weight: 700; color: #f8fafc; margin: 6px 0 4px 0; }
  .tour-body { font-size: 13.5px; color: #dbeafe; margin: 0 0 10px 0; max-width: 1100px; }
  .tour-why { font-size: 12px; color: #93c5fd; background: rgba(15,23,42,0.7); border-left: 3px solid #38bdf8; padding: 6px 10px; border-radius: 4px; margin-bottom: 10px; }
  .dots { display: flex; gap: 6px; align-items: center; }
  .dot { width: 9px; height: 9px; border-radius: 50%; background: #334155; cursor: pointer; }
  .dot.active { background: #38bdf8; transform: scale(1.25); }
  .dot.done { background: #22c55e; }
  .grid { display: grid; grid-template-columns: 1fr 0.95fr 1fr; gap: 14px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px; transition: box-shadow 0.2s, border-color 0.2s; }
  .card.spotlight { border-color: #38bdf8; box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.35), 0 0 28px rgba(56, 189, 248, 0.16); }
  h2 { margin: 0 0 8px 0; font-size: 16px; color: #f8fafc; }
  h3 { margin: 12px 0 6px 0; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.07em; color: var(--muted); }
  .gauge { background: var(--sub); border: 1px solid #26354d; border-radius: 7px; padding: 9px; margin-bottom: 8px; font-size: 12px; }
  .bar { height: 8px; background: #334155; border-radius: 4px; overflow: hidden; margin-top: 5px; }
  .fill { height: 100%; background: linear-gradient(90deg, #0ea5e9, #38bdf8); transition: width 0.25s; }
  .row { display: flex; gap: 6px; margin: 6px 0; flex-wrap: wrap; align-items: center; }
  input { background: var(--sub); color: #f8fafc; border: 1px solid #475569; border-radius: 6px; padding: 7px 9px; font-size: 13px; }
  button { background: #0284c7; color: white; border: none; border-radius: 6px; padding: 7px 11px; cursor: pointer; font-size: 12px; font-weight: 600; }
  button:hover { filter: brightness(1.1); }
  button.primary-tour { background: #16a34a; font-size: 13px; padding: 8px 14px; }
  button.warn { background: #d97706; }
  button.danger { background: #dc2626; }
  button.sec { background: #334155; color: #e2e8f0; }
  .msg { background: var(--sub); border-left: 3px solid #22c55e; padding: 7px 9px; margin: 4px 0; border-radius: 4px; font-size: 13px; }
  .gap { background: #1c1917; border-left: 3px dashed #f59e0b; padding: 7px 9px; margin: 4px 0; border-radius: 4px; font-size: 12px; color: #fcd34d; }
  .locked { background: #2d1215; border-left: 3px solid #ef4444; padding: 7px 9px; margin: 4px 0; border-radius: 4px; font-size: 12px; color: #fca5a5; }
  .critical { background: #7f1d1d; border: 2px solid #f87171; padding: 9px; margin: 6px 0; border-radius: 6px; font-size: 12px; font-weight: 700; color: #fee2e2; }
  .pkt { background: var(--sub); padding: 6px 8px; margin: 4px 0; border-radius: 4px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11px; color: #cbd5e1; }
  .status-pill { display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 10.5px; font-weight: 700; }
  .pill-active { background: #065f46; color: #a7f3d0; }
  .pill-retired { background: #3f3f46; color: #d4d4d8; }
  .trace-panel { margin-top: 14px; background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
  .trace-list { max-height: 185px; overflow-y: auto; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11.5px; background: var(--sub); border-radius: 6px; padding: 8px; }
  .trace-row { padding: 2px 0; border-bottom: 1px solid #1e293b; color: #cbd5e1; }
  .trace-kind { color: #38bdf8; font-weight: 700; }
  .trace-role { color: #a7f3d0; font-weight: 700; }
  .hidden { display: none !important; }
  #toast { position: fixed; bottom: 14px; right: 14px; background: #0f172a; border: 1px solid #38bdf8; padding: 10px 14px; border-radius: 8px; font-size: 12px; max-width: 460px; display: none; z-index: 99; }
  @media (max-width: 1100px) { .grid, .intro-grid { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<div class="banner" id="banner">TEST PROFILE — SYNTHETIC KEYS ONLY (LOADING...)</div>
<div class="wrap">
  <div class="topbar">
    <div class="title-block">
      <h1>Entropy Ledger — Interactive Sandbox</h1>
      <p>Pairwise information-theoretic messaging (OTP + Toeplitz MAC + crash-safe SQLite ledger) over an untrusted relay</p>
    </div>
    <div class="row">
      <button class="sec" onclick="toggleIntro()">What Is This?</button>
      <button class="sec" onclick="toggleTour()">Guided Walkthrough</button>
      <button class="warn" onclick="resetSandbox()">Reset Sandbox</button>
    </div>
  </div>

  <div class="intro-box" id="intro-box">
    <div class="tour-head">
      <strong style="font-size:14px; color:#f8fafc;">What you're looking at (plain English)</strong>
      <button class="sec" style="padding:3px 8px;font-size:11px;" onclick="toggleIntro()">Hide</button>
    </div>
    <div class="intro-grid">
      <div class="intro-item">
        <strong>1. Zero Math-Hardness Assumptions</strong>
        Instead of RSA, elliptic curves, or lattices, Alice &amp; Bob share a finite offline vault. Every message burns 1 slot (2,112 secret bytes): a 1,024-byte one-time pad + a 128-bit Toeplitz authenticator. Even an attacker with infinite compute cannot decrypt it.
      </div>
      <div class="intro-item">
        <strong>2. Burn-Before-Use, No Delivery Handshakes</strong>
        Alice never waits for an ACK to know a slot is spent—she durably burns the slot in SQLite <em>before</em> reading a single secret byte. Outbox items honestly show <code>SUBMITTED</code>, never a fake "Delivered" checkmark.
      </div>
      <div class="intro-item">
        <strong>3. You Play Both User &amp; Hostile Relay</strong>
        Both endpoints below run the real SQLite-backed Python core. The middle column is an untrusted relay—reorder, duplicate, drop, or inject forged packets to watch how the protocol responds.
      </div>
    </div>
  </div>

  <div class="tour" id="tour-box">
    <div class="tour-head">
      <div class="row" style="margin:0;">
        <span class="step-badge" id="tour-step-badge">Step 1 of 7</span>
        <div class="dots" id="tour-dots"></div>
      </div>
      <div class="row" style="margin:0;">
        <button class="sec" onclick="prevStep()">← Back</button>
        <button class="primary-tour" id="tour-run-btn" onclick="runCurrentStep()">Run This Step</button>
        <button class="sec" onclick="nextStep()">Next →</button>
        <button class="sec" onclick="toggleTour()">Close Guide</button>
      </div>
    </div>
    <div class="tour-title" id="tour-title"></div>
    <p class="tour-body" id="tour-body"></p>
    <div class="tour-why" id="tour-why"></div>
  </div>

  <div class="grid">
    <div class="card" id="alice-card"><h2>Alice (Role A — sends dir 0, receives dir 1)</h2><div id="alice-body"></div></div>
    <div class="card" id="relay-card">
      <h2>Untrusted Opaque Relay (1,072-byte blobs)</h2>
      <div class="row">
        <button onclick="api('/api/provision', {slots: 8, profile: 'TEST'})">+ Provision TEST Epoch (8 slots)</button>
        <button class="danger" onclick="api('/api/provision', {slots: 8, profile: 'RESEARCH'})">Try RESEARCH (Must Refuse)</button>
      </div>
      <div id="relay-body"></div>
    </div>
    <div class="card" id="bob-card"><h2>Bob (Role B — sends dir 1, receives dir 0)</h2><div id="bob-body"></div></div>
  </div>

  <div class="trace-panel">
    <div class="tour-head">
      <h3 style="margin:0;">Live Public State-Machine Event Feed (TLA+ Trace Stream — Zero Secrets / Zero Plaintext)</h3>
      <span style="font-size:11px;color:#94a3b8;">Watch exact durable transitions: BURN → CONSTRUCT → SEAL → TRANSMIT → RX_RESERVE → RX_MAC_CHECK → RX_ACCEPT</span>
    </div>
    <div class="trace-list" id="trace-list"></div>
  </div>
</div>
<div id="toast"></div>
<script>
let lastSnap = null;
let tourStep = 0;
let completedSteps = new Set();

const TOUR_STEPS = [
  {
    title: "1. Meet the Pre-Shared Vault & Entropy Fuel Gauge",
    spotlight: ["alice-card", "bob-card"],
    btnLabel: "Got it — Next Step →",
    body: "Alice (Role A) and Bob (Role B) start with a freshly provisioned TEST epoch of 16 directional slots each. Look at the blue fuel bars on Alice and Bob: every message permanently consumes 1 slot (2,112 secret bytes) in that direction. Directions are completely disjoint so Alice and Bob can never collide.",
    why: "Why it matters: In an information-theoretic cipher, entropy is a finite physical fuel—not infinite math. When your send gauge hits 0, you must refuel with a new offline epoch.",
    action: async () => { tourStep = 1; renderTour(); }
  },
  {
    title: "2. Send Two Messages — Burn Before Read, Opaque Wire Blobs",
    spotlight: ["alice-card", "relay-card"],
    btnLabel: "▶ Send 2 Messages From Alice",
    body: "Click 'Send 2 Messages From Alice' to send \"Meet at dawn\" (slot #0) and \"Bring coffee\" (slot #1). Watch three things: (1) Alice's fuel gauge drops from 16/16 to 14/16, (2) Alice's outbox says SUBMITTED—never a fake 'Delivered' checkmark—and (3) the Relay only sees two identical 1,072-byte random-looking packets.",
    why: "Under the hood (check the Event Feed below): Alice commits SENDER_BURN to SQLite BEFORE reading any secret byte, constructs once with a one-shot authority, commits SENDER_SEAL, and only then transmits.",
    action: async () => {
      await api('/api/send', {sender:'alice', text:'Meet at dawn'}, true);
      await api('/api/send', {sender:'alice', text:'Bring coffee'}, true);
      completedSteps.add(1);
      toast("Alice burned & sealed slots #0 and #1. Notice both relay blobs are exact 1,072 bytes!");
    }
  },
  {
    title: "3. Hostile Relay: Reorder & Duplicate to Create an Honest Gap",
    spotlight: ["relay-card", "bob-card"],
    btnLabel: "▶ Reorder, Duplicate & Deliver #1 First",
    body: "Now play the adversary controlling the relay! This step reverses the queue so slot #1 arrives BEFORE slot #0, duplicates slot #1, and delivers both copies to Bob. Watch Bob's inbox: slot #1 appears immediately, slot #0 shows an honest amber GAP (delayed, never fabricated), and the duplicate #1 is rejected with zero extra MAC checks.",
    why: "Why it matters: Asynchronous messaging over hostile networks cannot assume in-order delivery. Bob accepts out-of-order packets immediately and enforces at-most-once inbox insertion.",
    action: async () => {
      await api('/api/relay/mutate', {recipient:'bob', action:'reverse'}, true);
      await api('/api/relay/mutate', {recipient:'bob', action:'duplicate_first'}, true);
      await api('/api/relay/mutate', {recipient:'bob', action:'deliver_first'}, true);
      await api('/api/relay/mutate', {recipient:'bob', action:'deliver_first'}, true);
      completedSteps.add(2);
      toast("Slot #1 delivered twice (2nd copy discarded). Look at the amber GAP at Slot #0 in Bob's inbox!");
    }
  },
  {
    title: "4. Delayed Packet Arrives & Fills the Gap",
    spotlight: ["bob-card"],
    btnLabel: "▶ Deliver Delayed Slot #0 to Bob",
    body: "Now let Bob drain the relay unconditionally to receive the delayed packet #0. Watch the amber GAP vanish and \"Meet at dawn\" (#0) snap cleanly into place above \"Bring coffee\" (#1) in exact slot order!",
    why: "Note on N05 (unconditional dequeue): Bob drains the relay BEFORE verifying any tag, so the untrusted relay never learns whether a packet passed or failed.",
    action: async () => {
      await api('/api/receive', {recipient:'bob'}, true);
      completedSteps.add(3);
      toast("Gap filled! Bob's inbox now shows #0 and #1 in exact slot order.");
    }
  },
  {
    title: "5. Adversarial Attack: Flood Bad Tags to Lock Slot #2",
    spotlight: ["relay-card", "bob-card"],
    btnLabel: "▶ Attack Bob's Slot #2 (8 Bad Tags)",
    body: "What if an attacker tries to brute-force Bob's next unused slot (#2) with forged tags? This step injects 8 garbage packets aimed at Bob's Slot #2 and lets Bob process them. Each check durably increments attempt_count BEFORE verification; on attempt R = 8, Bob permanently LOCKS Slot #2 (bounding forgery probability to <= 8 / 2^128).",
    why: "Trade-off made explicit: The attempt cap prevents unlimited forgery guesses, which intentionally permits slot-lockout DoS—that's why lockouts are surfaced directly to Bob.",
    action: async () => {
      const e1 = lastSnap.bob.status.epochs.find(e => e.status === 'ACTIVE').epoch_id_hex;
      await api('/api/attack/bad_tag', {recipient:'bob', epoch_hex:e1, slot_index:2, count:8}, true);
      await api('/api/receive', {recipient:'bob'}, true);
      completedSteps.add(4);
      toast("Slot #2 hit R=8 failed attempts and is now permanently LOCKED! Further junk does zero MAC checks.");
    }
  },
  {
    title: "6. Red-Alert Anomaly: Valid MAC With Unparseable Frame",
    spotlight: ["bob-card"],
    btnLabel: "▶ Trigger Critical Anomaly Fixture (#3)",
    body: "Because Alice and Bob run the EXACT same frame validator, an honest sender can never produce a packet whose MAC tag passes but whose decrypted frame fails parsing. This TEST-only fixture uses synthetic keys to simulate that catastrophic event on Slot #3. Watch Bob's red CRITICAL SECURITY ANOMALY banner appear!",
    why: "In real life, REJECTED_AUTHENTICATED_FORMAT means one of only three things: a 2^-128 forgery succeeded, a vault pad was corrupted after import, or your peer is compromised/buggy.",
    action: async () => {
      const e1 = lastSnap.bob.status.epochs.find(e => e.status === 'ACTIVE').epoch_id_hex;
      await api('/api/attack/bad_frame_fixture', {recipient:'bob', epoch_hex:e1, slot_index:3}, true);
      await api('/api/receive', {recipient:'bob'}, true);
      completedSteps.add(5);
      toast("CRITICAL ANOMALY triggered on Slot #3! Zero inbox rows inserted; slot permanently terminal.");
    }
  },
  {
    title: "7. Refuel With Epoch 2, Retire Epoch 1 & Verify RESEARCH Fail-Closed",
    spotlight: ["alice-card", "relay-card"],
    btnLabel: "▶ Try RESEARCH (Refused) + Refuel & Retire",
    body: "Finally, watch two custody rules in action: (1) Requesting RESEARCH profile fails closed because no human cryptographic review or hardware min-entropy proof has been approved yet. (2) Provisioning TEST Epoch 2 lets Alice switch sends to Epoch 2 and irreversibly RETIRE Epoch 1—permanently closing Epoch 1's vault and tombstoning its ID.",
    why: "You've now seen every core guarantee of Entropy Ledger live! Click 'Reset Sandbox' anytime to experiment freely, or click 'Close Guide' to explore manually.",
    action: async () => {
      // First demonstrate RESEARCH fail-closed
      const rBad = await fetch('/api/provision', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({slots:8, profile:'RESEARCH'})});
      const errData = await rBad.json();
      const oldE1 = lastSnap.alice.status.default_send_epoch_hex;
      const newEp = await api('/api/provision', {slots:8, profile:'TEST'}, true);
      await api('/api/epoch/use', {who:'alice', epoch_hex:newEp.epoch_id_hex}, true);
      await api('/api/epoch/retire', {who:'alice', epoch_hex:oldE1}, true);
      completedSteps.add(6);
      toast("RESEARCH refused (" + errData.error.slice(0,65) + "...). Epoch 2 active; Epoch 1 retired!");
    }
  }
];

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = typeof msg === 'string' ? msg : JSON.stringify(msg);
  el.style.display = 'block';
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { el.style.display = 'none'; }, 5500);
}

function toggleIntro() {
  document.getElementById('intro-box').classList.toggle('hidden');
}

function toggleTour() {
  document.getElementById('tour-box').classList.toggle('hidden');
  applySpotlight();
}

function applySpotlight() {
  const hidden = document.getElementById('tour-box').classList.contains('hidden');
  for (const id of ['alice-card', 'relay-card', 'bob-card']) {
    document.getElementById(id).classList.remove('spotlight');
  }
  if (!hidden) {
    for (const id of TOUR_STEPS[tourStep].spotlight) {
      document.getElementById(id).classList.add('spotlight');
    }
  }
}

function renderTour() {
  const s = TOUR_STEPS[tourStep];
  document.getElementById('tour-step-badge').textContent = `Step ${tourStep + 1} of ${TOUR_STEPS.length}`;
  document.getElementById('tour-title').textContent = s.title;
  document.getElementById('tour-body').textContent = s.body;
  document.getElementById('tour-why').textContent = s.why;
  document.getElementById('tour-run-btn').textContent = s.btnLabel;

  const dotsEl = document.getElementById('tour-dots');
  dotsEl.innerHTML = TOUR_STEPS.map((_, i) => {
    const cls = i === tourStep ? 'dot active' : (completedSteps.has(i) ? 'dot done' : 'dot');
    return `<div class="${cls}" title="Step ${i+1}" onclick="tourStep=${i};renderTour();"></div>`;
  }).join('');
  applySpotlight();
}

function nextStep() {
  if (tourStep < TOUR_STEPS.length - 1) { tourStep++; renderTour(); }
}

function prevStep() {
  if (tourStep > 0) { tourStep--; renderTour(); }
}

async function runCurrentStep() {
  await TOUR_STEPS[tourStep].action();
  await refresh();
  if (tourStep < TOUR_STEPS.length - 1 && tourStep > 0) {
    tourStep++;
    renderTour();
  }
}

async function resetSandbox() {
  await api('/api/reset', {}, true);
  tourStep = 0;
  completedSteps.clear();
  renderTour();
  toast("Sandbox reset to a fresh 16-slot TEST Epoch 1.");
}

async function api(path, body, silent) {
  const res = await fetch(path, { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(body || {}) });
  const data = await res.json();
  if (!res.ok) toast('REFUSED: ' + (data.error || JSON.stringify(data)));
  else if (!silent) toast(data);
  await refresh();
  return data;
}

function esc(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

function renderEndpoint(name, ep) {
  const st = ep.status;
  let html = '';
  if (st.critical_anomaly_count > 0) {
    html += `<div class="critical">CRITICAL SECURITY ANOMALY: REJECTED_AUTHENTICATED_FORMAT detected (${st.critical_anomaly_count}). Possible forgery F, pad corruption, or peer fault — inspect and retire epoch!</div>`;
  }
  html += `<div class="row"><input id="${name}-txt" placeholder="Message (max 1021 UTF-8 bytes)" style="flex:1"><button onclick="api('/api/send', {sender:'${name}', text:document.getElementById('${name}-txt').value})">Send</button><button class="sec" onclick="api('/api/receive', {recipient:'${name}'})">Drain &amp; Receive</button><button class="sec" onclick="api('/api/retry', {sender:'${name}'})">Retry</button></div>`;
  html += `<h3>Epochs &amp; Entropy Fuel Gauge (R=${st.max_attempts_r})</h3>`;
  for (const e of st.epochs) {
    const pct = Math.round((e.send_remaining / e.slots) * 100);
    const isDef = e.epoch_id_hex === st.default_send_epoch_hex;
    const pill = e.status === 'ACTIVE' ? 'pill-active' : 'pill-retired';
    html += `<div class="gauge"><div><code>${e.epoch_id_hex.slice(0,12)}...</code> <span class="status-pill ${pill}">${e.status}</span> ${isDef ? '<strong>[DEFAULT SEND]</strong>' : ''} | Profile: <strong>${e.profile}</strong></div>
      <div>Send remaining: <strong>${e.send_remaining}/${e.slots}</strong> (sealed ${e.tx_sealed}, abandoned ${e.tx_burned_abandoned}) | Rx accepted: ${e.rx_accepted}, locked: ${e.rx_locked}, auth-fmt-err: ${e.rx_rejected_auth_format}</div>
      <div class="bar"><div class="fill" style="width:${pct}%"></div></div>
      ${e.status === 'ACTIVE' ? `<div class="row"><button class="sec" onclick="api('/api/epoch/use', {who:'${name}', epoch_hex:'${e.epoch_id_hex}'})">Use for Send</button><button class="danger" onclick="api('/api/epoch/retire', {who:'${name}', epoch_hex:'${e.epoch_id_hex}'})">Retire Epoch</button></div>` : ''}</div>`;
  }
  html += `<h3>Outbox (Honest Local Status — No Delivery Receipts)</h3>`;
  html += ep.outbox.length ? ep.outbox.map(o => `<div class="pkt">epoch=${o.epoch_id_hex.slice(0,8)} slot=#${o.slot_index} status=<strong>${o.local_status}</strong> (epoch ${o.epoch_status})</div>`).join('') : '<div class="pkt">Empty</div>';
  html += `<h3>Inbox (Slot Order Per Epoch — Gaps Shown Honestly)</h3>`;
  let anyInbox = false;
  for (const view of ep.inbox_views) {
    if (!view.entries.length) continue;
    anyInbox = true;
    html += `<div style="font-size:11px;color:#94a3b8;margin-top:4px;">Epoch ${view.epoch_id_hex.slice(0,12)} (dir ${view.recv_dir})</div>`;
    for (const item of view.entries) {
      if (item.kind === 'MESSAGE') html += `<div class="msg"><strong>#${item.slot_index}</strong>: ${esc(item.plaintext)}</div>`;
      else if (item.kind === 'GAP') html += `<div class="gap"><strong>#${item.slot_index}</strong> — GAP (delayed or undelivered; never synthesized, attempts=${item.attempt_count})</div>`;
      else html += `<div class="locked"><strong>#${item.slot_index}</strong> — ${esc(item.kind)} (attempts=${item.attempt_count})</div>`;
    }
  }
  if (!anyInbox) html += '<div class="pkt">No messages received yet</div>';
  return html;
}

function renderRelay(snap) {
  let html = '';
  for (const [label, rec] of [['Queue → Bob', 'bob'], ['Queue → Alice', 'alice']]) {
    const q = snap.relay['to_' + rec];
    const targetEp = snap[rec].status.epochs.find(e => e.status === 'ACTIVE');
    html += `<h3>${label} (${q.length} opaque packets)</h3>`;
    html += `<div class="row">
      <button onclick="api('/api/relay/mutate', {recipient:'${rec}', action:'deliver_first'})">Deliver 1st</button>
      <button class="sec" onclick="api('/api/relay/mutate', {recipient:'${rec}', action:'reverse'})">Reorder</button>
      <button class="sec" onclick="api('/api/relay/mutate', {recipient:'${rec}', action:'duplicate_first'})">Duplicate 1st</button>
      <button class="warn" onclick="api('/api/relay/mutate', {recipient:'${rec}', action:'drop_first'})">Drop 1st</button>
    </div>`;
    if (targetEp) {
      html += `<div class="row">
        <button class="warn" onclick="api('/api/attack/bad_tag', {recipient:'${rec}', epoch_hex:'${targetEp.epoch_id_hex}', slot_index:2, count:8})">Attack: Lock Slot #2 (8 bad tags)</button>
        <button class="danger" onclick="api('/api/attack/bad_frame_fixture', {recipient:'${rec}', epoch_hex:'${targetEp.epoch_id_hex}', slot_index:3})">Fixture: Valid MAC + Bad Frame (#3)</button>
      </div>`;
    }
    html += q.length ? q.map(p => `<div class="pkt">[${p.queue_index}] ${p.length}B epoch=${p.epoch_prefix} dir=${p.direction} slot=#${p.slot_index} (${p.wire_preview_hex})</div>`).join('') : '<div class="pkt">Queue empty</div>';
  }
  return html;
}

function renderTrace(events) {
  const el = document.getElementById('trace-list');
  if (!events || !events.length) {
    el.innerHTML = '<div class="trace-row">No state transitions yet.</div>';
    return;
  }
  el.innerHTML = events.map(ev => {
    const slotStr = ev.slot_index !== null && ev.slot_index !== undefined ? ` slot=#${ev.slot_index} dir=${ev.direction}` : '';
    const epStr = ev.epoch_id_hex ? ` epoch=${ev.epoch_id_hex.slice(0,8)}` : '';
    const det = ev.detail ? ` — ${esc(ev.detail)}` : '';
    return `<div class="trace-row"><span class="trace-role">[Role ${esc(ev.role)}]</span> <span class="trace-kind">${esc(ev.kind)}</span>${epStr}${slotStr}${det}</div>`;
  }).join('');
}

async function refresh() {
  const snap = await (await fetch('/api/state')).json();
  lastSnap = snap;
  document.getElementById('banner').textContent = snap.profile_banner.warning;
  document.getElementById('alice-body').innerHTML = renderEndpoint('alice', snap.alice);
  document.getElementById('bob-body').innerHTML = renderEndpoint('bob', snap.bob);
  document.getElementById('relay-body').innerHTML = renderRelay(snap);
  renderTrace(snap.trace_events);
}

renderTour();
refresh();
</script>
</body>
</html>
"""


class DemoHttpServer:
    """Localhost-only HTTP server wrapping DemoSession."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8765, initial_slots: int = 16) -> None:
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("Demo server MUST bind to loopback only (127.0.0.1 / localhost)")
        self.session = DemoSession(initial_slots=initial_slots)
        session = self.session

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send(self, code: int, body: bytes, content_type: str) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _send_json(self, code: int, obj: Any) -> None:
                self._send(code, json.dumps(obj).encode("utf-8"), "application/json")

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0:
                    return {}
                return json.loads(self.rfile.read(length).decode("utf-8"))

            def do_GET(self) -> None:
                if self.path == "/":
                    self._send(200, _DEMO_HTML.encode("utf-8"), "text/html; charset=utf-8")
                elif self.path == "/api/state":
                    self._send_json(200, session.snapshot())
                elif self.path == "/favicon.ico":
                    self._send(204, b"", "image/x-icon")
                else:
                    self._send_json(404, {"error": "not found"})

            def do_POST(self) -> None:
                try:
                    data = self._read_json()
                    if self.path == "/api/reset":
                        self._send_json(200, session.reset())
                    elif self.path == "/api/send":
                        self._send_json(200, session.send(data["sender"], data["text"], data.get("epoch_hex")))
                    elif self.path == "/api/receive":
                        self._send_json(200, {"outcomes": session.receive_all(data["recipient"])})
                    elif self.path == "/api/retry":
                        self._send_json(200, session.retry(data["sender"]))
                    elif self.path == "/api/relay/mutate":
                        self._send_json(200, session.relay_mutate(data["recipient"], data["action"]))
                    elif self.path == "/api/attack/bad_tag":
                        self._send_json(
                            200,
                            session.inject_bad_tag(
                                data["recipient"], data["epoch_hex"], int(data["slot_index"]), int(data.get("count", 1))
                            ),
                        )
                    elif self.path == "/api/attack/bad_frame_fixture":
                        self._send_json(
                            200,
                            session.inject_forged_bad_frame_fixture(
                                data["recipient"], data["epoch_hex"], int(data["slot_index"])
                            ),
                        )
                    elif self.path == "/api/provision":
                        self._send_json(
                            200,
                            session.provision_new_epoch(int(data.get("slots", 8)), str(data.get("profile", "TEST"))),
                        )
                    elif self.path == "/api/epoch/use":
                        self._send_json(200, session.switch_send_epoch(data["who"], data["epoch_hex"]))
                    elif self.path == "/api/epoch/retire":
                        self._send_json(200, session.retire_epoch(data["who"], data["epoch_hex"]))
                    else:
                        self._send_json(404, {"error": "not found"})
                except (ProvisioningError, ValueError, KeyError, RuntimeError) as exc:
                    self._send_json(400, {"error": str(exc)})

        self._httpd = ThreadingHTTPServer((host, port), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)
        self.session.close()


def run_demo_server(host: str = "127.0.0.1", port: int = 8765) -> None:
    srv = DemoHttpServer(host=host, port=port)
    print(f"Entropy Ledger TEST-profile Demo running at {srv.base_url} (Ctrl+C to stop)")
    try:
        srv._httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.stop()
