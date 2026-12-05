"""Phase 5 interactive localhost demo UI wrapping the UI-agnostic Endpoint facade.

Strictly bound to 127.0.0.1, zero external frontend dependencies, features a
dimmed spotlight modal walkthrough + paced Auto-Play mode + clean low-density UI,
and makes the TEST vs RESEARCH profile distinction impossible to confuse.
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
  :root {
    --bg: #070d1a;
    --panel: #111b2e;
    --sub: #0a1222;
    --border: #23324d;
    --accent: #38bdf8;
    --text: #e2e8f0;
    --muted: #94a3b8;
  }
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 0; background: var(--bg); color: var(--text); line-height: 1.45; padding-bottom: 40px; }
  .banner { background: #92400e; color: #fef3c7; padding: 8px 16px; font-weight: 700; text-align: center; font-size: 12px; letter-spacing: 0.025em; border-bottom: 1px solid #d97706; }
  .wrap { max-width: 1460px; margin: 0 auto; padding: 18px 20px; }
  .topbar { display: flex; justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap; margin-bottom: 18px; }
  .title-block h1 { margin: 0; font-size: 20px; color: #f8fafc; letter-spacing: -0.01em; }
  .title-block p { margin: 2px 0 0 0; font-size: 13px; color: var(--muted); }
  .row { display: flex; gap: 8px; margin: 6px 0; flex-wrap: wrap; align-items: center; }

  /* Main 3-column workspace — airy & calm */
  .grid { display: grid; grid-template-columns: 1fr 0.92fr 1fr; gap: 18px; align-items: start; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px; position: relative; transition: transform 0.25s ease, box-shadow 0.25s ease, border-color 0.25s ease; }
  .card-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; padding-bottom: 8px; border-bottom: 1px solid #1e2d45; }
  .card-head h2 { margin: 0; font-size: 15.5px; color: #f8fafc; }
  .role-tag { font-size: 11px; color: #94a3b8; background: #0a1222; border: 1px solid #23324d; padding: 2px 8px; border-radius: 999px; }

  .section-box { border-radius: 9px; padding: 8px; margin: 10px -8px; transition: background 0.25s, box-shadow 0.25s; position: relative; }
  h3 { margin: 0 0 6px 0; font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }

  .gauge { background: var(--sub); border: 1px solid #1e2d45; border-radius: 8px; padding: 10px; margin-bottom: 8px; font-size: 12px; }
  .bar { height: 7px; background: #1e293b; border-radius: 4px; overflow: hidden; margin-top: 6px; }
  .fill { height: 100%; background: linear-gradient(90deg, #0ea5e9, #38bdf8); transition: width 0.35s ease; }

  input { background: var(--sub); color: #f8fafc; border: 1px solid #334155; border-radius: 7px; padding: 8px 10px; font-size: 13px; outline: none; }
  input:focus { border-color: var(--accent); }
  button { background: #0284c7; color: #fff; border: none; border-radius: 7px; padding: 7px 12px; cursor: pointer; font-size: 12px; font-weight: 600; transition: filter 0.15s, transform 0.1s; }
  button:hover { filter: brightness(1.12); }
  button:active { transform: translateY(1px); }
  button.green { background: #16a34a; }
  button.warn { background: #d97706; }
  button.danger { background: #dc2626; }
  button.sec { background: #1e293b; color: #cbd5e1; border: 1px solid #334155; }

  .msg { background: var(--sub); border-left: 3px solid #22c55e; padding: 8px 10px; margin: 5px 0; border-radius: 5px; font-size: 13px; }
  .gap { background: #1c170d; border-left: 3px dashed #f59e0b; padding: 8px 10px; margin: 5px 0; border-radius: 5px; font-size: 12px; color: #fcd34d; }
  .locked { background: #261014; border-left: 3px solid #ef4444; padding: 8px 10px; margin: 5px 0; border-radius: 5px; font-size: 12px; color: #fca5a5; }
  .critical { background: #7f1d1d; border: 2px solid #f87171; padding: 10px 12px; margin: 8px 0; border-radius: 8px; font-size: 12.5px; font-weight: 700; color: #fee2e2; }
  .pkt { background: var(--sub); border: 1px solid #1e2d45; padding: 7px 9px; margin: 5px 0; border-radius: 5px; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11px; color: #cbd5e1; }
  .empty-note { color: #64748b; font-size: 12px; font-style: italic; padding: 4px 2px; }
  .status-pill { display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 10px; font-weight: 700; }
  .pill-active { background: #064e3b; color: #6ee7b7; }
  .pill-retired { background: #27272a; color: #a1a1aa; }

  details { margin-top: 10px; background: rgba(10,18,34,0.6); border: 1px solid #1e2d45; border-radius: 8px; padding: 8px 10px; }
  summary { cursor: pointer; font-size: 11.5px; font-weight: 600; color: #94a3b8; user-select: none; }
  summary:hover { color: #e2e8f0; }

  /* Trace feed */
  .trace-wrap { margin-top: 18px; }
  .trace-list { max-height: 170px; overflow-y: auto; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11.5px; background: var(--sub); border-radius: 6px; padding: 8px; margin-top: 8px; }
  .trace-row { padding: 3px 0; border-bottom: 1px solid #152036; color: #cbd5e1; }
  .trace-kind { color: #38bdf8; font-weight: 700; }
  .trace-role { color: #6ee7b7; font-weight: 700; }

  /* ===== MODAL WELCOME & SPOTLIGHT TOUR OVERLAY ===== */
  .scrim {
    position: fixed; inset: 0;
    background: rgba(2, 6, 23, 0.82);
    backdrop-filter: blur(2.5px);
    z-index: 50;
    opacity: 0; pointer-events: none;
    transition: opacity 0.25s ease;
  }
  .scrim.visible { opacity: 1; pointer-events: auto; }

  /* Spotlighted element elevates cleanly ABOVE the dark scrim! */
  .tour-elevated {
    position: relative !important;
    z-index: 65 !important;
    background: #132138 !important;
    border-radius: 12px !important;
    box-shadow: 0 0 0 2px #38bdf8, 0 0 36px rgba(56, 189, 248, 0.45) !important;
    animation: pulseRing 2.2s infinite ease-in-out;
  }
  @keyframes pulseRing {
    0%, 100% { box-shadow: 0 0 0 2px #38bdf8, 0 0 28px rgba(56, 189, 248, 0.35); }
    50%      { box-shadow: 0 0 0 4px #7dd3fc, 0 0 44px rgba(56, 189, 248, 0.60); }
  }

  /* Centered Welcome Modal */
  .welcome-modal {
    position: fixed; top: 50%; left: 50%;
    transform: translate(-50%, -50%);
    width: min(620px, 92vw);
    background: linear-gradient(160deg, #13223a 0%, #0f172a 100%);
    border: 1.5px solid #38bdf8;
    border-radius: 14px;
    padding: 24px 26px;
    z-index: 80;
    box-shadow: 0 24px 70px rgba(0, 0, 0, 0.75);
  }
  .welcome-modal h2 { margin: 0 0 6px 0; font-size: 21px; color: #f8fafc; }
  .welcome-sub { margin: 0 0 16px 0; color: #94a3b8; font-size: 13.5px; }
  .welcome-points { display: grid; gap: 10px; margin-bottom: 20px; }
  .wp { background: rgba(15, 23, 42, 0.8); border: 1px solid #263854; border-radius: 8px; padding: 10px 12px; font-size: 13px; color: #cbd5e1; }
  .wp strong { color: #7dd3fc; }

  /* Floating Spotlight Popover (moves dynamically beside highlighted section!) */
  .tour-popover {
    position: fixed;
    width: min(440px, 92vw);
    background: #0f1c31;
    border: 1.5px solid #38bdf8;
    border-radius: 12px;
    padding: 16px 18px;
    z-index: 90;
    box-shadow: 0 20px 60px rgba(0, 0, 0, 0.75);
    transition: top 0.35s cubic-bezier(0.22, 1, 0.36, 1), left 0.35s cubic-bezier(0.22, 1, 0.36, 1);
  }
  .tour-meta { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 8px; }
  .step-badge { background: #0284c7; color: #fff; font-weight: 700; font-size: 11px; padding: 3px 9px; border-radius: 999px; letter-spacing: 0.04em; text-transform: uppercase; }
  .dots { display: flex; gap: 5px; }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: #334155; cursor: pointer; }
  .dot.active { background: #38bdf8; transform: scale(1.3); }
  .dot.done { background: #22c55e; }
  .tour-popover h4 { margin: 0 0 6px 0; font-size: 15.5px; color: #f8fafc; }
  .tour-popover p { margin: 0 0 10px 0; font-size: 13px; color: #dbeafe; }
  .tour-why { font-size: 11.8px; color: #93c5fd; background: rgba(7, 13, 26, 0.75); border-left: 3px solid #38bdf8; padding: 6px 9px; border-radius: 4px; margin-bottom: 12px; }
  .autoplay-bar { height: 3px; background: #1e293b; border-radius: 2px; overflow: hidden; margin-bottom: 10px; }
  .autoplay-fill { height: 100%; background: #22c55e; width: 0%; transition: width 0.1s linear; }

  /* Floating spotlight pointer pill */
  .hidden { display: none !important; }
  #toast { position: fixed; bottom: 16px; left: 50%; transform: translateX(-50%); background: #0f172a; border: 1px solid #38bdf8; padding: 9px 16px; border-radius: 999px; font-size: 12.5px; color: #f8fafc; max-width: 90vw; display: none; z-index: 100; box-shadow: 0 10px 30px rgba(0,0,0,0.6); }
  @media (max-width: 1100px) { .grid { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<div class="banner" id="banner">TEST PROFILE — SYNTHETIC KEYS ONLY (LOADING...)</div>

<div class="wrap">
  <div class="topbar">
    <div class="title-block">
      <h1>Entropy Ledger</h1>
      <p>Zero-hardness-assumption messaging (OTP + Toeplitz MAC + crash-safe SQLite) over an untrusted relay</p>
    </div>
    <div class="row" style="margin:0;">
      <button class="green" onclick="startAutoPlay()">▶ Auto-Play Story</button>
      <button onclick="startTour(0)">Guided Tour</button>
      <button class="sec" onclick="openWelcome()">What Is This?</button>
      <button class="warn" onclick="resetSandbox()">Reset</button>
    </div>
  </div>

  <div class="grid">
    <div class="card" id="alice-card">
      <div class="card-head">
        <h2>Alice</h2>
        <span class="role-tag">Role A · sends dir 0 · recvs dir 1</span>
      </div>
      <div id="alice-body"></div>
    </div>

    <div class="card" id="relay-card">
      <div class="card-head">
        <h2>Untrusted Relay</h2>
        <span class="role-tag">Opaque 1,072-byte blobs</span>
      </div>
      <div id="relay-body"></div>
    </div>

    <div class="card" id="bob-card">
      <div class="card-head">
        <h2>Bob</h2>
        <span class="role-tag">Role B · sends dir 1 · recvs dir 0</span>
      </div>
      <div id="bob-body"></div>
    </div>
  </div>

  <div class="trace-wrap" id="trace-card">
    <details id="trace-details">
      <summary>Live Public State-Machine Event Feed (TLA+ Trace Stream — Zero Secrets / Zero Plaintext)</summary>
      <div class="trace-list" id="trace-list"></div>
    </details>
  </div>
</div>

<!-- Dimmed Backdrop Scrim -->
<div class="scrim" id="scrim"></div>

<!-- Welcome Modal (shown on first load) -->
<div class="welcome-modal hidden" id="welcome-modal" role="dialog" aria-modal="true">
  <h2>Welcome to Entropy Ledger</h2>
  <p class="welcome-sub">A live sandbox where you control <strong>Alice</strong>, <strong>Bob</strong>, and the <strong>hostile network</strong> between them.</p>
  <div class="welcome-points">
    <div class="wp"><strong>Zero math-hardness assumptions:</strong> No RSA, elliptic curves, or lattices. Every message permanently burns 1 pre-shared slot (2,112 secret bytes): a 1,024-byte one-time pad + 128-bit Toeplitz MAC.</div>
    <div class="wp"><strong>Crash-safe without ACKs:</strong> Alice durably burns each slot in SQLite <em>before</em> reading secrets. No delivery handshakes, no fake "Delivered" checkmarks.</div>
    <div class="wp"><strong>Watch attacks happen live:</strong> Reorder packets to create honest inbox gaps, flood forged tags to trigger slot lockouts, and trigger a critical format-rejection alarm.</div>
  </div>
  <div class="row" style="justify-content: flex-end;">
    <button class="sec" onclick="closeWelcome()">Skip to Sandbox</button>
    <button onclick="closeWelcome(); startTour(0);">Step-by-Step Tour</button>
    <button class="green" onclick="closeWelcome(); startAutoPlay();">▶ Auto-Play Guided Story</button>
  </div>
</div>

<!-- Floating Spotlight Popover -->
<div class="tour-popover hidden" id="tour-popover" role="dialog">
  <div class="tour-meta">
    <span class="step-badge" id="tour-badge">Step 1 of 7</span>
    <div class="dots" id="tour-dots"></div>
  </div>
  <div class="autoplay-bar hidden" id="autoplay-bar"><div class="autoplay-fill" id="autoplay-fill"></div></div>
  <h4 id="tour-title"></h4>
  <p id="tour-body"></p>
  <div class="tour-why" id="tour-why"></div>
  <div class="row" style="justify-content: space-between; margin:0;">
    <div class="row" style="margin:0;">
      <button class="sec" onclick="prevStep()">←</button>
      <button class="sec" onclick="nextStep()">→</button>
      <button class="sec" id="autoplay-toggle-btn" onclick="toggleAutoPlay()">▶ Auto</button>
    </div>
    <div class="row" style="margin:0;">
      <button class="green" id="tour-run-btn" onclick="runCurrentStep()">Run Step</button>
      <button class="sec" onclick="endTour()">Exit</button>
    </div>
  </div>
</div>

<div id="toast"></div>

<script>
let lastSnap = null;
let tourActive = false;
let tourStep = 0;
let completedSteps = new Set();
let autoPlaying = false;
let autoTimer = null;
let autoTick = null;

const TOUR_STEPS = [
  {
    title: "1. Pre-Shared Vault & Entropy Fuel Gauge",
    target: "[data-tour='alice-gauge']",
    fallback: "#alice-card",
    btnLabel: "Next →",
    body: "Alice and Bob start with 16 offline-provisioned TEST slots each. Watch this blue fuel bar: every message burns 1 slot forever (2,112 secret bytes). Directions are disjoint so Alice and Bob can never collide.",
    why: "Information-theoretic secrecy treats randomness as finite fuel—when your gauge hits 0, you refuel with a new offline epoch.",
    action: async () => { completedSteps.add(0); }
  },
  {
    title: "2. Burn Before Read → Opaque 1,072-Byte Blobs",
    target: "[data-tour='relay-bob']",
    fallback: "#relay-card",
    btnLabel: "▶ Send 2 Messages",
    body: "Let Alice send \"Meet at dawn\" (#0) and \"Bring coffee\" (#1). Alice durably burns each slot BEFORE reading secrets, her outbox honestly says SUBMITTED (no fake 'Delivered' checkmarks), and the Relay sees only two identical 1,072-byte random-looking blobs.",
    why: "Fixed packet sizes hide exact message length; burn-before-read guarantees a crash can never reuse a pad.",
    action: async () => {
      await api('/api/send', {sender:'alice', text:'Meet at dawn'}, true);
      await api('/api/send', {sender:'alice', text:'Bring coffee'}, true);
      completedSteps.add(1);
      toast("Alice sent slots #0 and #1 — look at the identical 1,072B opaque blobs in the Relay.");
    }
  },
  {
    title: "3. Hostile Relay: Reorder & Duplicate → Honest Gap",
    target: "[data-tour='bob-inbox']",
    fallback: "#bob-card",
    btnLabel: "▶ Reorder & Deliver #1 First",
    body: "Now play the hostile relay! We reverse the queue so #1 arrives BEFORE #0, duplicate #1, and deliver both copies to Bob. Watch Bob's inbox show an honest amber GAP at #0 (never fabricated) while discarding the duplicate #1 with zero extra MAC checks.",
    why: "Async protocols over hostile links must accept out-of-order packets and enforce at-most-once inbox insertion.",
    action: async () => {
      await api('/api/relay/mutate', {recipient:'bob', action:'reverse'}, true);
      await api('/api/relay/mutate', {recipient:'bob', action:'duplicate_first'}, true);
      await api('/api/relay/mutate', {recipient:'bob', action:'deliver_first'}, true);
      await api('/api/relay/mutate', {recipient:'bob', action:'deliver_first'}, true);
      completedSteps.add(2);
      toast("Slot #1 delivered twice (duplicate ignored). Amber GAP appears honestly at Slot #0!");
    }
  },
  {
    title: "4. Delayed Packet Arrives & Fills the Gap",
    target: "[data-tour='bob-inbox']",
    fallback: "#bob-card",
    btnLabel: "▶ Deliver Delayed #0",
    body: "Now Bob drains the relay unconditionally and receives the delayed packet #0. Watch the amber GAP disappear as \"Meet at dawn\" snaps cleanly above \"Bring coffee\" in exact slot order.",
    why: "Unconditional dequeue (N05): Bob empties the relay BEFORE verifying tags so the relay never learns pass/fail.",
    action: async () => {
      await api('/api/receive', {recipient:'bob'}, true);
      completedSteps.add(3);
      toast("Gap filled! Bob's inbox is now in exact slot order (#0, #1).");
    }
  },
  {
    title: "5. Brute-Force Attack: 8 Bad Tags Lock Slot #2",
    target: "[data-tour='bob-inbox']",
    fallback: "#bob-card",
    btnLabel: "▶ Flood Slot #2 (8 Bad Tags)",
    body: "An attacker floods Bob's unused Slot #2 with 8 forged packets. Bob durably increments attempt_count BEFORE each check; on attempt R = 8, Slot #2 permanently LOCKS—capping forgery odds at <= 8 / 2^128 and ignoring all further junk with zero writes.",
    why: "Attempt caps prevent brute-force guessing at the deliberate cost of slot-lockout DoS, which is surfaced directly to Bob.",
    action: async () => {
      const e1 = lastSnap.bob.status.epochs.find(e => e.status === 'ACTIVE').epoch_id_hex;
      await api('/api/attack/bad_tag', {recipient:'bob', epoch_hex:e1, slot_index:2, count:8}, true);
      await api('/api/receive', {recipient:'bob'}, true);
      completedSteps.add(4);
      toast("Slot #2 hit R=8 failed attempts and permanently LOCKED!");
    }
  },
  {
    title: "6. Red-Alert Anomaly: Valid MAC + Corrupt Frame",
    target: "#bob-card",
    fallback: "#bob-card",
    btnLabel: "▶ Trigger Critical Alarm (#3)",
    body: "Because sender and receiver share the exact same parser, a valid MAC with an unparseable frame is impossible under honest operation. This TEST fixture triggers that red-alert CRITICAL SECURITY ANOMALY banner on Slot #3.",
    why: "REJECTED_AUTHENTICATED_FORMAT signals a 2^-128 forgery (event F), post-import pad corruption, or peer compromise.",
    action: async () => {
      const e1 = lastSnap.bob.status.epochs.find(e => e.status === 'ACTIVE').epoch_id_hex;
      await api('/api/attack/bad_frame_fixture', {recipient:'bob', epoch_hex:e1, slot_index:3}, true);
      await api('/api/receive', {recipient:'bob'}, true);
      completedSteps.add(5);
      toast("CRITICAL SECURITY ANOMALY banner fired on Bob! Zero inbox rows inserted.");
    }
  },
  {
    title: "7. RESEARCH Fail-Closed, Multi-Epoch Refuel & Trace Stream",
    target: "#trace-card",
    fallback: "#trace-card",
    btnLabel: "▶ Run Custody Finale",
    body: "Watch three final guarantees: (1) Requesting RESEARCH fails closed (locked pending human review), (2) Epoch 2 provisions cleanly while Alice switches sends and irreversibly RETIRES Epoch 1, and (3) the TLA+ Public Event Feed below logs every durable transition with zero secrets.",
    why: "Tour complete! Click Exit to explore the sandbox freely, or Reset to start fresh.",
    openTrace: true,
    action: async () => {
      document.getElementById('trace-details').open = true;
      const rBad = await fetch('/api/provision', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({slots:8, profile:'RESEARCH'})});
      const errData = await rBad.json();
      const oldE1 = lastSnap.alice.status.default_send_epoch_hex;
      const newEp = await api('/api/provision', {slots:8, profile:'TEST'}, true);
      await api('/api/epoch/use', {who:'alice', epoch_hex:newEp.epoch_id_hex}, true);
      await api('/api/epoch/retire', {who:'alice', epoch_hex:oldE1}, true);
      completedSteps.add(6);
      toast("RESEARCH refused (" + errData.error.slice(0,52) + "...). Epoch 2 active; Epoch 1 retired!");
    }
  }
];

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = typeof msg === 'string' ? msg : JSON.stringify(msg);
  el.style.display = 'block';
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => { el.style.display = 'none'; }, 5000);
}

function esc(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

function openWelcome() {
  stopAutoPlay();
  endTour();
  document.getElementById('scrim').classList.add('visible');
  document.getElementById('welcome-modal').classList.remove('hidden');
}

function closeWelcome() {
  document.getElementById('welcome-modal').classList.add('hidden');
  if (!tourActive) document.getElementById('scrim').classList.remove('visible');
}

function clearHighlights() {
  document.querySelectorAll('.tour-elevated').forEach(el => el.classList.remove('tour-elevated'));
}

function positionPopover(targetEl) {
  const pop = document.getElementById('tour-popover');
  const margin = 16;
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const pw = pop.offsetWidth || 420;
  const ph = pop.offsetHeight || 260;

  if (!targetEl) {
    pop.style.left = Math.max(margin, (vw - pw) / 2) + 'px';
    pop.style.top = Math.max(margin, vh - ph - 24) + 'px';
    return;
  }

  const r = targetEl.getBoundingClientRect();
  // Prefer placing to the right, then left, then below, then above
  let left = r.right + margin;
  let top = r.top;

  if (left + pw + margin > vw) {
    left = r.left - pw - margin;
  }
  if (left < margin) {
    left = Math.min(Math.max(margin, r.left + (r.width - pw) / 2), vw - pw - margin);
    top = r.bottom + margin;
    if (top + ph + margin > vh) {
      top = Math.max(margin, r.top - ph - margin);
    }
  }
  top = Math.min(Math.max(margin, top), vh - ph - margin);
  pop.style.left = Math.round(left) + 'px';
  pop.style.top = Math.round(top) + 'px';
}

function highlightCurrentStep() {
  clearHighlights();
  if (!tourActive) return;
  const step = TOUR_STEPS[tourStep];
  if (step.openTrace) document.getElementById('trace-details').open = true;
  const el = document.querySelector(step.target) || document.querySelector(step.fallback);
  if (el) {
    el.classList.add('tour-elevated');
    el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    setTimeout(() => positionPopover(el), 180);
  } else {
    positionPopover(null);
  }
}

function renderTourPopover() {
  const pop = document.getElementById('tour-popover');
  if (!tourActive) {
    pop.classList.add('hidden');
    clearHighlights();
    if (document.getElementById('welcome-modal').classList.contains('hidden')) {
      document.getElementById('scrim').classList.remove('visible');
    }
    return;
  }
  document.getElementById('scrim').classList.add('visible');
  pop.classList.remove('hidden');

  const s = TOUR_STEPS[tourStep];
  document.getElementById('tour-badge').textContent = `Step ${tourStep + 1} of ${TOUR_STEPS.length}`;
  document.getElementById('tour-title').textContent = s.title;
  document.getElementById('tour-body').textContent = s.body;
  document.getElementById('tour-why').textContent = s.why;
  document.getElementById('tour-run-btn').textContent = s.btnLabel;
  document.getElementById('autoplay-toggle-btn').textContent = autoPlaying ? '⏸ Pause' : '▶ Auto';
  document.getElementById('autoplay-bar').classList.toggle('hidden', !autoPlaying);

  document.getElementById('tour-dots').innerHTML = TOUR_STEPS.map((_, i) => {
    const cls = i === tourStep ? 'dot active' : (completedSteps.has(i) ? 'dot done' : 'dot');
    return `<div class="${cls}" title="Step ${i+1}" onclick="stopAutoPlay(); startTour(${i});"></div>`;
  }).join('');

  highlightCurrentStep();
}

function startTour(stepIdx) {
  closeWelcome();
  tourActive = true;
  tourStep = stepIdx;
  renderTourPopover();
}

function endTour() {
  stopAutoPlay();
  tourActive = false;
  renderTourPopover();
}

function nextStep() {
  stopAutoPlay();
  if (tourStep < TOUR_STEPS.length - 1) { tourStep++; renderTourPopover(); }
  else { endTour(); }
}

function prevStep() {
  stopAutoPlay();
  if (tourStep > 0) { tourStep--; renderTourPopover(); }
}

async function runCurrentStep() {
  await TOUR_STEPS[tourStep].action();
  await refresh();
  if (tourStep < TOUR_STEPS.length - 1) {
    tourStep++;
    renderTourPopover();
  } else {
    renderTourPopover();
  }
}

function stopAutoPlay() {
  autoPlaying = false;
  clearTimeout(autoTimer);
  clearInterval(autoTick);
  document.getElementById('autoplay-bar').classList.add('hidden');
  document.getElementById('autoplay-fill').style.width = '0%';
  if (tourActive) {
    document.getElementById('autoplay-toggle-btn').textContent = '▶ Auto';
  }
}

function toggleAutoPlay() {
  if (autoPlaying) stopAutoPlay();
  else startAutoPlay(tourStep);
}

async function startAutoPlay(fromStep) {
  stopAutoPlay();
  if (fromStep === undefined) {
    await api('/api/reset', {}, true);
    completedSteps.clear();
    tourStep = 0;
  } else {
    tourStep = fromStep;
  }
  closeWelcome();
  tourActive = true;
  autoPlaying = true;
  renderTourPopover();
  scheduleNextAutoStep();
}

function scheduleNextAutoStep() {
  if (!autoPlaying || !tourActive) return;
  const durationMs = 4600;
  const startTs = Date.now();
  const fill = document.getElementById('autoplay-fill');
  fill.style.width = '0%';
  clearInterval(autoTick);
  autoTick = setInterval(() => {
    const pct = Math.min(100, ((Date.now() - startTs) / durationMs) * 100);
    fill.style.width = pct + '%';
  }, 80);

  clearTimeout(autoTimer);
  autoTimer = setTimeout(async () => {
    clearInterval(autoTick);
    if (!autoPlaying) return;
    await TOUR_STEPS[tourStep].action();
    await refresh();
    if (tourStep < TOUR_STEPS.length - 1) {
      tourStep++;
      renderTourPopover();
      scheduleNextAutoStep();
    } else {
      stopAutoPlay();
      renderTourPopover();
      toast("Auto-Play complete! Click Exit to explore manually.");
    }
  }, durationMs);
}

async function resetSandbox() {
  stopAutoPlay();
  await api('/api/reset', {}, true);
  completedSteps.clear();
  tourStep = 0;
  if (tourActive) renderTourPopover();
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

function renderEndpoint(name, ep) {
  const st = ep.status;
  let html = '';
  if (st.critical_anomaly_count > 0) {
    html += `<div class="critical">CRITICAL SECURITY ANOMALY: REJECTED_AUTHENTICATED_FORMAT (${st.critical_anomaly_count}). Possible forgery F, pad corruption, or peer fault — inspect and retire epoch!</div>`;
  }
  html += `<div class="row" style="margin-bottom:10px;"><input id="${name}-txt" placeholder="Type message (max 1021 UTF-8 bytes)" style="flex:1"><button onclick="api('/api/send', {sender:'${name}', text:document.getElementById('${name}-txt').value})">Send</button><button class="sec" onclick="api('/api/receive', {recipient:'${name}'})">Receive</button></div>`;

  html += `<div class="section-box" data-tour="${name}-gauge"><h3>Entropy Fuel Gauge (R=${st.max_attempts_r})</h3>`;
  for (const e of st.epochs) {
    const pct = Math.round((e.send_remaining / e.slots) * 100);
    const isDef = e.epoch_id_hex === st.default_send_epoch_hex;
    const pill = e.status === 'ACTIVE' ? 'pill-active' : 'pill-retired';
    html += `<div class="gauge">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
        <span><code>${e.epoch_id_hex.slice(0,10)}…</code> <span class="status-pill ${pill}">${e.status}</span> ${isDef ? '<strong>[SEND]</strong>' : ''}</span>
        <span style="color:#94a3b8;"><strong>${e.send_remaining}/${e.slots}</strong> left</span>
      </div>
      <div class="bar"><div class="fill" style="width:${pct}%"></div></div>
      <div style="font-size:11px;color:#94a3b8;margin-top:5px;">Sealed: ${e.tx_sealed} · Abandoned: ${e.tx_burned_abandoned} · Rx OK: ${e.rx_accepted} · Locked: ${e.rx_locked}</div>
      ${e.status === 'ACTIVE' ? `<div class="row" style="margin-top:6px;margin-bottom:0;"><button class="sec" style="padding:4px 8px;font-size:11px;" onclick="api('/api/epoch/use', {who:'${name}', epoch_hex:'${e.epoch_id_hex}'})">Use for Send</button><button class="danger" style="padding:4px 8px;font-size:11px;" onclick="api('/api/epoch/retire', {who:'${name}', epoch_hex:'${e.epoch_id_hex}'})">Retire</button></div>` : ''}
    </div>`;
  }
  html += `</div>`;

  html += `<div class="section-box" data-tour="${name}-inbox"><h3>Inbox (Slot Order — Gaps Shown Honestly)</h3>`;
  let anyInbox = false;
  for (const view of ep.inbox_views) {
    if (!view.entries.length) continue;
    anyInbox = true;
    for (const item of view.entries) {
      if (item.kind === 'MESSAGE') html += `<div class="msg"><strong>#${item.slot_index}</strong> ${esc(item.plaintext)}</div>`;
      else if (item.kind === 'GAP') html += `<div class="gap"><strong>#${item.slot_index}</strong> — GAP (delayed/undelivered · attempts=${item.attempt_count})</div>`;
      else html += `<div class="locked"><strong>#${item.slot_index}</strong> — ${esc(item.kind)} (attempts=${item.attempt_count})</div>`;
    }
  }
  if (!anyInbox) html += `<div class="empty-note">No messages received yet.</div>`;
  html += `</div>`;

  html += `<details><summary>Outbox (${ep.outbox.length}) — Honest Local Status (No ACKs)</summary>`;
  html += `<div class="row" style="margin-top:6px;"><button class="sec" style="padding:4px 8px;font-size:11px;" onclick="api('/api/retry', {sender:'${name}'})">Retry Outbox</button></div>`;
  html += ep.outbox.length ? ep.outbox.map(o => `<div class="pkt">slot=#${o.slot_index} · <strong>${o.local_status}</strong> (${o.epoch_status})</div>`).join('') : '<div class="empty-note">Outbox empty.</div>';
  html += `</details>`;
  return html;
}

function renderRelay(snap) {
  let html = '';
  for (const [label, rec] of [['Queue → Bob', 'bob'], ['Queue → Alice', 'alice']]) {
    const q = snap.relay['to_' + rec];
    const targetEp = snap[rec].status.epochs.find(e => e.status === 'ACTIVE');
    html += `<div class="section-box" data-tour="relay-${rec}"><h3>${label} (${q.length} packets)</h3>`;
    html += `<div class="row">
      <button onclick="api('/api/relay/mutate', {recipient:'${rec}', action:'deliver_first'})">Deliver 1st</button>
      <button class="sec" onclick="api('/api/relay/mutate', {recipient:'${rec}', action:'reverse'})">Reorder</button>
      <button class="sec" onclick="api('/api/relay/mutate', {recipient:'${rec}', action:'duplicate_first'})">Duplicate</button>
      <button class="warn" onclick="api('/api/relay/mutate', {recipient:'${rec}', action:'drop_first'})">Drop 1st</button>
    </div>`;
    html += q.length ? q.map(p => `<div class="pkt">[${p.queue_index}] <strong>${p.length}B</strong> · slot=#${p.slot_index} · ${p.wire_preview_hex}</div>`).join('') : '<div class="empty-note">Queue empty.</div>';
    if (targetEp) {
      html += `<details><summary>Adversary Injection Tools (${rec})</summary><div class="row" style="margin-top:6px;">
        <button class="warn" style="padding:5px 8px;font-size:11px;" onclick="api('/api/attack/bad_tag', {recipient:'${rec}', epoch_hex:'${targetEp.epoch_id_hex}', slot_index:2, count:8})">Flood 8 Bad Tags (#2)</button>
        <button class="danger" style="padding:5px 8px;font-size:11px;" onclick="api('/api/attack/bad_frame_fixture', {recipient:'${rec}', epoch_hex:'${targetEp.epoch_id_hex}', slot_index:3})">Valid MAC + Bad Frame (#3)</button>
      </div></details>`;
    }
    html += `</div>`;
  }
  html += `<details style="margin-top:12px;"><summary>Offline Provisioning (TEST vs Locked RESEARCH)</summary><div class="row" style="margin-top:8px;">
    <button onclick="api('/api/provision', {slots: 8, profile: 'TEST'})">+ New TEST Epoch (8 slots)</button>
    <button class="danger" onclick="api('/api/provision', {slots: 8, profile: 'RESEARCH'})">Try RESEARCH (Must Refuse)</button>
  </div></details>`;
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
  if (tourActive) highlightCurrentStep();
}

window.addEventListener('resize', () => { if (tourActive) highlightCurrentStep(); });
window.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') { closeWelcome(); endTour(); }
});

refresh().then(() => openWelcome());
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
