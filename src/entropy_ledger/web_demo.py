"""Phase 5 interactive localhost demo UI wrapping the UI-agnostic Endpoint facade.

Strictly bound to 127.0.0.1, zero external frontend dependencies, and makes the
TEST vs RESEARCH profile distinction impossible to confuse (IMPLEMENTATION_PLAN Phase 5).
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
from entropy_ledger.protocol import Endpoint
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
        self._tmp = tempfile.TemporaryDirectory() if workdir is None else None
        self._root = Path(self._tmp.name) if self._tmp is not None else Path(workdir)
        self._root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._max_r = max_r
        self._relay = InMemoryRelay()
        self._epoch_seq = 0

        self.alice = Endpoint(
            self._root / "alice_ledger",
            local_role=ROLE_A,
            install_id_path=self._root / "install_a.id",
            max_attempts_r=max_r,
        )
        self.bob = Endpoint(
            self._root / "bob_ledger",
            local_role=ROLE_B,
            install_id_path=self._root / "install_b.id",
            max_attempts_r=max_r,
        )
        self._provision_and_import_pair(initial_slots, set_default=True)

    def close(self) -> None:
        with self._lock:
            self.alice.close()
            self.bob.close()
            if self._tmp is not None:
                self._tmp.cleanup()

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

        # Also check locked/rejected slots so gaps vs locked slots are clear
        result: list[dict[str, Any]] = []
        for ep_info in ep.list_epochs():
            eid_hex = ep_info["epoch_id_hex"]
            rdir = ep_info["recv_dir"]
            slots_map = grouped.get((eid_hex, rdir), {})
            max_seen = max(slots_map.keys()) if slots_map else -1
            entries: list[dict[str, Any]] = []
            for idx in range(max_seen + 1):
                if idx in slots_map:
                    entries.append({"kind": "MESSAGE", **slots_map[idx]})
                else:
                    rx_row = ep.ledger.get_rx_slot(bytes.fromhex(eid_hex), rdir, idx)
                    state = rx_row["state"] if rx_row else "GAP"
                    attempts = int(rx_row["attempt_count"]) if rx_row else 0
                    entries.append(
                        {
                            "kind": "GAP" if state == "OPEN" or state == "GAP" else state,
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
                # Explicitly exercise the real fail-closed refusal in provisioning.py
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


_DEMO_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Entropy Ledger — Honest Protocol Demo (TEST Profile)</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }
  .banner { background: #b45309; color: #fffbeb; padding: 10px 18px; font-weight: 700; text-align: center; font-size: 13px; letter-spacing: 0.02em; }
  .grid { display: grid; grid-template-columns: 1fr 0.9fr 1fr; gap: 14px; padding: 14px; max-width: 1500px; margin: 0 auto; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }
  h2 { margin: 0 0 10px 0; font-size: 17px; color: #f8fafc; }
  h3 { margin: 12px 0 6px 0; font-size: 13px; text-transform: uppercase; letter-spacing: 0.06em; color: #94a3b8; }
  .gauge { background: #0f172a; border-radius: 6px; padding: 8px; margin-bottom: 8px; font-size: 12px; }
  .bar { height: 8px; background: #334155; border-radius: 4px; overflow: hidden; margin-top: 4px; }
  .fill { height: 100%; background: #38bdf8; }
  .row { display: flex; gap: 6px; margin: 6px 0; flex-wrap: wrap; }
  input, select { background: #0f172a; color: #f8fafc; border: 1px solid #475569; border-radius: 6px; padding: 6px 8px; font-size: 13px; }
  button { background: #0284c7; color: white; border: none; border-radius: 6px; padding: 6px 10px; cursor: pointer; font-size: 12px; font-weight: 600; }
  button.warn { background: #d97706; }
  button.danger { background: #dc2626; }
  button.sec { background: #475569; }
  .msg { background: #0f172a; border-left: 3px solid #22c55e; padding: 6px 8px; margin: 4px 0; border-radius: 4px; font-size: 13px; }
  .gap { background: #1c1917; border-left: 3px dashed #f59e0b; padding: 6px 8px; margin: 4px 0; border-radius: 4px; font-size: 12px; color: #fcd34d; }
  .locked { background: #2d1215; border-left: 3px solid #ef4444; padding: 6px 8px; margin: 4px 0; border-radius: 4px; font-size: 12px; color: #fca5a5; }
  .critical { background: #7f1d1d; border: 2px solid #f87171; padding: 8px; margin: 6px 0; border-radius: 6px; font-size: 12px; font-weight: 700; color: #fee2e2; }
  .pkt { background: #0f172a; padding: 6px; margin: 4px 0; border-radius: 4px; font-family: monospace; font-size: 11px; color: #cbd5e1; }
  .status-pill { display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 11px; font-weight: 700; }
  .pill-active { background: #065f46; color: #a7f3d0; }
  .pill-retired { background: #3f3f46; color: #d4d4d8; }
  #toast { position: fixed; bottom: 14px; right: 14px; background: #0f172a; border: 1px solid #38bdf8; padding: 10px 14px; border-radius: 8px; font-size: 12px; max-width: 420px; display: none; }
</style>
</head>
<body>
<div class="banner" id="banner">TEST PROFILE — SYNTHETIC KEYS ONLY (LOADING...)</div>
<div class="grid">
  <div class="card" id="alice-card"><h2>Alice (Role A — sends dir 0, receives dir 1)</h2><div id="alice-body"></div></div>
  <div class="card" id="relay-card">
    <h2>Untrusted Opaque Relay (1,072-byte blobs)</h2>
    <div class="row">
      <button onclick="api('/api/provision', {slots: 8, profile: 'TEST'})">+ New TEST Epoch (8 slots)</button>
      <button class="danger" onclick="api('/api/provision', {slots: 8, profile: 'RESEARCH'})">Attempt RESEARCH (Must Refuse)</button>
    </div>
    <div id="relay-body"></div>
  </div>
  <div class="card" id="bob-card"><h2>Bob (Role B — sends dir 1, receives dir 0)</h2><div id="bob-body"></div></div>
</div>
<div id="toast"></div>
<script>
function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = typeof msg === 'string' ? msg : JSON.stringify(msg);
  el.style.display = 'block';
  setTimeout(() => { el.style.display = 'none'; }, 4500);
}
async function api(path, body) {
  const res = await fetch(path, { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(body || {}) });
  const data = await res.json();
  if (!res.ok) toast('REFUSED: ' + (data.error || JSON.stringify(data)));
  else toast(data);
  await refresh();
}
function renderEndpoint(name, ep) {
  const st = ep.status;
  let html = '';
  if (st.critical_anomaly_count > 0) {
    html += `<div class="critical">CRITICAL SECURITY ANOMALY: REJECTED_AUTHENTICATED_FORMAT detected (${st.critical_anomaly_count}). Possible forgery F, pad corruption, or peer fault — inspect and retire epoch!</div>`;
  }
  html += `<div class="row"><input id="${name}-txt" placeholder="Message (max 1021 UTF-8 bytes)" style="flex:1"><button onclick="api('/api/send', {sender:'${name}', text:document.getElementById('${name}-txt').value})">Send</button><button class="sec" onclick="api('/api/receive', {recipient:'${name}'})">Drain & Receive</button><button class="sec" onclick="api('/api/retry', {sender:'${name}'})">Retry Outbox</button></div>`;
  html += `<h3>Epochs & Entropy Fuel Gauge (R=${st.max_attempts_r})</h3>`;
  for (const e of st.epochs) {
    const pct = Math.round((e.send_remaining / e.slots) * 100);
    const isDef = e.epoch_id_hex === st.default_send_epoch_hex;
    const pill = e.status === 'ACTIVE' ? 'pill-active' : 'pill-retired';
    html += `<div class="gauge"><div><code>${e.epoch_id_hex.slice(0,12)}...</code> <span class="status-pill ${pill}">${e.status}</span> ${isDef ? '<strong>[DEFAULT SEND]</strong>' : ''} | Profile: <strong>${e.profile}</strong></div>
      <div>Send remaining: <strong>${e.send_remaining}/${e.slots}</strong> (sealed ${e.tx_sealed}, abandoned ${e.tx_burned_abandoned}) | Rx accepted: ${e.rx_accepted}, locked: ${e.rx_locked}, auth-fmt-err: ${e.rx_rejected_auth_format}</div>
      <div class="bar"><div class="fill" style="width:${pct}%"></div></div>
      ${e.status === 'ACTIVE' ? `<div class="row"><button class="sec" onclick="api('/api/epoch/use', {who:'${name}', epoch_hex:'${e.epoch_id_hex}'})">Use for Send</button><button class="danger" onclick="api('/api/epoch/retire', {who:'${name}', epoch_hex:'${e.epoch_id_hex}'})">Retire Epoch</button></div>` : ''}</div>`;
  }
  html += `<h3>Outbox (No remote delivery receipts in v1)</h3>`;
  html += ep.outbox.length ? ep.outbox.map(o => `<div class="pkt">epoch=${o.epoch_id_hex.slice(0,8)} slot=#${o.slot_index} status=<strong>${o.local_status}</strong> (epoch ${o.epoch_status})</div>`).join('') : '<div class="pkt">Empty</div>';
  html += `<h3>Inbox (Slot order per epoch; gaps shown honestly)</h3>`;
  for (const view of ep.inbox_views) {
    if (!view.entries.length) continue;
    html += `<div style="font-size:11px;color:#94a3b8;margin-top:4px;">Epoch ${view.epoch_id_hex.slice(0,12)} (dir ${view.recv_dir})</div>`;
    for (const item of view.entries) {
      if (item.kind === 'MESSAGE') html += `<div class="msg"><strong>#${item.slot_index}</strong>: ${item.plaintext.replace(/</g,'&lt;')}</div>`;
      else if (item.kind === 'GAP') html += `<div class="gap"><strong>#${item.slot_index}</strong> — GAP (delayed or undelivered; never synthesized, attempts=${item.attempt_count})</div>`;
      else html += `<div class="locked"><strong>#${item.slot_index}</strong> — ${item.kind} (attempts=${item.attempt_count})</div>`;
    }
  }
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
        <button class="warn" onclick="api('/api/attack/bad_tag', {recipient:'${rec}', epoch_hex:'${targetEp.epoch_id_hex}', slot_index:0, count:8})">Attack: Lock Slot #0 (8 bad tags)</button>
        <button class="danger" onclick="api('/api/attack/bad_frame_fixture', {recipient:'${rec}', epoch_hex:'${targetEp.epoch_id_hex}', slot_index:1})">Fixture: Valid MAC + Bad Frame (#1)</button>
      </div>`;
    }
    html += q.length ? q.map(p => `<div class="pkt">[${p.queue_index}] ${p.length}B epoch=${p.epoch_prefix} dir=${p.direction} slot=#${p.slot_index} (${p.wire_preview_hex})</div>`).join('') : '<div class="pkt">Queue empty</div>';
  }
  return html;
}
async function refresh() {
  const snap = await (await fetch('/api/state')).json();
  document.getElementById('banner').textContent = snap.profile_banner.warning;
  document.getElementById('alice-body').innerHTML = renderEndpoint('alice', snap.alice);
  document.getElementById('bob-body').innerHTML = renderEndpoint('bob', snap.bob);
  document.getElementById('relay-body').innerHTML = renderRelay(snap);
}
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
                else:
                    self._send_json(404, {"error": "not found"})

            def do_POST(self) -> None:
                try:
                    data = self._read_json()
                    if self.path == "/api/send":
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
