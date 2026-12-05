"""Integration tests for the Phase 5 localhost demo UI (wrapping Endpoint facade)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
import pytest

from entropy_ledger.web_demo import _DEMO_HTML, DemoHttpServer


def _get(url: str) -> tuple[int, str]:
    with urllib.request.urlopen(url, timeout=5.0) as resp:
        return resp.status, resp.read().decode("utf-8")


def _post_json(url: str, payload: dict[str, object]) -> tuple[int, dict[str, object]]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def test_demo_embedded_js_syntax_valid() -> None:
    """Guard against Python string-escape bugs breaking embedded demo JavaScript."""
    match = re.search(r"<script>(.*)</script>", _DEMO_HTML, re.S)
    assert match is not None
    js_code = match.group(1)
    node = shutil.which("node")
    if node is not None:
        with tempfile.TemporaryDirectory() as td:
            js_file = Path(td) / "demo.js"
            js_file.write_text(js_code, encoding="utf-8")
            proc = subprocess.run([node, "--check", str(js_file)], capture_output=True, text=True)
            assert proc.returncode == 0, proc.stderr


def test_demo_server_loopback_only_guard() -> None:
    with pytest.raises(ValueError, match="loopback"):
        DemoHttpServer(host="0.0.0.0", port=0)


def test_demo_end_to_end_honest_ux_gaps_attacks_and_research_refusal() -> None:
    srv = DemoHttpServer(host="127.0.0.1", port=0, initial_slots=8)
    srv.start()
    try:
        base = srv.base_url

        # 1. HTML loads with TEST profile banner, welcome modal, spotlight tour, and auto-play
        code, html = _get(f"{base}/")
        assert code == 200
        assert "TEST PROFILE" in html
        assert "Welcome to Entropy Ledger" in html
        assert "Auto-Play Guided Story" in html
        assert "Step 1 of 7" in html
        assert "Live Public State-Machine Event Feed" in html
        assert _get(f"{base}/favicon.ico")[0] == 204

        # 2. Initial state shows TEST profile and research_enabled=False
        code, state_txt = _get(f"{base}/api/state")
        assert code == 200
        snap = json.loads(state_txt)
        assert snap["profile_banner"]["active_profile"] == "TEST"
        assert snap["profile_banner"]["research_enabled"] is False
        e1 = snap["alice"]["status"]["default_send_epoch_hex"]

        # 3. Attempting RESEARCH provisioning fails closed with HTTP 400
        code, err = _post_json(f"{base}/api/provision", {"slots": 4, "profile": "RESEARCH"})
        assert code == 400
        assert "RESEARCH" in str(err["error"])

        # 4. Alice sends two messages; relay reverses order and delivers #1 first -> visual GAP at #0!
        assert _post_json(f"{base}/api/send", {"sender": "alice", "text": "first"})[0] == 200
        assert _post_json(f"{base}/api/send", {"sender": "alice", "text": "second"})[0] == 200
        assert _post_json(f"{base}/api/relay/mutate", {"recipient": "bob", "action": "reverse"})[0] == 200
        code, del1 = _post_json(f"{base}/api/relay/mutate", {"recipient": "bob", "action": "deliver_first"})
        assert code == 200 and del1["outcome"]["slot_index"] == 1

        snap = json.loads(_get(f"{base}/api/state")[1])
        entries = snap["bob"]["inbox_views"][0]["entries"]
        assert entries[0]["kind"] == "GAP" and entries[0]["slot_index"] == 0
        assert entries[1]["kind"] == "MESSAGE" and entries[1]["plaintext"] == "second"

        # Deliver remaining packet -> GAP at #0 fills cleanly!
        assert _post_json(f"{base}/api/receive", {"recipient": "bob"})[0] == 200
        snap = json.loads(_get(f"{base}/api/state")[1])
        entries = snap["bob"]["inbox_views"][0]["entries"]
        assert [e["plaintext"] for e in entries] == ["first", "second"]

        # 5. Trigger slot lockout on slot #2 and critical REJECTED_AUTHENTICATED_FORMAT alarm on slot #3
        assert _post_json(
            f"{base}/api/attack/bad_tag",
            {"recipient": "bob", "epoch_hex": e1, "slot_index": 2, "count": 8},
        )[0] == 200
        assert _post_json(
            f"{base}/api/attack/bad_frame_fixture",
            {"recipient": "bob", "epoch_hex": e1, "slot_index": 3},
        )[0] == 200
        code, rx = _post_json(f"{base}/api/receive", {"recipient": "bob"})
        assert code == 200
        statuses = [o["status"] for o in rx["outcomes"]]
        assert "LOCKED" in statuses
        assert "REJECTED_AUTHENTICATED_FORMAT" in statuses

        snap = json.loads(_get(f"{base}/api/state")[1])
        assert snap["bob"]["status"]["critical_anomaly_count"] == 1

        # 6. Multi-epoch provisioning, switching, retiring, live trace events, and sandbox reset
        code, new_ep = _post_json(f"{base}/api/provision", {"slots": 4, "profile": "TEST"})
        assert code == 200
        e2 = new_ep["epoch_id_hex"]
        assert _post_json(f"{base}/api/epoch/use", {"who": "alice", "epoch_hex": e2})[0] == 200
        assert _post_json(f"{base}/api/epoch/retire", {"who": "alice", "epoch_hex": e1})[0] == 200

        snap_after = json.loads(_get(f"{base}/api/state")[1])
        kinds = {ev["kind"] for ev in snap_after["trace_events"]}
        assert {"SENDER_BURN", "SENDER_CONSTRUCT", "SENDER_SEAL", "RX_ACCEPT", "RETIRE_EPOCH"}.issubset(kinds)

        # Reset returns clean fresh 8-slot Epoch 1 with zero anomalies
        code, rst = _post_json(f"{base}/api/reset", {})
        assert code == 200 and rst["reset"] is True
        snap_reset = json.loads(_get(f"{base}/api/state")[1])
        assert snap_reset["bob"]["status"]["critical_anomaly_count"] == 0
        assert len(snap_reset["alice"]["status"]["epochs"]) == 1
    finally:
        srv.stop()
