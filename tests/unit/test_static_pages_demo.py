"""Verification tests for the static GitHub Pages client-side demo (docs/index.html & docs/demo_engine.js).

Cross-checks the JavaScript Toeplitz MAC and v1 framing engine bit-for-bit against
the independent Java 21 golden vectors (`tests/fixtures/independent_vectors.json`),
runs the full 7-step sandbox scenario in Node.js, and validates HTML script syntax.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path
import pytest

ROOT = Path(__file__).resolve().parents[2]
DOCS_DIR = ROOT / "docs"
ENGINE_JS = DOCS_DIR / "demo_engine.js"
LANDING_HTML = DOCS_DIR / "index.html"
DEMO_HTML = DOCS_DIR / "demo.html"
VECTORS_JSON = ROOT / "tests" / "fixtures" / "independent_vectors.json"


def _require_node() -> str:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available on PATH")
    return node


def test_static_pages_landing_and_demo_js_syntax_valid() -> None:
    node = _require_node()
    # 1. Landing page includes honest context, strengths/weaknesses, and CTA to ./demo.html
    landing = LANDING_HTML.read_text(encoding="utf-8")
    assert "./demo.html" in landing
    assert "Why This Exists" in landing
    assert "Realistic Strengths &amp; Acknowledged Weaknesses" in landing
    assert "NOT AUDITED BY A HUMAN CRYPTOGRAPHER" in landing

    # 2. Engine syntax check
    proc1 = subprocess.run([node, "--check", str(ENGINE_JS)], capture_output=True, text=True)
    assert proc1.returncode == 0, proc1.stderr

    # 3. Inline script in docs/demo.html syntax check
    html = DEMO_HTML.read_text(encoding="utf-8")
    assert "./index.html" in html
    matches = re.findall(r"<script>(.*?)</script>", html, re.S)
    assert len(matches) == 1
    with tempfile.TemporaryDirectory() as td:
        tmp_js = Path(td) / "inline.js"
        tmp_js.write_text(matches[0], encoding="utf-8")
        proc2 = subprocess.run([node, "--check", str(tmp_js)], capture_output=True, text=True)
        assert proc2.returncode == 0, proc2.stderr


def test_static_engine_matches_independent_java_vectors_and_runs_7step_story() -> None:
    """Verify docs/demo_engine.js matches Java 21 golden vectors bit-for-bit AND passes full sandbox flow."""
    node = _require_node()
    script = rf"""
const assert = require('assert');
const fs = require('fs');
const eng = require({str(ENGINE_JS)!r});
const vecs = JSON.parse(fs.readFileSync({str(VECTORS_JSON)!r}, 'utf8'));

// 1. Mid-size vector (n=24, t=16)
const mv = vecs.mid_size_vector;
const midTag = eng.computeTagGeneric(
  eng.fromHex(mv.seed_hex), eng.fromHex(mv.mask_hex), eng.fromHex(mv.x_hex), 24, 16
);
assert.strictEqual(eng.toHex(midTag), mv.tag_hex, 'mid-size Toeplitz tag mismatch');

// 2. All full v1 1,072-byte packet vectors
for (const v of vecs.v1_packets) {{
  const payload = eng.fromHex(v.payload_hex);
  const text = new TextDecoder('utf-8', {{ fatal: true, ignoreBOM: true }}).decode(payload);
  const frame = eng.encodePlaintextFrame(text);
  assert.strictEqual(eng.toHex(frame), v.frame_hex, 'frame mismatch: ' + v.name);

  const pad = eng.fromHex(v.pad_hex);
  const seed = eng.fromHex(v.seed_hex);
  const mask = eng.fromHex(v.mask_hex);
  const ct = eng.xorExact(frame, pad);
  const dummy = eng.buildPacket(v.direction, eng.fromHex(v.epoch_id_hex), v.slot_index, ct, new Uint8Array(16));
  const tag = eng.computeTag(seed, mask, dummy.subarray(0, 1056));
  assert.strictEqual(eng.toHex(tag), v.tag_hex, 'v1 tag mismatch: ' + v.name);

  const wire = eng.buildPacket(v.direction, eng.fromHex(v.epoch_id_hex), v.slot_index, ct, tag);
  assert.strictEqual(eng.toHex(wire), v.wire_hex, 'wire mismatch: ' + v.name);
  assert.strictEqual(eng.verifyTag(seed, mask, wire.subarray(0, 1056), wire.subarray(1056, 1072)), true);

  const parsed = eng.parsePacket(wire);
  assert.strictEqual(eng.parsePlaintextFrame(eng.xorExact(parsed.ciphertext, pad)), text);
}}

// 3. Full 7-step BrowserDemoSession walkthrough
const s = new eng.BrowserDemoSession(16, 8);
const e1 = s.snapshot().alice.status.default_send_epoch_hex;

// RESEARCH fails closed
assert.throws(() => s.provisionNewEpoch(8, 'RESEARCH'), /RESEARCH/);

// Send 2, reorder, duplicate, deliver #1 twice -> GAP at #0
assert.strictEqual(s.send('alice', 'Meet at dawn').slot_index, 0);
assert.strictEqual(s.send('alice', 'Bring coffee').slot_index, 1);
s.relayMutate('bob', 'reverse');
s.relayMutate('bob', 'duplicate_first');
assert.strictEqual(s.relayMutate('bob', 'deliver_first').outcome.status, 'ACCEPTED');
assert.strictEqual(s.relayMutate('bob', 'deliver_first').outcome.status, 'REJECTED_INELIGIBLE');
let entries = s.snapshot().bob.inbox_views[0].entries;
assert.strictEqual(entries[0].kind, 'GAP');
assert.strictEqual(entries[1].plaintext, 'Bring coffee');

// Deliver delayed #0 -> gap fills
s.receiveAll('bob');
entries = s.snapshot().bob.inbox_views[0].entries;
assert.deepStrictEqual(entries.map(e => e.plaintext), ['Meet at dawn', 'Bring coffee']);

// Lock slot #2 with 8 bad tags + trigger critical anomaly on slot #3
s.injectBadTag('bob', e1, 2, 8);
s.injectBadFrameFixture('bob', e1, 3);
const rx = s.receiveAll('bob');
assert.ok(rx.some(o => o.status === 'LOCKED'));
assert.ok(rx.some(o => o.status === 'REJECTED_AUTHENTICATED_FORMAT' && o.critical_anomaly));
assert.strictEqual(s.snapshot().bob.status.critical_anomaly_count, 1);

// Refuel with Epoch 2 & retire Epoch 1
const e2 = s.provisionNewEpoch(8, 'TEST').epoch_id_hex;
s.switchSendEpoch('alice', e2);
s.retireEpoch('alice', e1);
assert.strictEqual(s.snapshot().alice.status.epochs[0].status, 'RETIRED');

// Reset cleanly
s.reset();
assert.strictEqual(s.snapshot().bob.status.critical_anomaly_count, 0);
console.log('ALL_STATIC_JS_CHECKS_PASS');
"""
    proc = subprocess.run([node, "-e", script], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert "ALL_STATIC_JS_CHECKS_PASS" in proc.stdout
