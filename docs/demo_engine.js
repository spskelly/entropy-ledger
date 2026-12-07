/**
 * Entropy Ledger — Client-Side Browser Simulation Engine (TEST profile only)
 *
 * Implements real v1 1,072-byte wire framing, RFC 3629 UTF-8 shared validator,
 * exact OTP XOR, and bit-exact 128-bit binary Toeplitz MAC over GF(2)
 * (verified bit-for-bit against tests/fixtures/independent_vectors.json),
 * wrapped in an in-memory simulation of the v0.3-draft Endpoint state machine.
 *
 * NOTE: Runs in-memory in the browser for demonstration only. Real SQLite
 * durability, OS process locks, and filesystem fsync live in the Python core.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.EntropyLedgerDemo = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const MAGIC = [0x45, 0x4c, 0x30, 0x31]; // ASCII "EL01"
  const VERSION = 1;
  const HEADER_SIZE = 32;
  const FRAME_SIZE = 1024;
  const FRAME_HEADER_SIZE = 3;
  const MAX_PAYLOAD_LEN = 1021;
  const TAG_SIZE = 16;
  const AUTH_INPUT_SIZE = 1056; // 32 + 1024
  const PACKET_SIZE = 1072; // 32 + 1024 + 16
  const PAD_BYTES = 1024;
  const SEED_BYTES = 1072; // 8575 bits used, final LSB ignored
  const MASK_BYTES = 16;
  const SLOT_SECRET_BYTES = PAD_BYTES + SEED_BYTES + MASK_BYTES; // 2112
  const FRAME_TYPE_TEXT = 1;

  // 256-entry byte bit-reversal LUT
  const REV_BYTE = new Uint8Array(256);
  for (let b = 0; b < 256; b++) {
    let r = 0;
    for (let k = 0; k < 8; k++) r = (r << 1) | ((b >>> k) & 1);
    REV_BYTE[b] = r;
  }

  function randomBytes(n) {
    const out = new Uint8Array(n);
    if (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.getRandomValues) {
      // getRandomValues has a 65,536-byte per-call quota
      for (let off = 0; off < n; off += 65536) {
        globalThis.crypto.getRandomValues(out.subarray(off, Math.min(n, off + 65536)));
      }
      return out;
    }
    if (typeof require === 'function') {
      const nodeCrypto = require('crypto');
      const buf = nodeCrypto.randomBytes(n);
      out.set(buf);
      return out;
    }
    throw new Error('No CSPRNG available');
  }

  function toHex(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i++) {
      s += bytes[i].toString(16).padStart(2, '0');
    }
    return s;
  }

  function fromHex(hex) {
    if (typeof hex !== 'string' || hex.length % 2 !== 0) {
      throw new Error('Invalid hex string');
    }
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function bytesEqualConstTime(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= (a[i] ^ b[i]);
    return diff === 0;
  }

  function xorExact(a, b) {
    if (a.length !== b.length) throw new Error('xorExact length mismatch');
    const out = new Uint8Array(a.length);
    for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
    return out;
  }

  // ---- Wire Protocol v1 & Shared Plaintext Frame Parser ----

  const _utf8Encoder = new TextEncoder();
  const _utf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

  function parsePlaintextFrame(frame) {
    if (!(frame instanceof Uint8Array) || frame.length !== FRAME_SIZE) {
      throw new Error('Invalid plaintext frame length');
    }
    if (frame[0] !== FRAME_TYPE_TEXT) {
      throw new Error('Unsupported plaintext frame type: ' + frame[0]);
    }
    const L = (frame[1] << 8) | frame[2];
    if (L > MAX_PAYLOAD_LEN) {
      throw new Error('Payload length out of range: ' + L);
    }
    const end = FRAME_HEADER_SIZE + L;
    for (let i = end; i < FRAME_SIZE; i++) {
      if (frame[i] !== 0) throw new Error('Nonzero trailing padding in plaintext frame');
    }
    try {
      return _utf8Decoder.decode(frame.subarray(FRAME_HEADER_SIZE, end));
    } catch (_e) {
      throw new Error('Payload is not valid RFC 3629 UTF-8');
    }
  }

  function encodePlaintextFrame(text) {
    if (typeof text !== 'string') throw new Error('Plaintext must be a string');
    // Reject lone UTF-16 surrogates (RFC 3629)
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff) {
        if (i + 1 >= text.length) throw new Error('Lone high surrogate');
        const next = text.charCodeAt(i + 1);
        if (next < 0xdc00 || next > 0xdfff) throw new Error('Lone high surrogate');
        i++;
      } else if (code >= 0xdc00 && code <= 0xdfff) {
        throw new Error('Lone low surrogate');
      }
    }
    const payload = _utf8Encoder.encode(text);
    if (payload.length > MAX_PAYLOAD_LEN) {
      throw new Error('UTF-8 payload too long: ' + payload.length + ' > ' + MAX_PAYLOAD_LEN);
    }
    const frame = new Uint8Array(FRAME_SIZE);
    frame[0] = FRAME_TYPE_TEXT;
    frame[1] = (payload.length >>> 8) & 0xff;
    frame[2] = payload.length & 0xff;
    frame.set(payload, FRAME_HEADER_SIZE);
    // Shared-validator round-trip (SPECIFICATION.md Section 4)
    if (parsePlaintextFrame(frame) !== text) {
      throw new Error('Internal frame round-trip mismatch');
    }
    return frame;
  }

  function buildPacket(direction, epochId, slotIndex, ciphertext, tag) {
    if (direction !== 0 && direction !== 1) throw new Error('Invalid direction');
    if (epochId.length !== 16) throw new Error('epoch_id must be 16 bytes');
    if (ciphertext.length !== FRAME_SIZE) throw new Error('ciphertext must be 1024 bytes');
    if (tag.length !== TAG_SIZE) throw new Error('tag must be 16 bytes');

    const wire = new Uint8Array(PACKET_SIZE);
    wire[0] = MAGIC[0]; wire[1] = MAGIC[1]; wire[2] = MAGIC[2]; wire[3] = MAGIC[3];
    wire[4] = VERSION;
    wire[5] = direction;
    wire[6] = 0; wire[7] = 0;
    wire.set(epochId, 8);
    const dv = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
    dv.setBigUint64(24, BigInt(slotIndex), false);
    wire.set(ciphertext, 32);
    wire.set(tag, 1056);
    return wire;
  }

  function parsePacket(wire) {
    if (!(wire instanceof Uint8Array) || wire.length !== PACKET_SIZE) {
      throw new Error('Invalid packet length: ' + (wire ? wire.length : 0));
    }
    if (wire[0] !== MAGIC[0] || wire[1] !== MAGIC[1] || wire[2] !== MAGIC[2] || wire[3] !== MAGIC[3]) {
      throw new Error('Invalid packet magic');
    }
    if (wire[4] !== VERSION) throw new Error('Unsupported version: ' + wire[4]);
    const direction = wire[5];
    if (direction !== 0 && direction !== 1) throw new Error('Invalid direction: ' + direction);
    if (wire[6] !== 0 || wire[7] !== 0) throw new Error('Nonzero reserved bytes');

    const epochId = wire.slice(8, 24);
    const dv = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
    const slotBig = dv.getBigUint64(24, false);
    if (slotBig > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error('slot_index exceeds range');
    }
    return {
      direction,
      epochId,
      epochHex: toHex(epochId),
      slotIndex: Number(slotBig),
      authInput: wire.subarray(0, AUTH_INPUT_SIZE),
      ciphertext: wire.subarray(32, AUTH_INPUT_SIZE),
      tag: wire.subarray(AUTH_INPUT_SIZE, PACKET_SIZE),
      raw: wire
    };
  }

  // ---- Fast Exact GF(2) Binary Toeplitz MAC (n=8448, t=128) ----

  function parity32(x) {
    x ^= x >>> 16;
    x ^= x >>> 8;
    x ^= x >>> 4;
    return (0x6996 >>> (x & 0xf)) & 1;
  }

  function computeTagGeneric(seed, mask, authInput, nBits, tBits) {
    // Byte-level generic path for mid-size (e.g. n=24, t=16) and full v1 (n=8448, t=128)
    const nBytes = nBits / 8;
    const tBytes = tBits / 8;
    if (authInput.length !== nBytes) throw new Error('authInput length mismatch');
    if (mask.length !== tBytes) throw new Error('mask length mismatch');

    // Fast Uint32 word path when nBits is a multiple of 32 (true for v1 n=8448!)
    if (nBits % 32 === 0 && seed.length % 4 === 0) {
      const nWords = nBits / 32;
      const sWordsLen = seed.length / 4;
      const sWords = new Uint32Array(sWordsLen);
      for (let w = 0; w < sWordsLen; w++) {
        const o = w * 4;
        sWords[w] = ((seed[o] << 24) | (seed[o + 1] << 16) | (seed[o + 2] << 8) | seed[o + 3]) >>> 0;
      }
      // Full bit-reversal of authInput into nWords MSB-first Uint32 words
      const xRevBytes = new Uint8Array(nBytes);
      for (let i = 0; i < nBytes; i++) {
        xRevBytes[i] = REV_BYTE[authInput[nBytes - 1 - i]];
      }
      const xWords = new Uint32Array(nWords);
      for (let w = 0; w < nWords; w++) {
        const o = w * 4;
        xWords[w] = ((xRevBytes[o] << 24) | (xRevBytes[o + 1] << 16) | (xRevBytes[o + 2] << 8) | xRevBytes[o + 3]) >>> 0;
      }

      const tag = new Uint8Array(tBytes);
      for (let i = 0; i < tBits; i++) {
        const ws = i >>> 5;
        const bs = i & 31;
        let acc = 0;
        if (bs === 0) {
          for (let w = 0; w < nWords; w++) {
            acc ^= (sWords[w + ws] & xWords[w]);
          }
        } else {
          const rShift = 32 - bs;
          for (let w = 0; w < nWords; w++) {
            const sw = ((sWords[w + ws] << bs) | (sWords[w + ws + 1] >>> rShift)) >>> 0;
            acc ^= (sw & xWords[w]);
          }
        }
        const bit = parity32(acc >>> 0);
        if (bit) tag[i >>> 3] |= (1 << (7 - (i & 7)));
      }
      for (let i = 0; i < tBytes; i++) tag[i] ^= mask[i];
      return tag;
    }

    // Fallback direct bit-matrix for arbitrary non-32-aligned sizes (e.g. n=24, t=16)
    const getBit = (arr, idx) => (arr[idx >>> 3] >>> (7 - (idx & 7))) & 1;
    const tag = new Uint8Array(tBytes);
    for (let i = 0; i < tBits; i++) {
      let acc = 0;
      const base = nBits - 1 + i;
      for (let j = 0; j < nBits; j++) {
        acc ^= (getBit(seed, base - j) & getBit(authInput, j));
      }
      const outBit = acc ^ getBit(mask, i);
      if (outBit) tag[i >>> 3] |= (1 << (7 - (i & 7)));
    }
    return tag;
  }

  function computeTag(seed, mask, authInput) {
    return computeTagGeneric(seed, mask, authInput, 8448, 128);
  }

  function verifyTag(seed, mask, authInput, receivedTag) {
    if (!(receivedTag instanceof Uint8Array) || receivedTag.length !== TAG_SIZE) return false;
    const expected = computeTag(seed, mask, authInput);
    return bytesEqualConstTime(expected, receivedTag);
  }

  // ---- In-Memory Endpoint & Demo Sandbox (mirrors v0.3-draft state machine) ----

  class SimEndpoint {
    constructor(role, maxR, onEvent) {
      this.role = role; // "A" or "B"
      this.sendDir = role === 'A' ? 0 : 1;
      this.recvDir = role === 'A' ? 1 : 0;
      this.maxR = maxR;
      this.onEvent = onEvent || (() => {});
      this.defaultSendEpochHex = null;
      this.epochs = new Map(); // epochHex -> { epochId, slots, profile, status, secrets, nextSlot, txSlots, outbox, rxSlots, inbox }
      this.alerts = [];
    }

    _emit(kind, epochHex, direction, slotIndex, detail) {
      this.onEvent({
        kind,
        role: this.role,
        epoch_id_hex: epochHex || null,
        direction: direction !== undefined ? direction : null,
        slot_index: slotIndex !== undefined ? slotIndex : null,
        detail: detail || ''
      });
    }

    _readSlotSecrets(ep, direction, slotIndex) {
      const dirOff = direction * ep.slots * SLOT_SECRET_BYTES;
      const off = dirOff + slotIndex * SLOT_SECRET_BYTES;
      return {
        pad: ep.secrets.subarray(off, off + PAD_BYTES),
        seed: ep.secrets.subarray(off + PAD_BYTES, off + PAD_BYTES + SEED_BYTES),
        mask: ep.secrets.subarray(off + PAD_BYTES + SEED_BYTES, off + SLOT_SECRET_BYTES)
      };
    }

    importEpoch(epochId, role, slots, profile, secretsCopy, setDefault) {
      if (role !== this.role) {
        throw new Error('Role mismatch: package ' + role + ' != local role ' + this.role);
      }
      if (profile === 'RESEARCH') {
        throw new Error('RESEARCH profile is refused until a reviewed physical-entropy provisioning procedure is approved (D-15)');
      }
      const epochHex = toHex(epochId);
      if (this.epochs.has(epochHex)) {
        const cur = this.epochs.get(epochHex);
        throw new Error('Epoch ' + epochHex.slice(0, 12) + ' already ' + cur.status + '; re-import refused (D-17)');
      }
      this._emit('STAGE_EPOCH', epochHex, null, null, '');
      this.epochs.set(epochHex, {
        epochId: new Uint8Array(epochId),
        epochHex,
        role,
        slots,
        profile,
        status: 'ACTIVE',
        secrets: new Uint8Array(secretsCopy),
        nextSlot: 0,
        txSlots: new Map(), // slotIdx -> { state: 'BURNED'|'SEALED', wire: Uint8Array|null, localStatus }
        rxSlots: new Map(), // slotIdx -> { attemptCount, state }
        inbox: new Map() // slotIdx -> { plaintext, receivedAt }
      });
      if (setDefault || this.defaultSendEpochHex === null) {
        this.defaultSendEpochHex = epochHex;
      }
      this._emit('ACTIVATE_EPOCH', epochHex, null, null, 'slots=' + slots);
      return { epoch_id_hex: epochHex, slots, profile };
    }

    setSendEpoch(epochHex) {
      const ep = this.epochs.get(epochHex);
      if (!ep || ep.status !== 'ACTIVE') throw new Error('Designated send epoch must be locally ACTIVE');
      this.defaultSendEpochHex = epochHex;
    }

    retireEpoch(epochHex) {
      const ep = this.epochs.get(epochHex);
      if (!ep) throw new Error('Unknown epoch');
      if (ep.status === 'RETIRED') return;
      ep.status = 'RETIRED';
      ep.secrets = null; // Close vault: zero future secret reads (D-24)
      if (this.defaultSendEpochHex === epochHex) this.defaultSendEpochHex = null;
      this.alerts.unshift({ event_type: 'EPOCH_RETIRED', epoch_id_hex: epochHex, detail: 'irreversible tombstone' });
      this._emit('RETIRE_EPOCH', epochHex, null, null, '');
    }

    send(text, relay, peerName, epochHexOverride) {
      let frameBytes;
      try {
        frameBytes = encodePlaintextFrame(text);
      } catch (e) {
        return { status: 'INVALID_PLAINTEXT', detail: e.message };
      }
      const targetHex = epochHexOverride || this.defaultSendEpochHex;
      if (!targetHex) return { status: 'EPOCH_INACTIVE', detail: 'No active default send epoch' };
      const ep = this.epochs.get(targetHex);
      if (!ep || ep.status !== 'ACTIVE') return { status: 'EPOCH_INACTIVE', epoch_id_hex: targetHex, detail: 'Epoch inactive' };
      if (ep.nextSlot >= ep.slots) return { status: 'EXHAUSTED', epoch_id_hex: targetHex, detail: 'Send reserve exhausted' };

      // Tx 1: Burn BEFORE reading any secret byte
      const slotIndex = ep.nextSlot;
      ep.nextSlot += 1;
      ep.txSlots.set(slotIndex, { state: 'BURNED', wire: null, localStatus: 'QUEUED' });
      this._emit('SENDER_BURN', targetHex, this.sendDir, slotIndex, '');

      // One-shot construction
      const sec = this._readSlotSecrets(ep, this.sendDir, slotIndex);
      const ct = xorExact(frameBytes, sec.pad);
      const dummyWire = buildPacket(this.sendDir, ep.epochId, slotIndex, ct, new Uint8Array(16));
      const tag = computeTag(sec.seed, sec.mask, dummyWire.subarray(0, AUTH_INPUT_SIZE));
      const wire = buildPacket(this.sendDir, ep.epochId, slotIndex, ct, tag);
      this._emit('SENDER_CONSTRUCT', targetHex, this.sendDir, slotIndex, '');

      // Tx 2: Seal into outbox
      ep.txSlots.set(slotIndex, { state: 'SEALED', wire, localStatus: 'QUEUED' });
      this._emit('SENDER_SEAL', targetHex, this.sendDir, slotIndex, '');

      if (relay && peerName) {
        relay.submit(peerName, wire);
        ep.txSlots.get(slotIndex).localStatus = 'SUBMITTED';
        this._emit('SENDER_TRANSMIT', targetHex, this.sendDir, slotIndex, '');
        return { status: 'SEALED_AND_SUBMITTED', epoch_id_hex: targetHex, direction: this.sendDir, slot_index: slotIndex };
      }
      return { status: 'SEALED_QUEUED', epoch_id_hex: targetHex, direction: this.sendDir, slot_index: slotIndex };
    }

    retryOutbox(relay, peerName) {
      let count = 0;
      for (const ep of this.epochs.values()) {
        if (ep.status !== 'ACTIVE') continue;
        for (const [slotIdx, row] of ep.txSlots.entries()) {
          if (row.state === 'SEALED' && row.wire) {
            relay.submit(peerName, row.wire);
            row.localStatus = 'SUBMITTED';
            this._emit('SENDER_TRANSMIT', ep.epochHex, this.sendDir, slotIdx, 'retry');
            count++;
          }
        }
      }
      return count;
    }

    receivePacket(wireBytes) {
      let pkt;
      try {
        pkt = parsePacket(wireBytes);
      } catch (e) {
        return { status: 'REJECTED_STRUCTURAL', detail: e.message };
      }
      const ep = this.epochs.get(pkt.epochHex);
      if (!ep || ep.status !== 'ACTIVE') {
        return { status: 'REJECTED_INELIGIBLE', epoch_id_hex: pkt.epochHex, detail: ep ? 'EPOCH_' + ep.status : 'UNKNOWN_EPOCH' };
      }
      if (pkt.direction !== this.recvDir || pkt.slotIndex < 0 || pkt.slotIndex >= ep.slots) {
        return { status: 'REJECTED_INELIGIBLE', epoch_id_hex: pkt.epochHex, direction: pkt.direction, slot_index: pkt.slotIndex, detail: 'WRONG_DIR_OR_SLOT' };
      }

      let rx = ep.rxSlots.get(pkt.slotIndex);
      if (rx && rx.state !== 'OPEN') {
        return { status: 'REJECTED_INELIGIBLE', epoch_id_hex: pkt.epochHex, direction: pkt.direction, slot_index: pkt.slotIndex, detail: 'TERMINAL_' + rx.state };
      }
      if (!rx) {
        rx = { attemptCount: 0, state: 'OPEN' };
        ep.rxSlots.set(pkt.slotIndex, rx);
      }
      if (rx.attemptCount >= this.maxR) {
        rx.state = 'LOCKED';
        return { status: 'LOCKED', epoch_id_hex: pkt.epochHex, direction: pkt.direction, slot_index: pkt.slotIndex, attempt_count: rx.attemptCount };
      }

      // Durable attempt reservation BEFORE MAC check
      rx.attemptCount += 1;
      this._emit('RX_RESERVE', pkt.epochHex, pkt.direction, pkt.slotIndex, 'attempt=' + rx.attemptCount);

      const sec = this._readSlotSecrets(ep, pkt.direction, pkt.slotIndex);
      const ok = verifyTag(sec.seed, sec.mask, pkt.authInput, pkt.tag);
      this._emit('RX_MAC_CHECK', pkt.epochHex, pkt.direction, pkt.slotIndex, ok ? 'PASS' : 'FAIL');

      if (!ok) {
        if (rx.attemptCount >= this.maxR) {
          rx.state = 'LOCKED';
          this.alerts.unshift({ event_type: 'SLOT_LOCKED', epoch_id_hex: pkt.epochHex, slot_index: pkt.slotIndex, detail: 'attempts=' + rx.attemptCount });
          this._emit('RX_FAIL_OUTCOME', pkt.epochHex, pkt.direction, pkt.slotIndex, 'LOCKED');
          return { status: 'LOCKED', epoch_id_hex: pkt.epochHex, direction: pkt.direction, slot_index: pkt.slotIndex, attempt_count: rx.attemptCount };
        }
        this._emit('RX_FAIL_OUTCOME', pkt.epochHex, pkt.direction, pkt.slotIndex, 'OPEN');
        return { status: 'REJECTED_BAD_TAG', epoch_id_hex: pkt.epochHex, direction: pkt.direction, slot_index: pkt.slotIndex, attempt_count: rx.attemptCount };
      }

      // Valid MAC -> decrypt and run shared parser
      const frame = xorExact(pkt.ciphertext, sec.pad);
      let plaintext;
      try {
        plaintext = parsePlaintextFrame(frame);
      } catch (e) {
        rx.state = 'REJECTED_AUTHENTICATED_FORMAT';
        this.alerts.unshift({
          event_type: 'CRITICAL_REJECTED_AUTHENTICATED_FORMAT',
          epoch_id_hex: pkt.epochHex,
          slot_index: pkt.slotIndex,
          detail: 'CRITICAL ANOMALY: ' + e.message
        });
        this._emit('RX_REJECTED_AUTH_FORMAT', pkt.epochHex, pkt.direction, pkt.slotIndex, 'CRITICAL_ANOMALY');
        return {
          status: 'REJECTED_AUTHENTICATED_FORMAT',
          epoch_id_hex: pkt.epochHex,
          direction: pkt.direction,
          slot_index: pkt.slotIndex,
          attempt_count: rx.attemptCount,
          critical_anomaly: true,
          detail: e.message
        };
      }

      rx.state = 'ACCEPTED';
      ep.inbox.set(pkt.slotIndex, { plaintext, receivedAt: new Date().toISOString() });
      this._emit('RX_ACCEPT', pkt.epochHex, pkt.direction, pkt.slotIndex, '');
      return {
        status: 'ACCEPTED',
        epoch_id_hex: pkt.epochHex,
        direction: pkt.direction,
        slot_index: pkt.slotIndex,
        plaintext,
        attempt_count: rx.attemptCount
      };
    }

    receiveFromRelay(relay, myName) {
      // Unconditional dequeue BEFORE verifying any packet (N05)
      const blobs = relay.drain(myName);
      return blobs.map(b => this.receivePacket(b));
    }

    getStatus() {
      const epochs = [];
      let criticalCount = 0;
      for (const ep of this.epochs.values()) {
        let sealed = 0, abandoned = 0, accepted = 0, locked = 0, authFmtErr = 0;
        for (const row of ep.txSlots.values()) {
          if (row.state === 'SEALED') sealed++;
          else abandoned++;
        }
        for (const r of ep.rxSlots.values()) {
          if (r.state === 'ACCEPTED') accepted++;
          else if (r.state === 'LOCKED') locked++;
          else if (r.state === 'REJECTED_AUTHENTICATED_FORMAT') { authFmtErr++; criticalCount++; }
        }
        epochs.push({
          epoch_id_hex: ep.epochHex,
          role: ep.role,
          slots: ep.slots,
          profile: ep.profile,
          status: ep.status,
          send_dir: this.sendDir,
          recv_dir: this.recvDir,
          send_used: ep.nextSlot,
          send_remaining: Math.max(0, ep.slots - ep.nextSlot),
          tx_sealed: sealed,
          tx_burned_abandoned: abandoned,
          rx_accepted: accepted,
          rx_locked: locked,
          rx_rejected_auth_format: authFmtErr
        });
      }
      return {
        role: this.role,
        default_send_epoch_hex: this.defaultSendEpochHex,
        max_attempts_r: this.maxR,
        epochs,
        critical_anomaly_count: criticalCount,
        recent_alerts: this.alerts.slice(0, 25)
      };
    }

    getOutbox() {
      const out = [];
      for (const ep of this.epochs.values()) {
        const sorted = Array.from(ep.txSlots.entries()).sort((a, b) => a[0] - b[0]);
        for (const [slotIdx, row] of sorted) {
          if (row.state === 'SEALED') {
            out.push({
              epoch_id_hex: ep.epochHex,
              direction: this.sendDir,
              slot_index: slotIdx,
              local_status: row.localStatus,
              epoch_status: ep.status
            });
          }
        }
      }
      return out;
    }

    getInboxViews() {
      const views = [];
      for (const ep of this.epochs.values()) {
        let maxSeen = -1;
        for (const idx of ep.inbox.keys()) if (idx > maxSeen) maxSeen = idx;
        for (const [idx, r] of ep.rxSlots.entries()) {
          if (r.state !== 'OPEN' && idx > maxSeen) maxSeen = idx;
        }
        const entries = [];
        for (let idx = 0; idx <= maxSeen; idx++) {
          if (ep.inbox.has(idx)) {
            const m = ep.inbox.get(idx);
            entries.push({ kind: 'MESSAGE', epoch_id_hex: ep.epochHex, direction: this.recvDir, slot_index: idx, plaintext: m.plaintext });
          } else {
            const r = ep.rxSlots.get(idx);
            const state = r ? r.state : 'GAP';
            entries.push({
              kind: (state === 'OPEN' || state === 'GAP') ? 'GAP' : state,
              epoch_id_hex: ep.epochHex,
              direction: this.recvDir,
              slot_index: idx,
              attempt_count: r ? r.attemptCount : 0
            });
          }
        }
        views.push({ epoch_id_hex: ep.epochHex, recv_dir: this.recvDir, entries });
      }
      return views;
    }
  }

  class SimRelay {
    constructor() {
      this.queues = { alice: [], bob: [] };
    }
    submit(recipient, wire) {
      if (!this.queues[recipient]) this.queues[recipient] = [];
      this.queues[recipient].push(new Uint8Array(wire));
    }
    drain(recipient) {
      const items = this.queues[recipient] || [];
      this.queues[recipient] = [];
      return items;
    }
    peekAll(recipient) {
      return (this.queues[recipient] || []).slice();
    }
    replaceQueue(recipient, items) {
      this.queues[recipient] = items.slice();
    }
  }

  class BrowserDemoSession {
    constructor(initialSlots = 16, maxR = 8) {
      this.initialSlots = initialSlots;
      this.maxR = maxR;
      this.reset();
    }

    reset() {
      this.events = [];
      this.relay = new SimRelay();
      const onEv = (ev) => {
        this.events.push(ev);
        if (this.events.length > 120) this.events = this.events.slice(-120);
      };
      this.alice = new SimEndpoint('A', this.maxR, onEv);
      this.bob = new SimEndpoint('B', this.maxR, onEv);
      this.provisionNewEpoch(this.initialSlots, 'TEST', true);
      return { reset: true, slots: this.initialSlots };
    }

    _ep(who) {
      if (who === 'alice') return this.alice;
      if (who === 'bob') return this.bob;
      throw new Error('Unknown endpoint: ' + who);
    }

    _peer(who) {
      return who === 'alice' ? 'bob' : 'alice';
    }

    provisionNewEpoch(slots = 8, profile = 'TEST', setDefault = false) {
      if (String(profile).toUpperCase() === 'RESEARCH') {
        throw new Error('RESEARCH profile cannot be provisioned until a reviewed physical-entropy provisioning procedure exists (SPECIFICATION.md Section 2, D-15)');
      }
      if (!Number.isInteger(slots) || slots < 1) throw new Error('slots must be >= 1');
      const epochId = randomBytes(16);
      const secrets = randomBytes(2 * slots * SLOT_SECRET_BYTES);
      this.alice.importEpoch(epochId, 'A', slots, 'TEST', secrets, setDefault);
      this.bob.importEpoch(epochId, 'B', slots, 'TEST', secrets, setDefault);
      return { epoch_id_hex: toHex(epochId), slots, profile: 'TEST' };
    }

    send(sender, text, epochHex) {
      return this._ep(sender).send(text, this.relay, this._peer(sender), epochHex || null);
    }

    receiveAll(recipient) {
      return this._ep(recipient).receiveFromRelay(this.relay, recipient);
    }

    retry(sender) {
      return { retransmitted: this._ep(sender).retryOutbox(this.relay, this._peer(sender)) };
    }

    relayMutate(recipient, action) {
      const items = this.relay.peekAll(recipient);
      if (action === 'drop_first' && items.length) {
        this.relay.replaceQueue(recipient, items.slice(1));
      } else if (action === 'duplicate_first' && items.length) {
        this.relay.replaceQueue(recipient, [items[0]].concat(items));
      } else if (action === 'reverse' && items.length >= 2) {
        this.relay.replaceQueue(recipient, items.slice().reverse());
      } else if (action === 'deliver_first' && items.length) {
        const first = items[0];
        this.relay.replaceQueue(recipient, items.slice(1));
        return { action, outcome: this._ep(recipient).receivePacket(first) };
      }
      return { action, remaining: this.relay.peekAll(recipient).length };
    }

    injectBadTag(recipient, epochHex, slotIndex, count = 1) {
      const dir = recipient === 'bob' ? 0 : 1;
      const eid = fromHex(epochHex);
      const n = Math.max(1, Math.min(count, 32));
      for (let i = 0; i < n; i++) {
        const pkt = buildPacket(dir, eid, slotIndex, randomBytes(FRAME_SIZE), randomBytes(TAG_SIZE));
        this.relay.submit(recipient, pkt);
      }
      return { injected: n, recipient, slot_index: slotIndex };
    }

    injectBadFrameFixture(recipient, epochHex, slotIndex) {
      const epObj = this._ep(recipient);
      const ep = epObj.epochs.get(epochHex);
      if (!ep || ep.status !== 'ACTIVE') throw new Error('Target epoch is not ACTIVE');
      const dir = epObj.recvDir;
      const sec = epObj._readSlotSecrets(ep, dir, slotIndex);
      const badFrame = new Uint8Array(FRAME_SIZE);
      badFrame[0] = 99; // invalid frame type!
      const ct = xorExact(badFrame, sec.pad);
      const dummy = buildPacket(dir, ep.epochId, slotIndex, ct, new Uint8Array(16));
      const tag = computeTag(sec.seed, sec.mask, dummy.subarray(0, AUTH_INPUT_SIZE));
      const pkt = buildPacket(dir, ep.epochId, slotIndex, ct, tag);
      this.relay.submit(recipient, pkt);
      return { injected_fixture: 'VALID_MAC_BAD_FRAME', recipient, slot_index: slotIndex };
    }

    switchSendEpoch(who, epochHex) {
      this._ep(who).setSendEpoch(epochHex);
      return { endpoint: who, default_send_epoch_hex: epochHex };
    }

    retireEpoch(who, epochHex) {
      this._ep(who).retireEpoch(epochHex);
      return { endpoint: who, retired_epoch_hex: epochHex };
    }

    snapshot() {
      const queueSummary = (rec) => this.relay.peekAll(rec).map((blob, idx) => {
        const p = blob.length === PACKET_SIZE ? parsePacket(blob) : null;
        return {
          queue_index: idx,
          length: blob.length,
          epoch_prefix: p ? p.epochHex.slice(0, 12) : 'invalid',
          direction: p ? p.direction : null,
          slot_index: p ? p.slotIndex : null,
          wire_preview_hex: toHex(blob.subarray(0, 12)) + '…' + toHex(blob.subarray(blob.length - 6))
        };
      });
      return {
        profile_banner: {
          active_profile: 'TEST',
          research_enabled: false,
          warning: 'BROWSER SIMULATION — TEST PROFILE ONLY (SYNTHETIC KEYS, IN-MEMORY STATE). NOT FOR REAL SECRETS. RUN THE PYTHON CLI FOR REAL SQLITE DURABILITY.'
        },
        alice: {
          status: this.alice.getStatus(),
          outbox: this.alice.getOutbox(),
          inbox_views: this.alice.getInboxViews()
        },
        bob: {
          status: this.bob.getStatus(),
          outbox: this.bob.getOutbox(),
          inbox_views: this.bob.getInboxViews()
        },
        relay: {
          to_bob: queueSummary('bob'),
          to_alice: queueSummary('alice')
        },
        trace_events: this.events.slice(-100).reverse()
      };
    }
  }

  return {
    encodePlaintextFrame,
    parsePlaintextFrame,
    buildPacket,
    parsePacket,
    xorExact,
    computeTagGeneric,
    computeTag,
    verifyTag,
    toHex,
    fromHex,
    BrowserDemoSession
  };
});
