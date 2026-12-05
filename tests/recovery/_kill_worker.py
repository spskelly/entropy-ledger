"""Subprocess worker executing real hard kills (os._exit) at exact persistence boundaries."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from entropy_ledger.ledger import LedgerHooks
from entropy_ledger.protocol import Endpoint


def main() -> None:
    mode = sys.argv[1]
    ledger_dir = Path(sys.argv[2])
    install_id = Path(sys.argv[3])
    max_r = int(sys.argv[4])

    hooks = LedgerHooks()
    if mode == "kill_before_burn":
        hooks.on_before_burn_commit = lambda *_: os._exit(99)
    elif mode == "kill_after_burn":
        hooks.on_after_burn_commit = lambda *_: os._exit(99)
    elif mode == "kill_before_seal":
        hooks.on_before_seal_commit = lambda *_: os._exit(99)
    elif mode == "kill_after_seal":
        hooks.on_after_seal_commit = lambda *_: os._exit(99)
    elif mode == "kill_after_rx_reserve":
        hooks.on_after_rx_reserve_commit = lambda *_: os._exit(99)
    elif mode == "kill_after_rx_accept":
        hooks.on_after_rx_accept_commit = lambda *_: os._exit(99)

    ep = Endpoint(ledger_dir, install_id_path=install_id, max_attempts_r=max_r, hooks=hooks)
    if mode == "kill_after_construct":
        ep.on_after_construct = lambda *_: os._exit(99)

    if mode.startswith("kill_") and "rx" not in mode:
        ep.send(sys.argv[5])
    else:
        pkt_bytes = Path(sys.argv[5]).read_bytes()
        ep.receive_packet(pkt_bytes)
    ep.close()


if __name__ == "__main__":
    main()
