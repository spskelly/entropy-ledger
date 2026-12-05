"""Minimal CLI wrapper over the Endpoint facade (SPECIFICATION.md Section 10)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from entropy_ledger.protocol import Endpoint
from entropy_ledger.provisioning import PROFILE_TEST, ROLE_A, ROLE_B, provision_test_pair
from entropy_ledger.relay import HttpRelayClient


def _normalize_role(val: str) -> str:
    low = val.strip().lower()
    if low in ("a", "alice"):
        return ROLE_A
    if low in ("b", "bob"):
        return ROLE_B
    raise argparse.ArgumentTypeError(f"Invalid role {val!r}; use alice/A or bob/B")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="el", description="Entropy Ledger research POC CLI")
    p.add_argument("--ledger", type=Path, default=Path("./private/ledger"), help="Ledger directory")
    p.add_argument("--relay", type=str, default=None, help="HTTP relay base URL")
    p.add_argument("--peer", type=str, default=None, help="Peer queue name on relay")
    p.add_argument("--me", type=str, default=None, help="Local queue name on relay")

    sub = p.add_subparsers(dest="cmd", required=True)

    p_prov = sub.add_parser("provision", help="Provision matched TEST-profile vaults")
    p_prov.add_argument("--profile", default=PROFILE_TEST)
    p_prov.add_argument("--slots", type=int, required=True)
    p_prov.add_argument("--output", type=Path, required=True)

    p_init = sub.add_parser("init", help="Initialize endpoint with immutable local role and package")
    p_init.add_argument("--role", type=_normalize_role, required=True)
    p_init.add_argument("--package", type=Path, required=True)

    p_ep = sub.add_parser("epoch", help="Manage epochs")
    ep_sub = p_ep.add_subparsers(dest="epoch_cmd", required=True)
    p_ep_imp = ep_sub.add_parser("import", help="Import an additional epoch package")
    p_ep_imp.add_argument("--package", type=Path, required=True)
    p_ep_imp.add_argument("--use", action="store_true", help="Set as default send epoch")
    p_ep_use = ep_sub.add_parser("use", help="Select designated default send epoch")
    p_ep_use.add_argument("--epoch", type=str, required=True, help="Epoch ID hex")
    p_ep_ret = ep_sub.add_parser("retire", help="Irreversibly retire an epoch locally")
    p_ep_ret.add_argument("--epoch", type=str, required=True, help="Epoch ID hex")

    p_send = sub.add_parser("send", help="Send a text message")
    p_send.add_argument("--text", type=str, required=True)
    p_send.add_argument("--epoch", type=str, default=None, help="Optional epoch ID hex override")

    sub.add_parser("receive", help="Drain relay unconditionally and verify received packets")
    sub.add_parser("retry", help="Retransmit committed outbox packets for ACTIVE epochs")
    sub.add_parser("status", help="Show endpoint status, fuel gauge, and alerts")
    sub.add_parser("inbox", help="Show inbox in per-(epoch, direction) slot order")

    p_demo = sub.add_parser("demo", help="Launch local interactive TEST-profile web demo")
    p_demo.add_argument("--host", default="127.0.0.1")
    p_demo.add_argument("--port", type=int, default=8765)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.cmd == "provision":
        pair = provision_test_pair(args.output, slots=args.slots, profile=args.profile)
        print(
            json.dumps(
                {
                    "epoch_id_hex": pair.epoch_id.hex(),
                    "slots": pair.slots,
                    "profile": pair.profile,
                    "alice_package": str(pair.alice_path),
                    "bob_package": str(pair.bob_path),
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "demo":
        from entropy_ledger.web_demo import run_demo_server

        run_demo_server(host=args.host, port=args.port)
        return 0

    if args.cmd == "init":
        with Endpoint(args.ledger, local_role=args.role) as ep:
            info = ep.import_epoch(args.package, set_as_default_send=True)
            print(json.dumps({"initialized_role": ep.role, "epoch": info}, indent=2))
        return 0

    with Endpoint(args.ledger) as ep:
        if args.cmd == "epoch":
            if args.epoch_cmd == "import":
                info = ep.import_epoch(args.package, set_as_default_send=args.use)
                print(json.dumps(info, indent=2))
            elif args.epoch_cmd == "use":
                ep.set_send_epoch(bytes.fromhex(args.epoch))
                print(json.dumps({"default_send_epoch_hex": args.epoch}))
            elif args.epoch_cmd == "retire":
                ep.retire_epoch(bytes.fromhex(args.epoch))
                print(json.dumps({"retired_epoch_hex": args.epoch}))
            return 0

        if args.cmd == "send":
            transport = HttpRelayClient(args.relay) if args.relay else None
            eid = bytes.fromhex(args.epoch) if args.epoch else None
            res = ep.send(args.text, epoch_id=eid, transport=transport, recipient=args.peer)
            print(json.dumps(res.to_dict(), indent=2))
            return 0

        if args.cmd == "receive":
            if not args.relay or not args.me:
                print("receive requires --relay and --me", file=sys.stderr)
                return 2
            outcomes = ep.receive_from_relay(HttpRelayClient(args.relay), args.me)
            # Never log plaintext by default in CLI summary (Section 10)
            summary = [
                {k: v for k, v in o.to_dict().items() if k != "plaintext"} for o in outcomes
            ]
            print(json.dumps(summary, indent=2))
            return 0

        if args.cmd == "retry":
            if not args.relay or not args.peer:
                print("retry requires --relay and --peer", file=sys.stderr)
                return 2
            count = ep.retry_outbox(HttpRelayClient(args.relay), args.peer)
            print(json.dumps({"retransmitted": count}))
            return 0

        if args.cmd == "status":
            print(json.dumps(ep.get_status(), indent=2))
            return 0

        if args.cmd == "inbox":
            print(json.dumps(ep.get_inbox(), indent=2))
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
