"""Opaque fixed-length relay transport with unconditional dequeue (Section 8, AM-35)."""

from __future__ import annotations

import base64
import json
import threading
import urllib.request
from collections import deque
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Protocol

from entropy_ledger.framing import PACKET_SIZE


class TransportError(RuntimeError):
    """Raised on relay submission or fetch failure."""


class RelayTransport(Protocol):
    def submit(self, recipient: str, packet: bytes) -> str: ...
    def drain(self, recipient: str) -> list[bytes]: ...


@dataclass(frozen=True, slots=True)
class RelayRequestLog:
    action: str  # "SUBMIT" or "DRAIN"
    recipient: str
    packet_count: int


class InMemoryRelay:
    """In-process opaque relay with bounded queues per endpoint.

    `drain()` unconditionally pops all queued packets before the receiver inspects
    or verifies any packet, ensuring zero processing-dependent relay behavior (N05).
    """

    def __init__(self, max_queue_size: int = 10_000) -> None:
        self._max_queue_size = max_queue_size
        self._queues: dict[str, deque[bytes]] = {}
        self._receipt_seq = 0
        self._lock = threading.Lock()
        self._request_log: list[RelayRequestLog] = []

    def submit(self, recipient: str, packet: bytes) -> str:
        if not isinstance(packet, (bytes, bytearray)) or len(packet) != PACKET_SIZE:
            raise TransportError(f"Relay accepts exact {PACKET_SIZE}-byte opaque packets only")
        with self._lock:
            q = self._queues.setdefault(recipient, deque(maxlen=self._max_queue_size))
            q.append(bytes(packet))
            self._receipt_seq += 1
            self._request_log.append(RelayRequestLog("SUBMIT", recipient, 1))
            return f"mem-{self._receipt_seq}"

    def inject_raw(self, recipient: str, raw_blob: bytes) -> None:
        """Test helper: inject arbitrary-length bytes into a queue to simulate hostile transport."""
        with self._lock:
            q = self._queues.setdefault(recipient, deque(maxlen=self._max_queue_size))
            q.append(bytes(raw_blob))

    def drain(self, recipient: str) -> list[bytes]:
        """Unconditionally pop and return all queued blobs for recipient."""
        with self._lock:
            q = self._queues.get(recipient)
            if not q:
                self._request_log.append(RelayRequestLog("DRAIN", recipient, 0))
                return []
            items = list(q)
            q.clear()
            self._request_log.append(RelayRequestLog("DRAIN", recipient, len(items)))
            return items

    def peek_count(self, recipient: str) -> int:
        with self._lock:
            return len(self._queues.get(recipient, ()))

    def peek_all(self, recipient: str) -> list[bytes]:
        with self._lock:
            return list(self._queues.get(recipient, ()))

    def replace_queue(self, recipient: str, items: list[bytes]) -> None:
        with self._lock:
            self._queues[recipient] = deque(items, maxlen=self._max_queue_size)

    @property
    def request_log(self) -> list[RelayRequestLog]:
        with self._lock:
            return list(self._request_log)


class HttpRelayServer:
    """Standard-library HTTP relay serving opaque 1,072-byte bounded queues."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0, max_queue_size: int = 10_000) -> None:
        self._relay = InMemoryRelay(max_queue_size=max_queue_size)
        relay = self._relay

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, payload: dict[str, object]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                parts = [p for p in self.path.strip("/").split("/") if p]
                if len(parts) == 3 and parts[0] == "v1" and parts[1] == "queues":
                    recipient = parts[2]
                    length = int(self.headers.get("Content-Length", "0"))
                    body = self.rfile.read(length)
                    if len(body) != PACKET_SIZE:
                        self._send_json(400, {"error": f"expected {PACKET_SIZE} bytes"})
                        return
                    receipt = relay.submit(recipient, body)
                    self._send_json(200, {"receipt_id": receipt})
                    return

                if len(parts) == 4 and parts[0] == "v1" and parts[1] == "queues" and parts[3] == "drain":
                    recipient = parts[2]
                    packets = relay.drain(recipient)
                    encoded = [base64.b64encode(p).decode("ascii") for p in packets]
                    self._send_json(200, {"packets_b64": encoded})
                    return

                self._send_json(404, {"error": "not found"})

        self._httpd = ThreadingHTTPServer((host, port), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}"

    @property
    def inner_relay(self) -> InMemoryRelay:
        return self._relay

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)


class HttpRelayClient:
    """Standard-library HTTP client with strictly unconditional drain-before-verify (N05)."""

    def __init__(self, base_url: str, timeout: float = 5.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout

    def submit(self, recipient: str, packet: bytes) -> str:
        if len(packet) != PACKET_SIZE:
            raise TransportError(f"Packet must be exact {PACKET_SIZE} bytes")
        req = urllib.request.Request(
            f"{self._base_url}/v1/queues/{recipient}",
            data=packet,
            method="POST",
            headers={"Content-Type": "application/octet-stream"},
        )
        with urllib.request.urlopen(req, timeout=self._timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return str(data["receipt_id"])

    def drain(self, recipient: str) -> list[bytes]:
        req = urllib.request.Request(
            f"{self._base_url}/v1/queues/{recipient}/drain",
            data=b"",
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self._timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return [base64.b64decode(item) for item in data["packets_b64"]]
