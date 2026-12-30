"""KDC server: Needham-Schroeder ticket generation."""
import os
import secrets
import socketserver
import time

from secure_crypto import CLIENT_KDC_KEY, SERVER_KDC_KEY, seal
from wire import HOST, KDC_PORT, receive_json, send_json


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            try:
                request = receive_json(self.rfile)
            except RuntimeError:
                # Health-check socket: no application message was sent.
                return
            if request.get("type") != "GET_TICKET" or request.get("client") != "Alice" or request.get("server") != "Bob":
                return send_json(self.wfile, {"ok": False, "error": "BAD_REQUEST"})
            nonce_a = request["nonce_a"]
            session_key = os.urandom(32)
            session_id = secrets.token_hex(8)
            ticket = seal({
                "client": "Alice", "server": "Bob", "session_id": session_id,
                "session_key": session_key.hex(), "expires": time.time() + 120,
            }, SERVER_KDC_KEY)
            # KDC -> Alice: secret session key and opaque server ticket.
            response = seal({
                "nonce_a": nonce_a, "server": "Bob", "session_key": session_key.hex(),
                "session_id": session_id, "ticket": ticket,
            }, CLIENT_KDC_KEY)
            print("[KDC] Ticket_Bob generated; session key K_AB created", flush=True)
            send_json(self.wfile, {"ok": True, "payload": response})
        except Exception as exc:
            print("[KDC] Error:", type(exc).__name__, flush=True)
            send_json(self.wfile, {"ok": False, "error": "KDC_ERROR"})


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve():
    with Server((HOST, KDC_PORT), Handler) as server:
        print(f"[KDC] Listening on {HOST}:{KDC_PORT}", flush=True)
        server.serve_forever(poll_interval=0.1)
