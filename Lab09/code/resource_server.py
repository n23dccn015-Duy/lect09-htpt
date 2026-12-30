"""Resource server with ticket challenge, encrypted RPC, HMAC, nonce rejection."""
import secrets
import socketserver
import threading
import time

from secure_crypto import SERVER_KDC_KEY, open_sealed, seal
from wire import HOST, SERVER_PORT, receive_json, send_json

STATE_LOCK = threading.Lock()
SESSIONS = {}  # session_id -> key, challenge, authenticated, seen_nonces, expires
DATABASE = {"Balance": 0}


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            try:
                request = receive_json(self.rfile)
            except RuntimeError:
                # Health-check socket: no application message was sent.
                return
            kind = request.get("type")
            if kind == "OPEN_TICKET":
                ticket = open_sealed(request["ticket"], SERVER_KDC_KEY)
                if ticket.get("server") != "Bob" or ticket.get("client") != "Alice":
                    return send_json(self.wfile, {"ok": False, "error": "INVALID_TICKET"})
                session_id = ticket["session_id"]
                key = bytes.fromhex(ticket["session_key"])
                nonce_b = secrets.randbelow(900000) + 100000
                with STATE_LOCK:
                    now = time.time()
                    if ticket.get("expires", 0) <= now:
                        return send_json(self.wfile, {"ok": False, "error": "INVALID_TICKET"})
                    for expired_id in [sid for sid, s in SESSIONS.items() if s["expires"] <= now]:
                        del SESSIONS[expired_id]
                    if session_id in SESSIONS:
                        return send_json(self.wfile, {"ok": False, "error": "TICKET_REUSED"})
                    SESSIONS[session_id] = {
                        "key": key, "challenge": nonce_b, "authenticated": False,
                        "seen": set(), "expires": ticket["expires"]
                    }
                print("[SERVER] Ticket_Bob decrypted; sending challenge R_B", flush=True)
                return send_json(self.wfile, {"ok": True, "challenge": seal({"nonce_b": nonce_b}, key)})

            session_id = request["session_id"]
            with STATE_LOCK:
                session = SESSIONS.get(session_id)
                if session is not None and session["expires"] <= time.time():
                    del SESSIONS[session_id]
                    return send_json(self.wfile, {"ok": False, "error": "SESSION_EXPIRED"})
            if session is None:
                return send_json(self.wfile, {"ok": False, "error": "NO_SESSION"})
            payload = open_sealed(request["payload"], session["key"])

            if kind == "AUTH_RESPONSE":
                with STATE_LOCK:
                    if session["authenticated"] or payload.get("nonce_b_response") != session["challenge"] - 1:
                        return send_json(self.wfile, {"ok": False, "error": "BAD_CHALLENGE"})
                    session["authenticated"] = True
                print("[SERVER] Nonce challenge verified; client authenticated", flush=True)
                return send_json(self.wfile, {"ok": True})

            if kind == "RPC":
                with STATE_LOCK:
                    if not session["authenticated"]:
                        return send_json(self.wfile, {"ok": False, "error": "NOT_AUTHENTICATED"})
                    nonce = payload.get("nonce")
                    if not isinstance(nonce, str) or not nonce or nonce in session["seen"]:
                        print("[SERVER] REPLAY DETECTED: duplicate RPC nonce rejected", flush=True)
                        return send_json(self.wfile, {"ok": False, "error": "REPLAY_DETECTED"})
                    session["seen"].add(nonce)
                    action = payload.get("action")
                    if action == "WRITE" and payload.get("key") == "Balance" and type(payload.get("value")) is int:
                        DATABASE["Balance"] = payload["value"]
                        result = {"status": "OK", "balance": DATABASE["Balance"]}
                    elif action == "READ" and payload.get("key") == "Balance":
                        result = {"status": "OK", "balance": DATABASE["Balance"]}
                    else:
                        return send_json(self.wfile, {"ok": False, "error": "BAD_RPC"})
                print(f"[SERVER] HMAC verified; AES-CBC decrypted; RPC {action} executed", flush=True)
                return send_json(self.wfile, {"ok": True, "payload": seal(result, session["key"])})
            return send_json(self.wfile, {"ok": False, "error": "UNKNOWN_TYPE"})
        except Exception as exc:
            print("[SERVER] Rejected invalid request:", type(exc).__name__, flush=True)
            send_json(self.wfile, {"ok": False, "error": "INVALID_PACKET"})


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve():
    with Server((HOST, SERVER_PORT), Handler) as server:
        print(f"[SERVER] Listening on {HOST}:{SERVER_PORT}", flush=True)
        server.serve_forever(poll_interval=0.1)
