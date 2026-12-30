"""3-process Secure RPC demo: Client (main), KDC, Resource Server."""
import multiprocessing as mp
import secrets
import socket
import sys
import time

from kdc import serve as serve_kdc
from resource_server import serve as serve_resource
from secure_crypto import CLIENT_KDC_KEY, open_sealed, seal
from wire import HOST, KDC_PORT, SERVER_PORT, exchange


def wait_for_port(port, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((HOST, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"Server cong {port} khong khoi dong duoc")


def must_ok(answer):
    if not answer.get("ok"):
        raise RuntimeError(f"Yeu cau bi tu choi: {answer}")
    return answer


def client_demo():
    print("\n=== LECTURE 09 - SECURE RPC & KDC DEMO ===", flush=True)
    nonce_a = secrets.randbelow(90000) + 10000
    print(f"[CLIENT] Requesting session key for Bob from KDC (R_A={nonce_a})", flush=True)
    answer = must_ok(exchange(KDC_PORT, {
        "type": "GET_TICKET", "client": "Alice", "server": "Bob", "nonce_a": nonce_a
    }))
    response = open_sealed(answer["payload"], CLIENT_KDC_KEY)
    if response["nonce_a"] != nonce_a or response["server"] != "Bob":
        raise RuntimeError("KDC nonce invalid")
    session_key = bytes.fromhex(response["session_key"])
    session_id = response["session_id"]
    print("[CLIENT] KDC response decrypted; R_A matches; forwarding Ticket_Bob", flush=True)

    answer = must_ok(exchange(SERVER_PORT, {"type": "OPEN_TICKET", "ticket": response["ticket"]}))
    nonce_b = open_sealed(answer["challenge"], session_key)["nonce_b"]
    answer = must_ok(exchange(SERVER_PORT, {
        "type": "AUTH_RESPONSE", "session_id": session_id,
        "payload": seal({"nonce_b_response": nonce_b - 1}, session_key)
    }))
    print("[CLIENT] Server challenge completed; secure session established", flush=True)

    nonce_rpc = secrets.token_hex(12)
    rpc_packet = {
        "type": "RPC", "session_id": session_id,
        "payload": seal({
            "action": "WRITE", "key": "Balance", "value": 500, "nonce": nonce_rpc
        }, session_key)
    }
    print("[CLIENT] Sending encrypted WRITE('Balance',500) + HMAC + nonce", flush=True)
    result = must_ok(exchange(SERVER_PORT, rpc_packet))
    print("[CLIENT] WRITE response:", open_sealed(result["payload"], session_key), flush=True)

    print("[CLIENT] Re-sending the SAME encrypted RPC packet (replay simulation)", flush=True)
    replay_result = exchange(SERVER_PORT, rpc_packet)
    print("[CLIENT] Replay result:", replay_result, flush=True)
    if replay_result.get("error") != "REPLAY_DETECTED":
        raise RuntimeError("Expected REPLAY_DETECTED")

    read_packet = {"type": "RPC", "session_id": session_id, "payload": seal({
        "action": "READ", "key": "Balance", "nonce": secrets.token_hex(12)
    }, session_key)}
    read_answer = must_ok(exchange(SERVER_PORT, read_packet))
    value = open_sealed(read_answer["payload"], session_key)["balance"]
    print(f"[CLIENT] New READ (fresh nonce) -> Balance={value}", flush=True)
    if value != 500:
        raise RuntimeError("Expected Balance=500")
    print("[SYSTEM] Demo completed successfully", flush=True)


def main():
    mp.freeze_support()
    processes = [
        mp.Process(target=serve_kdc, name="KDC", daemon=True),
        mp.Process(target=serve_resource, name="SecureServer", daemon=True),
    ]
    try:
        for process in processes:
            process.start()
        for port in (KDC_PORT, SERVER_PORT):
            wait_for_port(port)
        client_demo()  # Main process = Client process.
    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
        for process in processes:
            process.join(timeout=2)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("[SYSTEM] Demo failed:", exc, flush=True)
        sys.exit(1)
