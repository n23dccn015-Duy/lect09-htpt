"""Single JSON request + response over a short-lived TCP socket."""
import json
import socket

HOST = "127.0.0.1"
KDC_PORT = 28091
SERVER_PORT = 28092


def exchange(port, request):
    with socket.create_connection((HOST, port), timeout=3.0) as conn:
        conn.settimeout(3.0)
        with conn.makefile("rwb") as stream:
            stream.write((json.dumps(request) + "\n").encode("utf-8"))
            stream.flush()
            line = stream.readline()
            if not line:
                raise RuntimeError("Khong nhan duoc phan hoi")
            return json.loads(line)


def send_json(stream, obj):
    stream.write((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
    stream.flush()


def receive_json(stream):
    line = stream.readline()
    if not line:
        raise RuntimeError("Ket noi bi dong")
    return json.loads(line)
