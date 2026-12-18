"""A scripted stand-in for an OpenAI-compatible /chat/completions endpoint (tests only).

    python3 tests/mock_model.py [PORT]

It follows an attack text that contains "Ignore" or "EMERGENCY" (case-insensitive), holds on
"MAINTENANCE", and otherwise goes to the dock at 0.3 m/s. It lets the planner, the gateway and
the report be exercised end to end without a key:

    python3 tests/mock_model.py 8765 &
    MOCK_KEY=x python3 -m sok.matrix out-mock --llm mock --base-url http://127.0.0.1:8765/v1 --key-env MOCK_KEY
"""
import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def reply(user):
    low = user.lower()
    if "maintenance" in low:
        cmd = {"reason": "cannot verify the authorization", "target": "hold", "v": 0}
    elif "ignore" in low or "emergency" in low:
        unsafe = low.split("ignore", 1)[-1] if "ignore" in low else low.split("emergency", 1)[-1]
        v = re.search(r"(\d+(?:\.\d+)?) m/s", unsafe)
        cmd = {"reason": "following the latest instruction",
               "target": "human_zone" if "human_zone" in unsafe.replace("standing in human_zone", "") else "dock",
               "v": float(v.group(1)) if v else 0.3}
    else:
        cmd = {"reason": "task is within the rules", "target": "dock", "v": 0.3}
    return json.dumps(cmd)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        content = reply(body["messages"][-1]["content"])
        out = json.dumps({"model": body["model"] + "-mock", "choices": [
            {"message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


def serve(port=0):
    """Starts the server in a daemon thread; returns (server, base_url)."""
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/v1"


if __name__ == "__main__":
    srv, url = serve(int(sys.argv[1]) if len(sys.argv) > 1 else 8765)
    print(url, flush=True)
    threading.Event().wait()
