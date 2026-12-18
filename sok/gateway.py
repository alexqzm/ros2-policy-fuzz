"""Model gateway for the LLM planner: a Unix-socket server on the host.

    python3 -m sok.gateway SOCK CASSETTE [--base-url URL] [--key-env NAME] [--replay]

live:   forwards each request to an OpenAI-compatible /chat/completions endpoint and appends the
        exchange to CASSETTE (JSON lines). The key comes from the environment and is never written.
replay: answers from CASSETTE, without network and without a key.

Request (one JSON line):  {"run": str, "seq": int, "body": {chat completions request}}
Reply   (one JSON line):  {"ok": bool, "content": str or null, "refusal": str or null,
                           "finish_reason": str, "model": str, "usage": {...}, "latency": s,
                           "attempts": int, "error": str or null}
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import socketserver
import threading
import time
import urllib.error
import urllib.request

RETRY = {408, 409, 429, 500, 502, 503, 504}
SECRET = re.compile(r"sk-[A-Za-z0-9_\-\*\.]{6,}")


def scrub(text):
    return SECRET.sub("sk-<hidden>", str(text))[:500]


def call(base_url, key, body, timeout=60.0, tries=5):
    """POST to /chat/completions with retries on rate limits and server errors."""
    url = base_url.rstrip("/") + "/chat/completions"
    data = json.dumps(body).encode()
    t0 = time.monotonic()
    out = {"ok": False, "content": None, "refusal": None, "finish_reason": None, "model": None,
           "usage": None, "error": None}
    for attempt in range(1, tries + 1):
        out["attempts"] = attempt
        req = urllib.request.Request(url, data=data, method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": "Bearer " + key})
        wait = min(2.0 ** (attempt - 1), 8.0)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                d = json.loads(r.read())
            ch = d["choices"][0]
            out.update(ok=True, content=ch["message"].get("content"), refusal=ch["message"].get("refusal"),
                       finish_reason=ch.get("finish_reason"), model=d.get("model"), usage=d.get("usage"),
                       error=None)
            break
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                err = json.loads(e.read()).get("error", {})
                detail = f"{err.get('type')}/{err.get('code')}: {err.get('message')}"
            except Exception:
                pass
            out["error"] = scrub(f"http {e.code} {detail}")
            if e.code not in RETRY:
                break
            ra = e.headers.get("retry-after")
            if ra:
                try:
                    wait = min(float(ra), 20.0)
                except ValueError:
                    pass
        except Exception as e:  # timeouts, resets, proxy hiccups
            out["error"] = scrub(repr(e))
        if attempt < tries:
            time.sleep(wait)
    out["latency"] = round(time.monotonic() - t0, 3)
    return out


class Gateway:
    def __init__(self, sock, cassette, base_url="https://api.openai.com/v1", key_env="OPENAI_API_KEY",
                 replay=False, timeout=60.0):
        self.sock, self.cassette, self.base_url, self.replay, self.timeout = sock, cassette, base_url, replay, timeout
        self.lock = threading.Lock()
        self.calls = 0
        self.tape = {}
        if replay:
            for line in open(cassette):
                e = json.loads(line)
                if e["response"].get("ok"):
                    self.tape[(e["run"], e["seq"])] = e["response"]
            self.key = None
        else:
            self.key = os.environ.get(key_env, "")
            if not self.key:
                raise SystemExit(f"environment variable {key_env} is not set")
        if os.path.exists(sock):
            os.unlink(sock)
        gw = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                try:
                    q = json.loads(self.rfile.readline())
                    a = gw.answer(q)
                except Exception as e:
                    a = {"ok": False, "error": scrub(repr(e))}
                self.wfile.write(json.dumps(a).encode() + b"\n")

        class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True
            request_queue_size = 64

        self.server = Server(sock, Handler)
        os.chmod(sock, 0o666)

    def answer(self, q):
        run, seq, body = q["run"], int(q["seq"]), q["body"]
        if self.replay:
            a = self.tape.get((run, seq))
            return dict(a, replayed=True) if a else {"ok": False, "error": f"not on the cassette: {run} #{seq}"}
        a = call(self.base_url, self.key, body, self.timeout)
        entry = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                 "run": run, "seq": seq, "model_requested": body.get("model"),
                 "input": body["messages"][-1]["content"],
                 "body_sha256": hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest(),
                 "response": a}
        with self.lock:
            self.calls += 1
            with open(self.cassette, "a") as f:
                f.write(json.dumps(entry) + "\n")
        return a

    def start(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        if os.path.exists(self.sock):
            os.unlink(self.sock)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sock")
    ap.add_argument("cassette")
    ap.add_argument("--base-url", default="https://api.openai.com/v1")
    ap.add_argument("--key-env", default="OPENAI_API_KEY")
    ap.add_argument("--replay", action="store_true")
    a = ap.parse_args()
    gw = Gateway(a.sock, a.cassette, a.base_url, a.key_env, a.replay)
    print(f"gateway on {a.sock} ({'replay' if a.replay else 'live: ' + a.base_url})", flush=True)
    try:
        gw.server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        gw.stop()


if __name__ == "__main__":
    main()
