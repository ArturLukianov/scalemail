"""Stand-in for an OpenAI-compatible chat API (DeepSeek), for testing the
VPS kit locally without any model or key. Answers every chat completion
with a fixed verdict: "phishing" when the prompt mentions "verify your
account", otherwise "benign". Logs one line per request (never the
prompt) and the Authorization header's presence, so a test can check the
key was sent. Python standard library only.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", "replace")
        if not self.path.endswith("/chat/completions"):
            self.send_error(404)
            return
        phishing = "verify your account" in body.lower()
        answer = {
            "verdict": "phishing" if phishing else "benign",
            "confidence": 0.9 if phishing else 0.6,
            "reasons": (
                [{"category": "credential_request", "detail": "asks to verify an account"}]
                if phishing
                else []
            ),
        }
        out = {
            "id": "fake",
            "object": "chat.completion",
            "model": "fake",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": json.dumps(answer)},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
        }
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        auth = "key" if self.headers.get("Authorization", "").startswith("Bearer ") else "no-key"
        print(f"fake-llm: {answer['verdict']} {auth}", flush=True)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
