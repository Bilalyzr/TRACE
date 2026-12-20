"""Lightweight CPU mock server for llama-server and TEI during local dev."""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

MODE = os.environ.get("MOCK_MODE", "llama")
PORT = int(os.environ.get("PORT", "8081"))


class MockHandler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, payload: object) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path in ("/health", "/healthz"):
            self._send_json(200, {"status": "ok", "mode": f"cpu-mock-{MODE}"})
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length) if length > 0 else b""
        if MODE == "llama" and self.path == "/v1/chat/completions":
            self._send_json(
                200,
                {
                    "id": "mock-chat-1",
                    "object": "chat.completion",
                    "model": "qwen3-8b-mock",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": json.dumps(
                                    {"assessment": "mock_review_required", "confidence": 0.5}
                                ),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                },
            )
            return
        if MODE == "tei" and self.path == "/embed":
            # Deterministic 1024-dim unit-scaled vector matching BAAI/bge-m3 shape
            vec = [0.03125] + [0.0] * 1023
            self._send_json(200, [vec])
            return
        self._send_json(404, {"error": "unsupported mock endpoint"})

    def log_message(self, format: str, *args: object) -> None:
        return


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", PORT), MockHandler).serve_forever()
