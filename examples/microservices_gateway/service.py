#!/usr/bin/env python3
"""Tiny dependency-free microservice for the Minnow gateway demo.

Usage: service.py <service-name> <port> <version>

Serves JSON under /api/* so the Minnow front door can proxy to it.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

if len(sys.argv) != 4:
    sys.exit("usage: service.py <service-name> <port> <version>")

NAME = sys.argv[1]
PORT = int(sys.argv[2])
VERSION = sys.argv[3]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/health" or self.path.startswith("/api/"):
            payload = {
                "service": NAME,
                "version": VERSION,
                "canary": NAME == "canary",
                "path": self.path,
            }
            body = (json.dumps(payload) + "\n").encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"not found\n"
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s:%d] %s\n" % (NAME, PORT, fmt % args))


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    sys.stderr.write("%s service %s listening on 127.0.0.1:%d\n"
                     % (NAME, VERSION, PORT))
    sys.stderr.flush()
    server.serve_forever()
