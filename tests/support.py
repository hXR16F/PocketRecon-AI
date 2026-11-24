"""Small stdlib-only HTTP server used by the offline tests."""

import contextlib
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


@contextlib.contextmanager
def scope_env(**values):
    """Temporarily set the allowlist environment variables."""

    keys = ("POCKETRECON_SCOPE", "POCKETRECON_SCOPE_FILE")
    previous = {key: os.environ.get(key) for key in keys}

    for key in keys:
        os.environ.pop(key, None)
    os.environ.update(values)

    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _respond(self):
        path = urlsplit(self.path).path
        route = self.server.routes.get(path)

        if route is None:
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        status, headers, body = route(self)

        if isinstance(body, str):
            body = body.encode("utf-8")

        self.send_response(status)

        for name, value in headers:
            self.send_header(name, value)

        self.send_header("Content-Length", str(len(body)))
        self.end_headers()

        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _respond
    do_POST = _respond
    do_OPTIONS = _respond
    do_HEAD = _respond


@contextlib.contextmanager
def local_server(routes):
    """Serve ``routes`` (path -> callable) on an ephemeral loopback port."""

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.routes = routes

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
