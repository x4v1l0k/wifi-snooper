#!/usr/bin/env python3
"""
Minimal HTTP server to test test_capture.html.
Accepts GET (page) and POST (login and file uploads) so the sniffer can capture.
Run from the project folder and open http://<IP>:8080/test_capture.html from the client.
"""
import os
import http.server
import socketserver

PORT = 8080
HTML_FILE = os.path.join(os.path.dirname(__file__), "test_capture.html")


class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path in ("/", "/test_capture.html", "/test_capture.html/"):
            self.path = "/test_capture.html"
        return http.server.SimpleHTTPRequestHandler.do_GET(self)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if length:
            self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, format, *args):
        print(args[0])


if __name__ == "__main__":
    os.chdir(os.path.dirname(__file__))
    with socketserver.TCPServer(("", PORT), Handler) as httpd:
        print(f"Serving test_capture.html at http://0.0.0.0:{PORT}/test_capture.html")
        print("Accepts GET and POST (login and file uploads). Ctrl+C to exit.")
        httpd.serve_forever()
