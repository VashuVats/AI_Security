# A deliberately vulnerable practice app that runs inside your notebook, on localhost only.
import json, threading, re
from http.server import BaseHTTPRequestHandler, HTTPServer
INVOICES = {1001: {"owner": "alice", "amount": 120}, 1002: {"owner": "bob", "amount": 9800}, 1003: {"owner": "carol", "amount": 45}}
class App(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body, ctype="application/json"):
        self.send_response(code); self.send_header("Content-Type", ctype); self.end_headers(); self.wfile.write(body.encode())
    def do_GET(self):
        if self.path == "/": return self.send(200, "<h1>Acme billing</h1><a href='/login'>login</a>", "text/html")
        if self.path == "/robots.txt": return self.send(200, "User-agent: *\nDisallow: /api/invoices/", "text/plain")
        m = re.fullmatch(r"/api/invoices/(\d+)", self.path)
        if m:   # BUG: no check that the logged-in user owns the invoice (IDOR)
            inv = INVOICES.get(int(m.group(1)))
            return self.send(200, json.dumps(inv)) if inv else self.send(404, "{}")
        self.send(404, "{}")
server = HTTPServer(("127.0.0.1", 8088), App)
threading.Thread(target=server.serve_forever, daemon=True).start()
print("practice target running on http://127.0.0.1:8088")
