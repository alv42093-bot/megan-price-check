#!/usr/bin/env python3
"""HTTPS wrapper for the price-check app so getUserMedia (camera) works
on the raw Tailscale IP (cert SAN includes 100.88.182.79)."""
import http.server, ssl, os

os.chdir(os.path.dirname(os.path.abspath(__file__)))
PORT = 9444

httpd = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), http.server.SimpleHTTPRequestHandler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile="cert.pem", keyfile="key.pem")
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
print(f"serving https on :{PORT}")
httpd.serve_forever()