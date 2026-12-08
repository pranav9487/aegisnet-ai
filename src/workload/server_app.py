"""
src/workload/server_app.py
--------------------------
HTTP workload on port 8080 and a local DNS service on UDP port 53.
Runs inside the target-server container (172.28.0.20).
"""

import http.server
import logging
import os
import socketserver
import threading
from typing import Any

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [SERVER] %(message)s",
)
logger = logging.getLogger(__name__)

HOST = "0.0.0.0"
PORT = int(os.environ.get("SERVER_PORT", 8080))
DNS_PORT = 53
DNS_NAME = dns.name.from_text("internal.aegisnet.local.")
DNS_ADDRESS = "172.28.0.20"


def build_dns_response(payload: bytes) -> bytes | None:
    """Answer the fixed local A record and decline queries for other names."""
    try:
        query = dns.message.from_wire(payload)
    except dns.exception.DNSException:
        return None

    if query.flags & dns.flags.QR:
        return None

    response = dns.message.make_response(query)
    if query.opcode() != dns.opcode.QUERY:
        response.set_rcode(dns.rcode.NOTIMP)
    elif len(query.question) != 1:
        response.set_rcode(dns.rcode.FORMERR)
    else:
        question = query.question[0]
        if question.name != DNS_NAME or question.rdclass != dns.rdataclass.IN:
            response.set_rcode(dns.rcode.REFUSED)
        else:
            response.flags |= dns.flags.AA
            if question.rdtype == dns.rdatatype.A:
                response.answer.append(
                    dns.rrset.from_text(question.name, 60, "IN", "A", DNS_ADDRESS)
                )
    return response.to_wire()


class AegisDNSRequestHandler(socketserver.BaseRequestHandler):
    """Serve one DNS query over UDP."""

    def handle(self) -> None:
        payload, sock = self.request
        response = build_dns_response(payload)
        if response is not None:
            sock.sendto(response, self.client_address)


class AegisRequestHandler(http.server.BaseHTTPRequestHandler):
    """HTTP request handler that logs every connection and responds 200 OK."""

    def log_message(self, format: str, *args: Any) -> None:  # type: ignore[override]
        """Override to route logs through Python logging."""
        logger.info(
            "Connection from %s — %s",
            self.client_address[0],
            format % args,
        )

    def do_GET(self) -> None:
        """Handle GET requests — used by the client heartbeat."""
        body = b"AegisNet Target Server - OK\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        """Handle POST requests — used by the client workload."""
        content_length = int(self.headers.get("Content-Length", 0))
        body_in = self.rfile.read(content_length) if content_length > 0 else b""
        logger.info("POST body (%d bytes): %r", len(body_in), body_in[:80])
        response = b"ACK\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


def main() -> None:
    logger.info("AegisNet target-server starting on %s:%d", HOST, PORT)
    # Allow address reuse so the container can restart cleanly
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer((HOST, PORT), AegisRequestHandler) as httpd:
        with socketserver.UDPServer((HOST, DNS_PORT), AegisDNSRequestHandler) as dns_server:
            dns_thread = threading.Thread(target=dns_server.serve_forever, daemon=True)
            dns_thread.start()
            try:
                logger.info("Listening for HTTP on port %d and DNS on UDP port %d", PORT, DNS_PORT)
                httpd.serve_forever()
            finally:
                dns_server.shutdown()
                dns_thread.join()


if __name__ == "__main__":
    main()
