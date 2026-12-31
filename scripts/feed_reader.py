"""Disposable internal-only CF-01 enclave probe. No remote lookups."""

import asyncio
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from trace_worker_enclave.enricher import DomainEnricher


class Offline(DomainEnricher):
    async def query_dns(self, domain):
        return {}

    query_tls_and_ct = query_dns
    query_rdap_whois = query_dns


class Reader(BaseHTTPRequestHandler):
    def do_GET(self):
        if not os.statvfs("/var/lib/trace/connectors").f_flag & os.ST_RDONLY:
            self.send_error(500)
            return
        bundle = asyncio.run(Offline().enrich_domain("scam-range.test"))
        seen = any(item["source"] == "ti:mock_blacklist" for item in bundle.observations)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"observed": seen}).encode())


if __name__ == "__main__":
    HTTPServer(("feed-reader", 8097), Reader).serve_forever()
