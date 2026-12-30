"""Enclave Domain Enricher (M8: ENR-1 to ENR-7): RDAP/WHOIS, DNS, ASN/CDN, TLS/CT, TI."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import socket
import ssl
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any

import dns.resolver
import httpx
import redis.asyncio as aioredis
from cryptography import x509

from trace_connectors import discover_connectors, load_connectors_overrides
from trace_domain import IndicatorType

# Built-in offline CIDR -> (ASN, org, country) table (fallback when RouteViews/DB-IP files absent)
_OFFLINE_ASN_TABLE: tuple[tuple[ipaddress.IPv4Network, int, str, str], ...] = (
    (ipaddress.IPv4Network("104.16.0.0/12"), 13335, "Cloudflare, Inc.", "US"),
    (ipaddress.IPv4Network("172.64.0.0/13"), 13335, "Cloudflare, Inc.", "US"),
    (ipaddress.IPv4Network("1.1.1.0/24"), 13335, "Cloudflare, Inc.", "AU"),
    (ipaddress.IPv4Network("45.33.32.0/24"), 63949, "Akamai Connected Cloud", "US"),
    (ipaddress.IPv4Network("13.232.0.0/14"), 16509, "Amazon Web Services (Mumbai)", "IN"),
    (ipaddress.IPv4Network("49.32.0.0/12"), 55836, "Reliance Jio Infocomm", "IN"),
    (ipaddress.IPv4Network("106.192.0.0/10"), 24560, "Bharti Airtel Ltd.", "IN"),
    (ipaddress.IPv4Network("117.192.0.0/10"), 9829, "BSNL India", "IN"),
)

_CDN_SIGNATURES: dict[str, tuple[str, ...]] = {
    "cloudflare": ("cloudflare.net", "cloudflare.com", "cf-ray", "cloudflare"),
    "cloudfront": ("cloudfront.net", "x-amz-cf-id", "amazon web services"),
    "akamai": ("akamaiedge.net", "akamai.net", "akamaitechnologies", "akamai"),
    "fastly": ("fastly.net", "fastlylb.net", "x-served-by"),
    "azure_frontdoor": ("azurefd.net", "azureedge.net", "microsoft"),
}


class CircuitBreaker:
    """Per-source circuit breaker with failure threshold and cooldown."""

    def __init__(self, *, failure_threshold: int = 3, recovery_seconds: float = 60.0) -> None:
        self.failure_threshold = failure_threshold
        self.recovery_seconds = recovery_seconds
        self._failures: dict[str, int] = defaultdict(int)
        self._opened_at: dict[str, float] = {}

    def is_open(self, source: str) -> bool:
        opened = self._opened_at.get(source)
        if opened is None:
            return False
        if (time.monotonic() - opened) >= self.recovery_seconds:
            self._opened_at.pop(source, None)
            self._failures[source] = 0
            return False
        return True

    def record_success(self, source: str) -> None:
        self._failures[source] = 0
        self._opened_at.pop(source, None)

    def record_failure(self, source: str) -> None:
        self._failures[source] += 1
        if self._failures[source] >= self.failure_threshold:
            self._opened_at[source] = time.monotonic()


class SourceRateLimiter:
    """Sliding-window per-source rate limiter (ENR-7)."""

    def __init__(self, *, max_calls_per_minute: int = 20) -> None:
        self.max_calls_per_minute = max_calls_per_minute
        self._calls: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, source: str) -> bool:
        now = time.monotonic()
        dq = self._calls[source]
        while dq and (now - dq[0]) > 60.0:
            dq.popleft()
        if len(dq) >= self.max_calls_per_minute:
            return False
        dq.append(now)
        return True


def lookup_ip_asn_geo(ip_str: str) -> dict[str, Any]:
    """Offline IP -> ASN & Country GeoIP lookup (ENR-3)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return {"ip": ip_str, "asn": None, "org": "invalid", "country": "ZZ"}

    if ip_obj.is_private or ip_obj.is_loopback:
        return {"ip": ip_str, "asn": 0, "org": "Private / Enclave Lab", "country": "LOCAL"}

    if isinstance(ip_obj, ipaddress.IPv4Address):
        for net, asn, org, country in _OFFLINE_ASN_TABLE:
            if ip_obj in net:
                return {"ip": ip_str, "asn": asn, "org": org, "country": country}
    return {"ip": ip_str, "asn": None, "org": "unknown", "country": "ZZ"}


def detect_cdn_waf(
    *, cnames: list[str], asn_org: str = "", headers: dict[str, str] | None = None
) -> str | None:
    """Identify CDN/WAF providers from CNAME, ASN org, and HTTP headers (cdncheck)."""
    haystack = " ".join(
        [*cnames, asn_org, *(headers or {}).keys(), *(headers or {}).values()]
    ).lower()
    for provider, sigs in _CDN_SIGNATURES.items():
        if any(s in haystack for s in sigs):
            return provider
    return None


@dataclass(frozen=True)
class EnrichmentBundle:
    domain: str
    observations: tuple[dict[str, Any], ...]


class DomainEnricher:
    """Executes RDAP/WHOIS, DNS, ASN/GeoIP/CDN, TLS/CT, and TI enrichment in Enclave."""

    def __init__(
        self,
        *,
        valkey_url: str | None = None,
        cache_ttl_seconds: int = 3600,
    ) -> None:
        self.valkey_url = valkey_url or os.environ.get("TRACE_VALKEY_URL", "")
        self.cache_ttl_seconds = cache_ttl_seconds
        self.breaker = CircuitBreaker()
        self.limiter = SourceRateLimiter()

    async def _cache_get(self, key: str) -> dict[str, Any] | None:
        if not self.valkey_url:
            return None
        try:
            client = aioredis.from_url(self.valkey_url, decode_responses=True, socket_timeout=1.0)
            try:
                raw = await client.get(key)
                return dict(json.loads(raw)) if raw else None
            finally:
                await client.aclose()
        except Exception:
            return None

    async def _cache_set(self, key: str, value: dict[str, Any]) -> None:
        if not self.valkey_url:
            return
        with contextlib.suppress(Exception):
            client = aioredis.from_url(self.valkey_url, decode_responses=True, socket_timeout=1.0)
            try:
                await client.setex(key, self.cache_ttl_seconds, json.dumps(value))
            finally:
                await client.aclose()

    async def query_dns(self, domain: str) -> dict[str, Any]:
        """Resolve A, AAAA, CNAME, NS, MX, TXT, SOA via dnspython (ENR-2)."""
        cache_key = f"trace:enrich:dns:{domain}"
        cached = await self._cache_get(cache_key)
        if cached is not None:
            return cached

        resolver = dns.resolver.Resolver()
        resolver.lifetime = 3.0
        records: dict[str, list[str]] = {}
        for rtype in ("A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA"):
            try:
                ans = await asyncio.to_thread(resolver.resolve, domain, rtype)
                records[rtype] = [str(r) for r in ans]
            except Exception:
                records[rtype] = []

        asn_info = [lookup_ip_asn_geo(ip) for ip in records["A"]]
        cdn = detect_cdn_waf(
            cnames=records["CNAME"],
            asn_org=" ".join(str(a["org"]) for a in asn_info),
        )
        payload = {"records": records, "asn_geo": asn_info, "cdn_waf": cdn}
        await self._cache_set(cache_key, payload)
        return payload

    async def query_rdap_whois(self, domain: str) -> dict[str, Any]:
        """RDAP first (whoisit) with asyncwhois fallback (ENR-1)."""
        if self.breaker.is_open("rdap"):
            return {"skipped": "circuit_open"}
        cache_key = f"trace:enrich:rdap:{domain}"
        cached = await self._cache_get(cache_key)
        if cached is not None:
            return cached

        try:
            import whoisit

            if not whoisit.is_bootstrapped():
                await asyncio.to_thread(whoisit.bootstrap)
            res = await asyncio.to_thread(whoisit.domain, domain)
            out = {
                "source": "rdap",
                "registrar": res.get("registrar") or "",
                "registration_date": str(res.get("registration_date") or ""),
                "expiration_date": str(res.get("expiration_date") or ""),
                "status": [str(s) for s in (res.get("status") or [])],
                "abuse_contact": str(res.get("abuse_contact") or ""),
                "nameservers": res.get("nameservers") or [],
            }
            self.breaker.record_success("rdap")
            await self._cache_set(cache_key, out)
            return out
        except Exception as rdap_exc:
            self.breaker.record_failure("rdap")
            try:
                import asyncwhois

                parsed = await asyncio.to_thread(asyncwhois.whois_domain, domain)
                out = {
                    "source": "whois_fallback",
                    "registrar": str(parsed.parser_output.get("registrar") or ""),
                    "created": str(parsed.parser_output.get("created") or ""),
                    "expiration_date": str(parsed.parser_output.get("expires") or ""),
                    "rdap_error": str(rdap_exc),
                }
                await self._cache_set(cache_key, out)
                return out
            except Exception as whois_exc:
                return {"source": "rdap_whois_failed", "error": f"{rdap_exc}; {whois_exc}"}

    async def query_tls_and_ct(self, domain: str) -> dict[str, Any]:
        """Inspect live TLS certificate and rate-limited crt.sh CT history (ENR-4)."""
        tls_data: dict[str, Any] = {}
        try:
            ctx = ssl.create_default_context()
            with (
                socket.create_connection((domain, 443), timeout=3.0) as sock,
                ctx.wrap_socket(sock, server_hostname=domain) as ssock,
            ):
                der = ssock.getpeercert(binary_form=True)
                if der:
                    import hashlib

                    cert = x509.load_der_x509_certificate(der)
                    tls_data = {
                        "subject": cert.subject.rfc4514_string(),
                        "issuer": cert.issuer.rfc4514_string(),
                        "not_before": cert.not_valid_before_utc.isoformat(),
                        "not_after": cert.not_valid_after_utc.isoformat(),
                        "sha256": hashlib.sha256(der).hexdigest(),
                    }
        except Exception as exc:
            tls_data = {"tls_error": str(exc)}

        ct_entries: list[str] = []
        if not self.breaker.is_open("crtsh") and self.limiter.allow("crtsh"):
            try:
                gw = os.environ.get("TRACE_ENRICHMENT_GATEWAY") or None
                async with httpx.AsyncClient(timeout=4.0, proxy=gw) as client:
                    r = await client.get(f"https://crt.sh/?q={domain}&output=json")
                    if r.status_code == 200:
                        ct_entries = [
                            str(item.get("name_value", ""))
                            for item in r.json()[:20]
                            if isinstance(item, dict)
                        ]
                        self.breaker.record_success("crtsh")
            except Exception:
                self.breaker.record_failure("crtsh")

        return {"tls": tls_data, "ct_names": sorted(set(ct_entries))}

    async def enrich_domain(
        self, domain: str, *, enabled_connectors: dict[str, bool] | None = None
    ) -> EnrichmentBundle:
        """Run full enrichment and return append-only Observation payloads (ENR-6)."""
        dns_res, rdap_res, tls_res = await asyncio.gather(
            self.query_dns(domain),
            self.query_rdap_whois(domain),
            self.query_tls_and_ct(domain),
        )
        observations: list[dict[str, Any]] = [
            {"source": "dns_asn_cdn", "observation_type": "dns", "payload": dns_res},
            {"source": "rdap_whois", "observation_type": "rdap", "payload": rdap_res},
            {"source": "tls_ct", "observation_type": "tls", "payload": tls_res},
        ]

        overrides = (
            enabled_connectors if enabled_connectors is not None else load_connectors_overrides()
        )
        connectors = discover_connectors()
        for name, conn in sorted(connectors.items()):
            if not conn.is_enabled(overrides):
                continue
            obs = await conn.lookup(IndicatorType.DOMAIN, domain)
            obs_type = "domain_intel" if name == "mock_domain_intel" else "threat_intel"
            observations.append(
                {
                    "source": f"ti:{name}",
                    "observation_type": obs_type,
                    "payload": obs.model_dump(mode="json"),
                }
            )
        return EnrichmentBundle(domain=domain, observations=tuple(observations))


class GuardedEnricher(DomainEnricher):
    """Production enrichment uses restricted DNS + RDAP/TLS/enabled connectors, or gateway."""

    async def enrich_domain(
        self, domain: str, *, enabled_connectors: dict[str, bool] | None = None
    ) -> EnrichmentBundle:
        if os.getenv("TRACE_SYNTHETIC_RANGE") == "1" and domain == "scam-range.test":
            # Reserved lab host: never send fixture lookups to public intelligence services.
            return EnrichmentBundle(
                domain=domain,
                observations=(
                    {
                        "source": "synthetic_range",
                        "observation_type": "dns",
                        "payload": {"records": {"A": ["192.0.2.7"]}},
                    },
                ),
            )
        dns_data = await self.query_dns(domain)
        observations: list[dict[str, Any]] = [
            {"source": "dns_asn_cdn", "observation_type": "dns", "payload": dns_data}
        ]
        endpoint = os.getenv("TRACE_ENRICHMENT_GATEWAY")
        if endpoint:
            from urllib.parse import urlsplit

            parsed = urlsplit(endpoint)
            if (
                parsed.scheme != "https"
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError("Invalid enrichment gateway")
            async with httpx.AsyncClient(
                proxy="http://mitmproxy-guard:8888",
                trust_env=False,
                follow_redirects=False,
                timeout=10,
            ) as client:
                response = await client.get(endpoint, params={"domain": domain})
                response.raise_for_status()
                data = response.json()
                if data.get("domain") != domain:
                    raise ValueError("Mismatched enrichment response")
                for item in data["observations"]:
                    if item.get("observation_type") not in (
                        "rdap",
                        "tls",
                        "domain_intel",
                        "threat_intel",
                    ) or not isinstance(item.get("payload"), dict):
                        raise ValueError("Invalid enrichment observation")
                    observations.append(
                        {
                            "source": "approved_gateway",
                            "observation_type": item["observation_type"],
                            "payload": item["payload"],
                        }
                    )
        else:
            rdap_res, tls_res = await asyncio.gather(
                self.query_rdap_whois(domain),
                self.query_tls_and_ct(domain),
            )
            observations.extend(
                [
                    {"source": "rdap_whois", "observation_type": "rdap", "payload": rdap_res},
                    {"source": "tls_ct", "observation_type": "tls", "payload": tls_res},
                ]
            )
            overrides = (
                enabled_connectors
                if enabled_connectors is not None
                else load_connectors_overrides()
            )
            connectors = discover_connectors()
            for name, conn in sorted(connectors.items()):
                if not conn.is_enabled(overrides):
                    continue
                obs = await conn.lookup(IndicatorType.DOMAIN, domain)
                obs_type = "domain_intel" if name == "mock_domain_intel" else "threat_intel"
                observations.append(
                    {
                        "source": f"ti:{name}",
                        "observation_type": obs_type,
                        "payload": obs.model_dump(mode="json"),
                    }
                )
        return EnrichmentBundle(domain=domain, observations=tuple(observations))
