#!/usr/bin/env python3
"""IOC extraction from Scapy packets."""

import re
import hashlib
from scapy.all import IP, IPv6, TCP, UDP, DNS, DNSQR, Raw

# Regex patterns
DOMAIN_RE = re.compile(
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}"
)
USER_AGENT_RE = re.compile(r"User-Agent:\s*(.+?)(?:\r\n|\r|\n)", re.IGNORECASE)
HOST_RE = re.compile(r"Host:\s*(.+?)(?:\r\n|\r|\n)", re.IGNORECASE)

# Private IP ranges (RFC 1918 + loopback + link-local)
PRIVATE_RANGES = [
    re.compile(r"^10\."),
    re.compile(r"^172\.(1[6-9]|2[0-9]|3[01])\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^127\."),
    re.compile(r"^169\.254\."),
    re.compile(r"^::1$"),
    re.compile(r"^fe80:"),
]


def is_private_ip(ip: str) -> bool:
    return any(p.match(ip) for p in PRIVATE_RANGES)


def extract_iocs(packets) -> dict:
    """Extract IOCs from a list of Scapy packets."""
    ips = set()
    domains = set()
    ja3_hashes = set()
    user_agents = set()
    file_hashes = set()

    for pkt in packets:
        # Collect external IPs
        if IP in pkt:
            for ip in (pkt[IP].src, pkt[IP].dst):
                if ip and not is_private_ip(ip):
                    ips.add(ip)

        # DNS query names
        if DNS in pkt and pkt[DNS].qd:
            try:
                qname = pkt[DNS].qd.qname.decode("utf-8", errors="replace").rstrip(".")
                if qname and not qname.endswith(".local") and len(qname) > 3:
                    domains.add(qname)
            except Exception:
                pass

        # HTTP headers (raw payload inspection)
        if Raw in pkt:
            try:
                payload = bytes(pkt[Raw]).decode("utf-8", errors="replace")

                # User-Agent
                for m in USER_AGENT_RE.finditer(payload):
                    ua = m.group(1).strip()
                    if ua:
                        user_agents.add(ua)

                # Host header → domain
                for m in HOST_RE.finditer(payload):
                    host = m.group(1).strip().split(":")[0]  # strip port
                    if host and DOMAIN_RE.match(host):
                        domains.add(host)

                # File hash: look for transferred content (basic heuristic)
                if len(payload) > 512 and ("HTTP/1" in payload or "HTTP/2" in payload):
                    body_start = payload.find("\r\n\r\n")
                    if body_start != -1:
                        body = bytes(pkt[Raw])[body_start + 4:]
                        if len(body) > 256:
                            file_hashes.add(hashlib.md5(body).hexdigest())

            except Exception:
                pass

    return {
        "ips": sorted(ips),
        "domains": sorted(domains),
        "ja3": sorted(ja3_hashes),
        "userAgents": sorted(user_agents),
        "hashes": sorted(file_hashes),
    }
