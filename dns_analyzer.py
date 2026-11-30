"""
DNS Resolution & IP Analysis Module for Phishing URL Detection
==============================================================
Provides synchronous DNS resolution, IP range validation, CDN detection,
and threat scoring for URL analyzers.
"""

import socket
import ipaddress
import urllib.parse
from typing import Optional, Tuple, Dict, Any, List

# Define private and loopback networks to check against
PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
]

# Invalid / special reserved networks
INVALID_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("255.255.255.255/32"),
]

# Well-known CDN IPv4 prefixes for variance awareness
CDN_NETWORKS = {
    "Cloudflare": [
        ipaddress.ip_network("173.245.48.0/20"),
        ipaddress.ip_network("103.21.244.0/22"),
        ipaddress.ip_network("103.22.200.0/22"),
        ipaddress.ip_network("103.31.4.0/22"),
        ipaddress.ip_network("141.101.64.0/18"),
        ipaddress.ip_network("108.162.192.0/18"),
        ipaddress.ip_network("190.93.240.0/20"),
        ipaddress.ip_network("188.114.96.0/20"),
        ipaddress.ip_network("197.234.240.0/22"),
        ipaddress.ip_network("198.41.128.0/17"),
        ipaddress.ip_network("162.158.0.0/15"),
        ipaddress.ip_network("104.16.0.0/13"),
        ipaddress.ip_network("104.24.0.0/14"),
        ipaddress.ip_network("172.64.0.0/13"),
        ipaddress.ip_network("131.0.72.0/22"),
    ],
    "Akamai": [
        ipaddress.ip_network("23.0.0.0/12"),
        ipaddress.ip_network("104.64.0.0/10"),
    ],
    "Fastly": [
        ipaddress.ip_network("151.101.0.0/16"),
        ipaddress.ip_network("199.232.0.0/16"),
    ],
    "CloudFront (AWS)": [
        ipaddress.ip_network("13.32.0.0/15"),
        ipaddress.ip_network("13.35.0.0/16"),
        ipaddress.ip_network("18.64.0.0/14"),
        ipaddress.ip_network("52.84.0.0/15"),
        ipaddress.ip_network("54.192.0.0/16"),
    ]
}


def extract_hostname(url_or_domain: str) -> str:
    """Extract clean hostname from a given URL or raw domain string."""
    url = url_or_domain.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urllib.parse.urlsplit(url)
    hostname = parsed.hostname or url_or_domain.strip()
    return hostname.lower()


def resolve_domain_ip(hostname: str) -> Optional[str]:
    """
    Resolve the given hostname to its first IPv4 A-record address.

    Constraints & Behavior:
    - Synchronous execution (no asyncio)
    - 5-second graceful timeout
    - Catches socket.gaierror and socket.timeout
    - Returns None if the domain does not resolve (NXDOMAIN) or times out
    """
    if not hostname:
        return None

    # Save previous default timeout to prevent side effects
    prev_timeout = socket.getdefaulttimeout()
    try:
        # Enforce 5-second resolution timeout
        socket.setdefaulttimeout(5.0)

        # getaddrinfo resolves A records (AF_INET) for IPv4
        addr_info = socket.getaddrinfo(
            hostname,
            None,
            family=socket.AF_INET,
            type=socket.SOCK_STREAM
        )

        if not addr_info:
            return None

        # Return the first resolved IPv4 address string (sockaddr[0])
        first_ip = addr_info[0][4][0]
        return first_ip

    except (socket.gaierror, socket.timeout):
        # socket.gaierror: NXDOMAIN, nodename nor servname provided, or temporary DNS failure
        # socket.timeout: DNS resolution exceeded 5 seconds
        return None
    except Exception:
        # Catch any unexpected OS-level resolution errors safely
        return None
    finally:
        # Restore previous socket timeout
        socket.setdefaulttimeout(prev_timeout)


def detect_cdn(ip_str: str) -> Optional[str]:
    """Determine if a resolved IP belongs to a major CDN network."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        for cdn_name, cidrs in CDN_NETWORKS.items():
            if any(ip_obj in cidr for cidr in cidrs):
                return cdn_name
    except ValueError:
        pass
    return None


def inspect_ip_security(ip: Optional[str]) -> Tuple[List[str], int, Optional[str]]:
    """
    Run detection checks on the resolved IP address.

    Returns:
    - flags: List of triggered alert strings
    - score_delta: Phishing score increment (+10 for NXDOMAIN, +5 for private IP)
    - cdn_note: Optional informational note if behind a CDN
    """
    flags: List[str] = []
    score_delta: int = 0
    cdn_note: Optional[str] = None

    # Check 1: NXDOMAIN (None)
    if ip is None:
        flags.append("Domain does not resolve (NXDOMAIN)")
        score_delta += 10
        return flags, score_delta, cdn_note

    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        flags.append("Invalid IP")
        return flags, score_delta, cdn_note

    # Check 2: Invalid IP (0.0.0.0/8 or 255.255.255.255)
    if any(ip_obj in net for net in INVALID_NETWORKS):
        flags.append("Invalid IP")

    # Check 3: Private or Loopback IP (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8)
    if any(ip_obj in net for net in PRIVATE_NETWORKS):
        flags.append("Resolves to private/loopback IP")
        score_delta += 5

    # Check 4: CDN Detection
    cdn_provider = detect_cdn(ip)
    if cdn_provider:
        cdn_note = f"Domain is behind a CDN ({cdn_provider}), IP may vary by location"

    return flags, score_delta, cdn_note


def analyze_url_dns(url: str, base_score: int = 0) -> Dict[str, Any]:
    """
    Full pipeline: Extracts hostname, performs synchronous DNS resolution,
    applies IP security checks, and computes the updated phishing score.
    """
    hostname = extract_hostname(url)
    resolved_ip = resolve_domain_ip(hostname)
    flags, score_delta, cdn_note = inspect_ip_security(resolved_ip)

    final_score = base_score + score_delta

    return {
        "url": url,
        "hostname": hostname,
        "resolved_ip": resolved_ip if resolved_ip is not None else "NXDOMAIN / None",
        "flags": flags,
        "phishing_score": final_score,
        "score_delta": score_delta,
        "cdn_note": cdn_note or "Direct / Unidentified Provider",
        "is_suspicious": final_score >= 10
    }


if __name__ == "__main__":
    test_urls = [
        "https://google.com",
        "http://this-domain-definitely-does-not-exist-12345.org",
        "http://127.0.0.1/login",
        "http://192.168.1.1/admin",
        "https://cloudflare.com"
    ]

    print("Running DNS Resolution & Phishing Analysis Test Suite...")
    print("-" * 80)
    for u in test_urls:
        res = analyze_url_dns(u, base_score=0)
        print(f"URL:          {res['url']}")
        print(f"Hostname:     {res['hostname']}")
        print(f"Resolved IP:  {res['resolved_ip']}")
        print(f"Flags:        {', '.join(res['flags']) if res['flags'] else 'None'}")
        print(f"Phishing Pts: +{res['score_delta']} (Total: {res['phishing_score']})")
        if res['cdn_note']:
            print(f"CDN Note:     {res['cdn_note']}")
        print("-" * 80)
