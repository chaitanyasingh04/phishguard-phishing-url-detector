"""Lexical feature extraction for URLs.

Everything here is computed from the URL *string only*. The URL is never
fetched, resolved or visited, so analysing a malicious link is safe and the
result is deterministic and fast.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "verify", "secure", "account", "update", "banking",
    "confirm", "password", "wallet", "support", "billing", "invoice",
    "unlock", "suspend", "authenticate", "recover", "validate",
)
BRANDS = (
    "paypal", "apple", "google", "microsoft", "amazon", "netflix", "facebook",
    "instagram", "whatsapp", "linkedin", "paytm", "phonepe", "sbi", "hdfc",
    "icici", "axis", "dhl", "fedex", "irctc", "aadhaar",
)
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at",
}
RISKY_TLDS = {
    "zip", "mov", "top", "xyz", "click", "work", "country", "gq", "tk", "ml",
    "cf", "ga", "icu", "cam", "rest", "support", "monster", "buzz", "live",
}
# Second-level labels that usually sit under a 2-letter country TLD (co.uk, com.au...)
_SLD = {"co", "com", "org", "net", "gov", "ac", "edu"}

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "query_length",
    "num_dots", "num_hyphens_host", "num_digits", "digit_ratio",
    "num_special_chars", "has_at_symbol", "has_ip_host", "subdomain_count",
    "is_https", "has_port", "path_depth", "num_params",
    "host_entropy", "url_entropy", "keyword_count", "brand_in_subdomain_or_path",
    "is_shortener", "risky_tld", "has_punycode", "double_slash_in_path",
    "num_percent_encoded", "longest_host_label",
]


@dataclass(frozen=True)
class ParsedURL:
    """A URL split into the parts we reason about."""
    raw: str
    scheme: str
    host: str
    registered_domain: str
    subdomain: str
    path: str
    query: str


def normalize(url: str) -> str:
    url = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def _registered_domain(host: str) -> tuple[str, str]:
    """Naive registered-domain split (no public-suffix list, by design: zero deps)."""
    labels = host.split(".")
    if len(labels) <= 2:
        return host, ""
    n = 3 if (len(labels[-1]) == 2 and labels[-2] in _SLD) else 2
    return ".".join(labels[-n:]), ".".join(labels[:-n])


def parse(url: str) -> ParsedURL:
    norm = normalize(url)
    try:
        p = urlparse(norm)
        host = (p.hostname or "").lower()
    except ValueError:  # e.g. malformed IPv6 brackets
        p, host = urlparse("http://invalid"), ""
    reg, sub = _registered_domain(host) if host else ("", "")
    return ParsedURL(norm, p.scheme.lower(), host, reg, sub, p.path, p.query)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def extract(url: str) -> dict[str, float]:
    """Return {feature_name: value} for one URL."""
    u = parse(url)
    full = u.raw
    lower = full.lower()
    host_labels = u.host.split(".") if u.host else [""]
    tld = host_labels[-1]
    sub_and_path = f"{u.subdomain}.{u.path}".lower()
    digits = sum(ch.isdigit() for ch in full)

    feats = {
        "url_length": len(full),
        "host_length": len(u.host),
        "path_length": len(u.path),
        "query_length": len(u.query),
        "num_dots": full.count("."),
        "num_hyphens_host": u.host.count("-"),
        "num_digits": digits,
        "digit_ratio": digits / max(len(full), 1),
        "num_special_chars": sum(full.count(c) for c in "?&=_~#$!*"),
        "has_at_symbol": int("@" in full),
        "has_ip_host": int(_is_ip(u.host)),
        "subdomain_count": len(u.subdomain.split(".")) if u.subdomain else 0,
        "is_https": int(u.scheme == "https"),
        "has_port": int(bool(re.search(r"://[^/]*:\d+", full))),
        "path_depth": len([s for s in u.path.split("/") if s]),
        "num_params": len([q for q in u.query.split("&") if q]),
        "host_entropy": _entropy(u.host),
        "url_entropy": _entropy(full),
        "keyword_count": sum(k in lower for k in SUSPICIOUS_KEYWORDS),
        "brand_in_subdomain_or_path": int(
            any(b in sub_and_path and b not in u.registered_domain for b in BRANDS)
        ),
        "is_shortener": int(u.host in SHORTENERS),
        "risky_tld": int(tld in RISKY_TLDS),
        "has_punycode": int("xn--" in u.host),
        "double_slash_in_path": int("//" in u.path),
        "num_percent_encoded": len(re.findall(r"%[0-9a-fA-F]{2}", full)),
        "longest_host_label": max(len(label) for label in host_labels),
    }
    return {k: float(feats[k]) for k in FEATURE_NAMES}


def to_vector(url: str) -> list[float]:
    f = extract(url)
    return [f[k] for k in FEATURE_NAMES]


def explain(url: str) -> list[dict[str, str]]:
    """Human-readable red flags. Rule-based, independent of the ML model, so a
    reviewer can see *why* a link looks suspicious."""
    f = extract(url)
    flags: list[tuple[str, str, str]] = []  # (severity, code, message)

    if f["has_ip_host"]:
        flags.append(("high", "ip_host", "Uses a raw IP address instead of a domain name"))
    if f["has_at_symbol"]:
        flags.append(("high", "at_symbol", "Contains '@', which can hide the real destination"))
    if f["has_punycode"]:
        flags.append(("high", "punycode", "Punycode host (possible look-alike characters)"))
    if f["brand_in_subdomain_or_path"]:
        flags.append(("high", "brand_spoof",
                      "A well-known brand name appears outside the registered domain"))
    if f["is_shortener"]:
        flags.append(("medium", "shortener", "Link shortener hides the final destination"))
    if f["risky_tld"]:
        flags.append(("medium", "risky_tld", "Top-level domain is frequently abused"))
    if f["keyword_count"] >= 2:
        flags.append(("medium", "keywords",
                      f"{int(f['keyword_count'])} credential-related keywords in the URL"))
    if f["subdomain_count"] >= 3:
        flags.append(("medium", "subdomains", "Unusually many subdomains"))
    if f["num_hyphens_host"] >= 3:
        flags.append(("medium", "hyphens", "Many hyphens in the hostname"))
    if f["url_length"] > 100:
        flags.append(("low", "long_url", "Very long URL"))
    if not f["is_https"]:
        flags.append(("low", "no_https", "Not served over HTTPS"))
    if f["has_port"]:
        flags.append(("low", "port", "Uses a non-standard port"))
    if f["double_slash_in_path"]:
        flags.append(("low", "double_slash", "Double slash inside the path (possible redirect trick)"))
    order = {"high": 0, "medium": 1, "low": 2}
    flags.sort(key=lambda x: order[x[0]])
    return [{"severity": s, "code": c, "message": m} for s, c, m in flags]
