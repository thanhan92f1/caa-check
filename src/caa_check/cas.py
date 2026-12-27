"""Built-in list of CAA identifiers used by public CAs, and typo detection.

The list is a convenience, compiled from the CAs' own documentation. It is
not authoritative and may be stale: CAs add identifiers after acquisitions
and rebrands. Always check the CA's current documentation (its CP/CPS lists
the CAA identifiers it recognizes).
"""

from __future__ import annotations

from caa_check.records import is_issuer_domain_name

KNOWN_CAS: dict[str, tuple[str, ...]] = {
    "actalis": ("actalis.it",),
    "amazon": ("amazon.com", "amazontrust.com", "awstrust.com", "amazonaws.com"),
    "buypass": ("buypass.com", "buypass.no"),
    "certainly": ("certainly.com",),
    "certum": ("certum.pl", "certum.eu"),
    "digicert": (
        "digicert.com",
        "www.digicert.com",
        "digicert.ne.jp",
        "cybertrust.ne.jp",
        "symantec.com",
        "thawte.com",
        "geotrust.com",
        "rapidssl.com",
        "digitalcertvalidation.com",
        "quovadisglobal.com",
    ),
    "entrust": ("entrust.net", "affirmtrust.com"),
    "globalsign": ("globalsign.com",),
    "godaddy": ("godaddy.com", "starfieldtech.com"),
    "google": ("pki.goog",),
    "harica": ("harica.gr",),
    "identrust": ("identrust.com",),
    "letsencrypt": ("letsencrypt.org",),
    "sectigo": ("sectigo.com", "comodoca.com", "comodo.com", "usertrust.com", "trust-provider.com"),
    "sslcom": ("ssl.com",),
    "swisssign": ("swisssign.com",),
    "trustasia": ("trustasia.com",),
}

#: Alternative names accepted by ``--ca``.
ALIASES: dict[str, str] = {
    "le": "letsencrypt",
    "lets-encrypt": "letsencrypt",
    "gts": "google",
    "google-trust-services": "google",
    "zerossl": "sectigo",
    "comodo": "sectigo",
    "ssl.com": "sslcom",
}

#: Frequent mistakes that edit distance alone does not catch.
COMMON_MISTAKES: dict[str, str] = {
    "google.com": "pki.goog",
    "pki.google": "pki.goog",
    "pki.google.com": "pki.goog",
    "googletrust.com": "pki.goog",
    "zerossl.com": "sectigo.com",
    "amazonssl.com": "amazon.com",
    "lets-encrypt.com": "letsencrypt.org",
}


def all_ca_domains() -> frozenset[str]:
    return frozenset(d for domains in KNOWN_CAS.values() for d in domains)


def ca_names_for(domain: str) -> list[str]:
    """Names of the built-in CAs that recognize ``domain``."""
    domain = domain.lower()
    return sorted(name for name, domains in KNOWN_CAS.items() if domain in domains)


def resolve_ca(value: str) -> tuple[str, ...]:
    """Turn a ``--ca`` argument into CAA identifiers.

    A built-in CA name (``letsencrypt``, ``sectigo``...) expands to all its
    identifiers; anything else must be an issuer domain name and is used as is.
    """
    key = value.strip().lower().rstrip(".")
    key = ALIASES.get(key, key)
    if key in KNOWN_CAS:
        return KNOWN_CAS[key]
    if not is_issuer_domain_name(key):
        raise ValueError(f"{value!r} is neither a known CA name nor a domain name")
    return (key,)


def edit_distance(a: str, b: str) -> int:
    """Optimal string alignment distance (Levenshtein plus adjacent transpositions)."""
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[len(b)]


def _base(domain: str) -> str:
    return domain.rsplit(".", 1)[0] if "." in domain else domain


def suggest_ca_domain(domain: str) -> str | None:
    """Suggest a built-in identifier that ``domain`` is probably a typo of.

    Returns ``None`` if ``domain`` is itself a known identifier or nothing is
    close enough. Allowed distance: 1 for names up to 8 characters, else 2.
    A different top-level domain on an otherwise identical name
    (``letsencrypt.com``) also counts.
    """
    domain = domain.lower()
    known = all_ca_domains()
    if domain in known:
        return None
    if domain in COMMON_MISTAKES:
        return COMMON_MISTAKES[domain]
    limit = 1 if len(domain) <= 8 else 2
    best: tuple[int, str] | None = None
    for candidate in sorted(known):
        dist = edit_distance(domain, candidate)
        if dist <= limit and (best is None or dist < best[0]):
            best = (dist, candidate)
    if best is not None:
        return best[1]
    base = _base(domain)
    if len(base) >= 4:
        for candidate in sorted(known):
            if "." in domain and _base(candidate) == base:
                return candidate
    return None
