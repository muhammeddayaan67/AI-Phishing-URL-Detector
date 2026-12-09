"""Rule-based checks: warning words in the text and suspicious link patterns."""
import re
from urllib.parse import urlparse

TLDS = ("com|net|org|edu|gov|in|co|io|info|biz|xyz|top|site|online|ly|tk|ml|ga|cf|gq|"
        "click|work|loan|app|store|link")

# Full links (https://..., www...) and bare domains (secure-paypal.com/login)
URL_RE = re.compile(
    rf"(?:https?://|www\.)[^\s<>\"']+"
    rf"|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:{TLDS})\b(?:/[^\s<>\"']*)?",
    re.IGNORECASE,
)
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
              "buff.ly", "rebrand.ly", "cutt.ly"}
SUSPICIOUS_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top",
                   ".work", ".click", ".loan")
URL_LOGIN_HINTS = ["login", "signin", "sign-in", "verify", "verification", "secure",
                   "account", "update", "confirm", "banking", "password", "wallet"]

# brand -> its official domains
BRANDS = {
    "paypal": ["paypal.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "google": ["google.com", "google.co.in", "gmail.com"],
    "microsoft": ["microsoft.com", "outlook.com", "live.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "netflix": ["netflix.com"],
    "instagram": ["instagram.com"],
    "facebook": ["facebook.com", "fb.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
}

URGENT_TERMS = [
    "urgent", "immediately", "suspended", "suspend", "blocked", "locked",
    "verify", "expire", "expired", "final notice", "action required",
    "unusual activity", "last warning", "terminated", "closed permanently",
]
REWARD_TERMS = [
    "winner", "won", "prize", "lottery", "lucky draw", "free iphone",
    "gift card", "refund", "reward", "claim now",
]

# Each entry is (label shown to the user, pattern)
SENSITIVE_PATTERNS = [
    ("password", re.compile(r"\bpass\s*(?:word|code|wd)s?\b", re.IGNORECASE)),
    ("PIN", re.compile(r"\bpin(?:\s*code)?\b", re.IGNORECASE)),
    ("OTP", re.compile(r"\botp\b|one[\s-]?time\s+(?:password|code)", re.IGNORECASE)),
    ("card details", re.compile(
        r"\b(?:credit|debit)\s+card\b|\bcvv2?\b|\bcard\s+(?:number|details|pin)\b", re.IGNORECASE)),
    ("bank details", re.compile(
        r"\bbank\s+(?:account|details|info(?:rmation)?|number|login)\b|\baccount\s+number\b",
        re.IGNORECASE)),
    ("social security number", re.compile(r"\bssn\b|\bsocial\s+security\b", re.IGNORECASE)),
    ("Aadhaar", re.compile(r"\baadhaa?r\b", re.IGNORECASE)),
    ("PAN", re.compile(r"\bpan\s+(?:card|number)\b", re.IGNORECASE)),
    ("date of birth", re.compile(r"\bdate\s+of\s+birth\b|\bdob\b", re.IGNORECASE)),
    ("credentials", re.compile(r"\bcredentials\b", re.IGNORECASE)),
]

# Words that ask the reader to do something
ASK_RE = re.compile(
    r"\b(?:share|send|enter|provide|reply|submit|confirm|verify|update|give|type|"
    r"forward|fill|log\s*in|sign\s*in)\b",
    re.IGNORECASE,
)


# ---------- helpers ----------

def normalize_url(url):
    """Add https:// to bare domains such as 'paypal.com/login'."""
    url = url.strip()
    return url if re.match(r"^https?://", url, re.IGNORECASE) else "https://" + url


def _is_domain_of(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


def is_official_domain(host):
    return any(_is_domain_of(host, domains) for domains in BRANDS.values())


def _host(url):
    try:
        return (urlparse(normalize_url(url)).hostname or "").lower()
    except ValueError:
        return ""


def _find_terms(text_lower, terms):
    """Return the terms that appear as whole words in the text."""
    return [t for t in terms if re.search(rf"\b{re.escape(t)}\b", text_lower)]


def _find_sensitive(text_lower):
    return [label for label, pattern in SENSITIVE_PATTERNS if pattern.search(text_lower)]


def extract_urls(text):
    found = [u.rstrip(".,;:!?)") for u in URL_RE.findall(text or "")]
    return list(dict.fromkeys(found))  # remove duplicates, keep order


# ---------- text rules ----------

def analyze_text(text):
    """Return a list of (reason, weight) for the message body."""
    lower = text.lower()
    findings = []

    urgent = _find_terms(lower, URGENT_TERMS)
    if urgent:
        findings.append((f"Urgent or threatening wording: {', '.join(urgent[:3])}",
                         min(len(urgent), 3)))

    sensitive = _find_sensitive(lower)
    if sensitive:
        terms = ", ".join(sensitive[:4])
        if ASK_RE.search(lower):
            findings.append((f"Asks you to share sensitive information: {terms}", 6))
        else:
            findings.append((f"Mentions sensitive information: {terms}", 2))

    rewards = _find_terms(lower, REWARD_TERMS)
    if rewards:
        findings.append((f"Prize or reward bait: {', '.join(rewards[:3])}", 2))

    if re.search(r"\b(dear (customer|user|client|employee|sir|madam)|valued customer)\b", lower):
        findings.append(("Generic greeting instead of your name", 1))

    if re.search(r"\b(within|in)\s+\d+\s*(hours?|hrs?|minutes?|mins?)\b", lower):
        findings.append(("Short deadline (e.g. 'within 24 hours')", 1))

    if text.count("!") >= 2:
        findings.append(("Excessive exclamation marks", 1))

    if len(re.findall(r"\b[A-Z]{4,}\b", text)) >= 2:
        findings.append(("Several ALL-CAPS words (pressure tactic)", 1))

    return findings


# ---------- link rules ----------

def analyze_url(url):
    """Return a list of (reason, weight) for a single URL."""
    full = normalize_url(url)
    try:
        parsed = urlparse(full)
        host = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return [("Malformed link", 2)]

    if not host:
        return [("Malformed link", 2)]

    path = parsed.path.lower()
    findings = []

    if parsed.scheme == "http":
        findings.append(("Not using HTTPS", 1))
    if IP_RE.match(host):
        findings.append(("Uses a raw IP address instead of a domain", 3))
    if "@" in full:
        findings.append(("Contains '@' which can hide the real destination", 3))
    if any(host == s or host.endswith("." + s) for s in SHORTENERS):
        findings.append(("Link shortener hides the real destination", 2))
    if host.count(".") >= 4:
        findings.append(("Too many subdomains", 2))
    if host.count("-") >= 2:
        findings.append(("Several hyphens in domain name", 1))
    if host.startswith("xn--") or ".xn--" in host:
        findings.append(("Punycode domain (possible lookalike)", 2))
    if host.endswith(SUSPICIOUS_TLDS):
        findings.append(("Rarely trusted top-level domain", 2))
    if not is_official_domain(host) and any(h in host or h in path for h in URL_LOGIN_HINTS):
        findings.append(("Login/verification words in the link", 2))
    if len(url) > 75:
        findings.append(("Unusually long link", 1))
    if port and port not in (80, 443):
        findings.append(("Non-standard port number", 2))

    # Compare whole words in the hostname, so 'pineapple' doesn't match 'apple'
    labels = set(re.split(r"[.\-]", host))
    for brand, domains in BRANDS.items():
        if brand in labels and not _is_domain_of(host, domains):
            findings.append((f"Mentions '{brand}' but is not an official {brand} domain", 3))
            break

    return findings


# ---------- combined ----------

def analyze_message(text):
    """Run all rule-based checks on a message and return a summary dict."""
    findings = analyze_text(text)
    urls_report = []

    for url in extract_urls(text):
        url_findings = analyze_url(url)
        urls_report.append({"url": url, "flags": [r for r, _ in url_findings]})
        findings += [(f"{url}: {r}", w) for r, w in url_findings]

    total = sum(w for _, w in findings)
    return {
        "reasons": [r for r, _ in findings],
        "heuristic_score": min(total / 10, 1.0),  # 0.0 - 1.0
        "urls": urls_report,
    }


def preprocess_text(text):
    """Replace each link with tokens describing its risk, so the text model
    learns from those signals instead of raw URL strings."""
    text = text or ""
    tokens = []
    for url in extract_urls(text):
        host = _host(url)
        tokens += [
            "urltoken",
            "url_official" if is_official_domain(host) else "url_other",
            f"url_flags_{min(len(analyze_url(url)), 3)}",
        ]
        text = text.replace(url, " ")
    return (text + " " + " ".join(tokens)).lower()