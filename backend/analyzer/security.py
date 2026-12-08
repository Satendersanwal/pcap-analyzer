"""
Passive security scanner: looks at every captured transaction and reports issues.

Each check is a small class with a `check(tx)` method that yields Hits, and all
checks are listed in DETECTORS. Adding a check = writing one class and adding it
to that list; nothing else changes.

Findings are de-duplicated: the same issue at the same location of the same
endpoint is reported once, with the list of transactions where it was seen.
Evidence is always masked, so the report never shows a full secret.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from .models import SEVERITY_ORDER, Endpoint, Finding, HttpTransaction


# ====================================================================== masking
def mask(value: str, keep_start: int = 4, keep_end: int = 2) -> str:
    """'sk_live_51HxQz8kP2' -> 'sk_l********P2'. Short values are fully hidden."""
    if len(value) <= keep_start + keep_end + 2:
        return "*" * len(value)
    tail = value[len(value) - keep_end:]  # (value[-0:] would be the whole string)
    return value[:keep_start] + "*" * min(len(value) - keep_start - keep_end, 12) + tail


def mask_email(value: str) -> str:
    user, _, domain = value.partition("@")
    return f"{user[:1]}***@{domain}"


def mask_card(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    return "*" * (len(digits) - 4) + digits[-4:]


# ====================================================================== validators
def luhn_valid(number: str) -> bool:
    """Luhn checksum used by every payment card number; filters out random digit runs."""
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:  # double every second digit from the right
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


# Verhoeff tables (dihedral group D5). Aadhaar numbers end with a Verhoeff check digit.
_VD = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
       [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
       [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
       [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_VP = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
       [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
       [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff_valid(number: str) -> bool:
    check = 0
    for i, ch in enumerate(reversed(re.sub(r"\D", "", number))):
        check = _VD[check][_VP[i % 8][int(ch)]]
    return check == 0


def _card_ok(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    return digits[:1] in "3456" and luhn_valid(digits)  # Amex/Visa/Mastercard/RuPay/Discover


# ====================================================================== sensitive patterns
@dataclass(frozen=True)
class Pattern:
    kind: str
    title: str
    severity: str
    regex: re.Pattern
    validate: Any = None  # extra check to cut false positives
    masker: Any = mask


JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")

PATTERNS = [
    Pattern("private_key", "Private key", "high",
            re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
            masker=lambda v: "-----BEGIN PRIVATE KEY----- [redacted]"),
    Pattern("aws_key", "AWS access key", "high", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Pattern("api_key", "API key", "high", re.compile(
        r"\b(?:(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,}|ghp_[0-9A-Za-z]{36}|xox[abprs]-[0-9A-Za-z-]{10,}"
        r"|AIza[0-9A-Za-z_\-]{35})\b")),
    Pattern("jwt", "JWT", "info", JWT_RE),
    Pattern("card", "Payment card number", "high", re.compile(r"(?<![\w-])(?:\d[ -]?){12,18}\d(?![\w-])"),
            validate=_card_ok, masker=mask_card),
    Pattern("aadhaar", "Aadhaar number", "high", re.compile(r"(?<![\w-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\w-])"),
            validate=verhoeff_valid, masker=lambda v: "XXXX XXXX " + re.sub(r"\D", "", v)[-4:]),
    Pattern("pan", "PAN (Indian tax ID)", "medium", re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b"),
            masker=lambda v: v[:2] + "*******" + v[-1]),
    Pattern("email", "Email address", "low", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
            masker=mask_email),
    Pattern("phone", "Phone number", "low", re.compile(
        r"(?<![\w+-])(?:\+91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?![\w-])"  # Indian mobile, optional +91 / 0
        r"|\+\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}(?!\d)"),  # other international
            masker=lambda v: mask(v, 3, 2)),
]

SECRET_KEY_RE = re.compile(r"pass(word|wd)?$|^pwd$|secret|api[_-]?key|access[_-]?key|private[_-]?key"
                           r"|token|authorization|card[_-]?number|cvv|aadhaar|^pan$|ssn", re.I)


def find_sensitive(text: str) -> Iterator[tuple[Pattern, str]]:
    """Yield (pattern, matched text) for every validated sensitive value in `text`."""
    taken: list[tuple[int, int]] = []  # earlier (stronger) patterns win overlapping spans
    for pattern in PATTERNS:
        for m in pattern.regex.finditer(text):
            if pattern.validate and not pattern.validate(m.group()):
                continue
            if any(m.start() < end and start < m.end() for start, end in taken):
                continue
            taken.append(m.span())
            yield pattern, m.group()


def redact_string(text: str) -> str:
    for pattern, value in list(find_sensitive(text)):
        text = text.replace(value, pattern.masker(value))
    return text


def redact(value: Any, key: str | None = None) -> Any:
    """Mask secrets inside a JSON value (used for examples in exports and the UI)."""
    if isinstance(value, dict):
        return {k: redact(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, key) for v in value[:3]]  # a few items are enough for an example
    if isinstance(value, str):
        if key and SECRET_KEY_RE.search(key) and value:
            return mask(value)
        return redact_string(value)
    return value


# ====================================================================== detector plumbing
@dataclass
class Hit:
    title: str
    severity: str
    category: str
    location: str
    evidence: str
    description: str
    remediation: str
    per_host: bool = False  # aggregate per host instead of per endpoint


class Detector:
    name = "base"

    def check(self, tx: HttpTransaction) -> Iterable[Hit]:
        raise NotImplementedError


def header(headers, name: str) -> str | None:
    name = name.lower()
    return next((h.value for h in headers if h.name.lower() == name), None)


def json_leaves(value: Any, path: str = "$") -> Iterator[tuple[str, str, Any]]:
    """Walk a JSON document: yields (json path, last key, scalar value)."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from json_leaves(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value[:50]):
            yield from json_leaves(v, f"{path}[{i}]")
    elif value is not None:
        yield path, path.rsplit(".", 1)[-1].split("[")[0], value


def body_values(body) -> Iterator[tuple[str, str, str]]:
    """(location suffix, key, text) for each scannable piece of a body."""
    if body.kind == "json":
        try:
            doc = json.loads(body.content)
        except ValueError:
            doc = None
        if doc is not None:
            for path, key, value in json_leaves(doc):
                yield re.sub(r"\[\d+\]", "[*]", path), key, str(value)
            return
    if body.kind in ("json", "text"):
        yield "", "", body.content


# ====================================================================== detectors
SECRET_PARAM_RE = re.compile(r"^(api[_-]?key|apikey|key|token|access[_-]?token|auth|password|passwd|pwd"
                             r"|secret|client[_-]?secret|session(id)?|jwt)$", re.I)


class SensitiveDataDetector(Detector):
    """PII and secrets (emails, phones, cards, Aadhaar, PAN, keys, JWTs) in bodies and URLs."""

    name = "sensitive-data"

    def check(self, tx):
        # Query params named like credentials are CredentialsInUrlDetector's job (no double report).
        sources = [(f"request.query {k}", k, v) for k, vs in tx.query.items() for v in vs
                   if not SECRET_PARAM_RE.match(k)]
        sources += [(f"request.body {loc}".strip(), k, v) for loc, k, v in body_values(tx.request_body)]
        sources += [(f"response.body {loc}".strip(), k, v) for loc, k, v in body_values(tx.response_body)]
        for location, key, text in sources:
            matched = False
            for pattern, value in find_sensitive(text):
                matched = True
                where = "response" if location.startswith("response") else "request"
                yield Hit(
                    title=f"{pattern.title} in {where}", severity=pattern.severity, category="sensitive-data",
                    location=location, evidence=pattern.masker(value),
                    description=f"A value that looks like a {pattern.title.lower()} was found in the {where}.",
                    remediation="Return or accept only the data the client needs; mask or tokenise sensitive fields.",
                )
            # A secret-looking field name with a value in a *response* is a leak even if
            # the value matches no known format (e.g. "client_secret": "abc...").
            if (not matched and location.startswith("response") and key and SECRET_KEY_RE.search(key)
                    and len(text) >= 6 and not key.lower().startswith("token_type")):
                yield Hit(
                    title=f"Secret field '{key}' in response", severity="high", category="sensitive-data",
                    location=location, evidence=mask(text),
                    description="The response contains a field whose name suggests a credential or secret.",
                    remediation="Never return secrets to clients; keep them server-side.",
                )


class CredentialsInUrlDetector(Detector):
    """Tokens or keys in the query string end up in logs, browser history and Referer headers."""

    name = "credentials-in-url"

    def check(self, tx):
        for name, values in tx.query.items():
            for value in values:
                if value and (SECRET_PARAM_RE.match(name) or JWT_RE.search(value)):
                    yield Hit(
                        title="Credential in URL query string", severity="high", category="auth",
                        location=f"request.query {name}", evidence=f"{name}={mask(value)}",
                        description="A credential is sent in the URL, so it is stored in server/proxy logs, "
                                    "browser history and may leak through the Referer header.",
                        remediation="Send credentials in a header (e.g. Authorization) or the request body.",
                    )


class CleartextAuthDetector(Detector):
    """Credentials sent over plain HTTP can be read by anyone on the network path."""

    name = "cleartext-auth"

    def check(self, tx):
        if tx.scheme != "http":
            return
        auth = header(tx.request_headers, "authorization") or ""
        scheme, _, credential = auth.partition(" ")
        if scheme.lower() == "basic":
            try:
                user = base64.b64decode(credential).decode(errors="replace").partition(":")[0]
            except ValueError:
                user = "?"
            yield Hit(
                title="Basic auth credentials over plain HTTP", severity="high", category="auth",
                location="request.header Authorization", evidence=f"Basic user={user}, password=********",
                description="Basic auth is only base64, not encryption: the username and password "
                            "are readable by anyone who can see this traffic.",
                remediation="Serve the API over HTTPS only and redirect/deny plain HTTP.",
            )
        elif scheme.lower() == "bearer":
            yield Hit(
                title="Bearer token over plain HTTP", severity="high", category="auth",
                location="request.header Authorization", evidence=f"Bearer {mask(credential, 6, 0)}",
                per_host=True,  # a transport problem of the whole host, not of one endpoint
                description="The token is sent unencrypted; anyone on the path can capture and replay it.",
                remediation="Serve the API over HTTPS only.",
            )
        for location, key, value in body_values(tx.request_body):
            if key and re.fullmatch(r"pass(word|wd)?|pwd", key, re.I) and value:
                yield Hit(
                    title="Password sent over plain HTTP", severity="high", category="auth",
                    location=f"request.body {location}", evidence=f"{key}=********",
                    description="A password is submitted without TLS.",
                    remediation="Serve login and all authenticated endpoints over HTTPS only.",
                )


class MissingSecurityHeadersDetector(Detector):
    """Defensive response headers that browsers rely on."""

    name = "missing-security-headers"
    COMMON = {
        "X-Content-Type-Options": "stops browsers guessing (sniffing) the content type",
        "Content-Security-Policy": "limits where scripts/frames can load from",
        "X-Frame-Options": "prevents clickjacking via framing",
    }

    def check(self, tx):
        if tx.status is None:
            return
        names = {h.name.lower() for h in tx.response_headers}
        missing = [h for h in self.COMMON if h.lower() not in names]
        if tx.scheme == "https" and "strict-transport-security" not in names:
            missing.append("Strict-Transport-Security")
        if missing:
            yield Hit(
                title="Missing security headers", severity="medium" if "Strict-Transport-Security" in missing else "low",
                category="headers", location="response.headers", evidence="missing: " + ", ".join(missing),
                description="Responses lack standard defensive headers ("
                            + "; ".join(f"{h} {why}" for h, why in self.COMMON.items()) + ").",
                remediation="Add these headers at the API gateway / reverse proxy for every response.",
            )


class PermissiveCorsDetector(Detector):
    """CORS rules that let other websites read authenticated responses."""

    name = "permissive-cors"

    def check(self, tx):
        allow_origin = (header(tx.response_headers, "access-control-allow-origin") or "").strip()
        credentials = (header(tx.response_headers, "access-control-allow-credentials") or "").lower() == "true"
        origin = header(tx.request_headers, "origin")
        if not allow_origin or not credentials:
            return
        if allow_origin == "*":
            yield Hit(
                title="Wildcard CORS with credentials", severity="medium", category="cors",
                location="response.header Access-Control-Allow-Origin", evidence="Allow-Origin: *, Allow-Credentials: true",
                description="The API allows any origin and also allows credentials. Browsers refuse this exact "
                            "combination, but it shows the CORS policy is not restricted, and it often gets "
                            "'fixed' by reflecting the Origin header, which is exploitable.",
                remediation="Allow-list trusted origins explicitly.",
            )
        elif origin and allow_origin == origin:
            yield Hit(
                title="CORS reflects arbitrary Origin with credentials", severity="high", category="cors",
                location="response.header Access-Control-Allow-Origin", evidence=f"Origin {origin} reflected",
                description="Any website can make authenticated requests and read the responses.",
                remediation="Compare the Origin against an allow-list instead of echoing it.",
            )
        elif allow_origin == "null":
            yield Hit(
                title="CORS allows the 'null' origin with credentials", severity="medium", category="cors",
                location="response.header Access-Control-Allow-Origin", evidence="Allow-Origin: null",
                description="Sandboxed iframes and local files send Origin: null, so attackers can use it.",
                remediation="Never allow the null origin.",
            )


class VerboseServerHeaderDetector(Detector):
    """Version banners tell attackers exactly which CVEs to try."""

    name = "verbose-server-header"
    HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")

    def check(self, tx):
        for h in tx.response_headers:
            if h.name.lower() in self.HEADERS and re.search(r"\d+\.\d+", h.value):
                name = h.name.title()  # HTTP header names are case-insensitive; show one spelling
                yield Hit(
                    title=f"Software version disclosed in {name}", severity="low", category="info-leak",
                    location=f"response.header {name}", evidence=f"{name}: {h.value}", per_host=True,
                    description="The response reveals the server software and its exact version.",
                    remediation="Remove version numbers from banners (e.g. nginx server_tokens off).",
                )


class StackTraceDetector(Detector):
    """Error pages that leak stack traces reveal code paths, libraries and internal hosts."""

    name = "stack-trace"
    PATTERNS = re.compile(
        r"Traceback \(most recent call last\)|File \"[^\"]+\", line \d+|\bat [\w$.]+\([\w]+\.java:\d+\)"
        r"|Exception in thread|System\.\w+Exception|\bat .+\.cs:line \d+|SQLSTATE\[|ORA-\d{5}"
        r"|Fatal error: .+ on line \d+|node_modules/|\bat [\w.<>]+ \(.+\.js:\d+:\d+\)")

    def check(self, tx):
        if tx.status is None or tx.status < 500 or tx.response_body.kind not in ("text", "json"):
            return
        m = self.PATTERNS.search(tx.response_body.content)
        if m:
            line_start = tx.response_body.content.rfind("\n", 0, m.start()) + 1
            line = tx.response_body.content[line_start:].split("\n", 1)[0].strip()
            yield Hit(
                title="Stack trace in error response", severity="medium", category="info-leak",
                location="response.body", evidence=redact_string(line[:120]),
                description="A server error returns debugging details (file paths, code, internal addresses).",
                remediation="Return a generic error message and log details server-side only.",
            )


class JwtWeaknessDetector(Detector):
    """Decodes (does not verify) JWTs found anywhere and checks for unsafe settings."""

    name = "jwt-weakness"

    def check(self, tx):
        places = [(f"request.header {h.name}", h.value) for h in tx.request_headers]
        places += [(f"request.query {k}", v) for k, vs in tx.query.items() for v in vs]
        places += [("request.body", tx.request_body.content), ("response.body", tx.response_body.content)]
        for location, text in places:
            for token in set(JWT_RE.findall(text or "")):
                header_, payload = _decode_jwt(token)
                if header_ is None:
                    continue
                alg = str(header_.get("alg", "")).lower()
                evidence = f"alg={header_.get('alg')}, claims={sorted(payload)} token={mask(token, 10, 0)}"
                if alg == "none":
                    yield Hit(
                        title="JWT with alg 'none' (unsigned)", severity="high", category="jwt",
                        location=location, evidence=evidence,
                        description="The token is not signed, so anyone can change its claims (e.g. role=admin) "
                                    "and the server may accept it.",
                        remediation="Reject alg=none and pin the expected algorithm when verifying tokens.",
                    )
                if "exp" not in payload:
                    yield Hit(
                        title="JWT without expiry (exp claim)", severity="medium", category="jwt",
                        location=location, evidence=evidence,
                        description="The token never expires, so a stolen token works forever.",
                        remediation="Issue short-lived tokens with an exp claim and use refresh tokens.",
                    )


def _decode_jwt(token: str) -> tuple[dict | None, dict]:
    def part(segment: str) -> dict:
        return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))

    try:
        head, body = token.split(".")[:2]
        h, p = part(head), part(body)
        return (h, p) if isinstance(h, dict) and isinstance(p, dict) else (None, {})
    except (ValueError, UnicodeDecodeError):
        return None, {}


DETECTORS: list[Detector] = [
    SensitiveDataDetector(),
    CredentialsInUrlDetector(),
    CleartextAuthDetector(),
    MissingSecurityHeadersDetector(),
    PermissiveCorsDetector(),
    VerboseServerHeaderDetector(),
    StackTraceDetector(),
    JwtWeaknessDetector(),
]


# ====================================================================== scanning
def scan(transactions: list[HttpTransaction], endpoints: list[Endpoint],
         detectors: list[Detector] | None = None) -> list[Finding]:
    """Run every detector on every transaction and merge duplicate hits into findings."""
    labels = {e.id: f"{e.method} {e.host}{e.path_template}" for e in endpoints}
    findings: dict[tuple, Finding] = {}
    for tx in transactions:
        for detector in detectors or DETECTORS:
            for hit in detector.check(tx):
                scope = tx.host if hit.per_host else tx.endpoint_id
                key = (detector.name, hit.title, scope, hit.location)
                finding = findings.get(key)
                if finding is None:
                    findings[key] = Finding(
                        id=hashlib.sha1(repr(key).encode()).hexdigest()[:12], detector=detector.name,
                        title=hit.title, severity=hit.severity, category=hit.category,
                        description=hit.description, remediation=hit.remediation, location=hit.location,
                        endpoint_id=None if hit.per_host else tx.endpoint_id,
                        endpoint=tx.host if hit.per_host else labels.get(tx.endpoint_id, tx.path),
                        evidence=hit.evidence, transaction_ids=[tx.id], count=1,
                    )
                elif tx.id not in finding.transaction_ids:
                    finding.transaction_ids.append(tx.id)
                    finding.count += 1

    result = sorted(findings.values(), key=lambda f: (SEVERITY_ORDER[f.severity], -f.count, f.title))
    by_endpoint = {e.id: e for e in endpoints}
    for f in result:
        if f.endpoint_id in by_endpoint:
            counts = by_endpoint[f.endpoint_id].findings
            counts[f.severity] = counts.get(f.severity, 0) + 1
    return result
