"""Core MCP elicitation/create URL phishing, IDN homograph, and open-redirect guard."""
import ipaddress
import unicodedata
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple
from urllib.parse import parse_qs, urlparse


class ElicitationGuardError(ValueError):
    """Raised when an MCP elicitation payload or policy is invalid."""


@dataclass(frozen=True)
class ElicitationPolicy:
    """Validation policy for MCP URL-mode elicitation redirects."""

    allowed_domains: Tuple[str, ...] = ()
    allow_subdomains: bool = False
    require_https: bool = True
    block_ip_literals: bool = True
    block_punycode: bool = True
    block_mixed_script_idn: bool = True
    block_userinfo: bool = True
    max_url_length: int = 2048

    def __post_init__(self) -> None:
        if self.max_url_length < 32:
            raise ElicitationGuardError("max_url_length must be >= 32")


@dataclass(frozen=True)
class UrlFinding:
    """Single phishing or policy violation discovered in an elicitation URL."""

    code: str
    severity: str
    message: str
    evidence: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class ElicitationAuditReport:
    """Structured audit report for an MCP elicitation URL request."""

    method: str
    elicitation_id: Optional[str]
    mode: str
    url: str
    normalized_host: str
    ascii_host: str
    passed: bool
    risk_score: int
    findings: Tuple[UrlFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "method": self.method,
            "elicitation_id": self.elicitation_id,
            "mode": self.mode,
            "url": self.url,
            "normalized_host": self.normalized_host,
            "ascii_host": self.ascii_host,
            "passed": self.passed,
            "risk_score": self.risk_score,
            "findings": [f.to_dict() for f in self.findings],
        }


_REDIRECT_PARAM_KEYS = frozenset(
    {
        "redirect",
        "redirect_uri",
        "redirect_url",
        "next",
        "return",
        "return_to",
        "returnto",
        "continue",
        "url",
        "target",
        "dest",
        "destination",
    }
)
_ZERO_WIDTH_CHARS = frozenset({"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"})
_SEVERITY_WEIGHTS = {"critical": 45, "high": 30, "medium": 15, "low": 5}


def _host_matches_allowlist(host: str, policy: ElicitationPolicy) -> bool:
    if not policy.allowed_domains:
        return True
    h = host.lower().rstrip(".")
    for dom in policy.allowed_domains:
        d = dom.lower().strip().rstrip(".")
        if not d:
            continue
        if h == d:
            return True
        if policy.allow_subdomains and h.endswith("." + d):
            return True
    return False


def _detect_scripts(host: str) -> Set[str]:
    scripts: Set[str] = set()
    for ch in host:
        if ch in ".-0123456789":
            continue
        name = unicodedata.name(ch, "")
        for tag in ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "CJK", "HANGUL", "HIRAGANA", "KATAKANA"):
            if tag in name:
                scripts.add(tag)
                break
        else:
            if ord(ch) > 127:
                scripts.add("NON_ASCII")
    return scripts


def _is_ip_literal(host: str) -> bool:
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def audit_url(
    url: str,
    policy: Optional[ElicitationPolicy] = None,
    method: str = "elicitation/create",
    elicitation_id: Optional[str] = None,
    mode: str = "url",
) -> ElicitationAuditReport:
    """Audit a single URL against phishing, IDN, open-redirect, and allowlist rules."""
    pol = policy or ElicitationPolicy()
    findings: List[UrlFinding] = []

    if not url or not isinstance(url, str):
        raise ElicitationGuardError("url must be a non-empty string")
    if len(url) > pol.max_url_length:
        findings.append(
            UrlFinding(
                code="URL_TOO_LONG",
                severity="medium",
                message=f"URL length {len(url)} exceeds max_url_length={pol.max_url_length}.",
                evidence=url[:80],
            )
        )

    if any(zw in url for zw in _ZERO_WIDTH_CHARS):
        findings.append(
            UrlFinding(
                code="ZERO_WIDTH_OBFUSCATION",
                severity="critical",
                message="URL contains invisible zero-width Unicode characters.",
                evidence=repr(url[:80]),
            )
        )

    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if scheme in ("javascript", "data", "vbscript", "file"):
        findings.append(
            UrlFinding(
                code="DANGEROUS_SCHEME",
                severity="critical",
                message=f"Dangerous non-network URI scheme '{scheme}:' rejected.",
                evidence=scheme,
            )
        )
    elif pol.require_https and scheme != "https":
        findings.append(
            UrlFinding(
                code="NON_HTTPS_SCHEME",
                severity="high",
                message=f"Elicitation URL must use HTTPS, got '{scheme or 'none'}'.",
                evidence=scheme or "<empty>",
            )
        )

    if pol.block_userinfo and (parsed.username is not None or parsed.password is not None or "@" in parsed.netloc):
        findings.append(
            UrlFinding(
                code="USERINFO_SPOOFING",
                severity="critical",
                message="URL contains '@' userinfo component commonly used to spoof hostnames.",
                evidence=parsed.netloc,
            )
        )

    raw_host = (parsed.hostname or "").strip().lower()
    if not raw_host:
        findings.append(
            UrlFinding(
                code="MISSING_HOST",
                severity="critical",
                message="Elicitation URL does not specify a valid hostname.",
                evidence=url[:80],
            )
        )
        ascii_host = ""
    else:
        try:
            ascii_host = raw_host.encode("idna").decode("ascii")
        except UnicodeError:
            ascii_host = raw_host
            findings.append(
                UrlFinding(
                    code="INVALID_IDNA_HOST",
                    severity="high",
                    message="Hostname failed IDNA normalization.",
                    evidence=raw_host,
                )
            )

        if pol.block_ip_literals and _is_ip_literal(raw_host):
            findings.append(
                UrlFinding(
                    code="IP_LITERAL_HOST",
                    severity="high",
                    message="Raw IP-literal hosts are blocked for user-facing elicitation links.",
                    evidence=raw_host,
                )
            )

        labels = raw_host.split(".")
        if pol.block_punycode and any(lbl.startswith("xn--") for lbl in labels):
            findings.append(
                UrlFinding(
                    code="PUNYCODE_HOMOGRAPH_RISK",
                    severity="high",
                    message="Punycode 'xn--' label detected in elicitation hostname.",
                    evidence=raw_host,
                )
            )

        if ascii_host != raw_host and pol.block_punycode:
            findings.append(
                UrlFinding(
                    code="IDN_UNICODE_HOST",
                    severity="high",
                    message="Non-ASCII internationalized domain name poses homograph spoofing risk.",
                    evidence=f"{raw_host} -> {ascii_host}",
                )
            )

        scripts = _detect_scripts(raw_host)
        if pol.block_mixed_script_idn and (len(scripts) > 1 or (scripts and "LATIN" not in scripts)):
            findings.append(
                UrlFinding(
                    code="MIXED_OR_FOREIGN_SCRIPT",
                    severity="critical",
                    message=f"Hostname uses suspicious Unicode script(s): {', '.join(sorted(scripts))}.",
                    evidence=raw_host,
                )
            )

        if not _host_matches_allowlist(ascii_host, pol):
            findings.append(
                UrlFinding(
                    code="DOMAIN_NOT_ALLOWLISTED",
                    severity="high",
                    message=f"Host '{ascii_host}' is outside configured allowed_domains.",
                    evidence=ascii_host,
                )
            )

    # Open-redirect query parameter check
    qs = parse_qs(parsed.query, keep_blank_values=True)
    for key, values in qs.items():
        if key.lower() in _REDIRECT_PARAM_KEYS:
            for val in values:
                v_clean = val.strip()
                if v_clean.startswith("//") or "://" in v_clean:
                    redir_host = (urlparse(v_clean).hostname or "").lower()
                    if redir_host and (redir_host != raw_host) and not _host_matches_allowlist(redir_host, pol):
                        findings.append(
                            UrlFinding(
                                code="OPEN_REDIRECT_PARAM",
                                severity="high",
                                message=f"Query parameter '{key}' redirects to untrusted external host '{redir_host}'.",
                                evidence=f"{key}={v_clean[:80]}",
                            )
                        )

    risk_score = min(100, sum(_SEVERITY_WEIGHTS.get(f.severity, 10) for f in findings))
    return ElicitationAuditReport(
        method=method,
        elicitation_id=elicitation_id,
        mode=mode,
        url=url,
        normalized_host=raw_host,
        ascii_host=ascii_host,
        passed=len(findings) == 0,
        risk_score=risk_score,
        findings=tuple(findings),
    )


def audit_elicitation_request(
    payload: Mapping[str, Any],
    policy: Optional[ElicitationPolicy] = None,
) -> ElicitationAuditReport:
    """Validate an MCP elicitation/create JSON-RPC payload."""
    if not isinstance(payload, Mapping):
        raise ElicitationGuardError("MCP payload must be a mapping")
    method = str(payload.get("method", ""))
    if method != "elicitation/create":
        raise ElicitationGuardError(f"Expected method 'elicitation/create', got '{method}'")
    params = payload.get("params")
    if not isinstance(params, Mapping):
        raise ElicitationGuardError("MCP elicitation payload missing 'params' mapping")
    mode = str(params.get("mode", ""))
    if mode != "url":
        raise ElicitationGuardError(f"Expected URL-mode elicitation (mode='url'), got '{mode}'")
    url = params.get("url")
    if not isinstance(url, str) or not url.strip():
        raise ElicitationGuardError("MCP URL-mode elicitation missing non-empty 'params.url'")

    elic_id = str(payload["id"]) if payload.get("id") is not None else None
    return audit_url(url=url, policy=policy, method=method, elicitation_id=elic_id, mode=mode)


def parse_guard_payload(
    payload: Mapping[str, Any]
) -> Tuple[Mapping[str, Any], ElicitationPolicy]:
    """Parse CLI JSON wrapper containing {request, policy?} or direct MCP request."""
    if "request" in payload:
        req = payload["request"]
        pol_raw = payload.get("policy", {})
    else:
        req = payload
        pol_raw = {}

    policy = ElicitationPolicy(
        allowed_domains=tuple(str(d) for d in pol_raw.get("allowed_domains", ())),
        allow_subdomains=bool(pol_raw.get("allow_subdomains", False)),
        require_https=bool(pol_raw.get("require_https", True)),
        block_ip_literals=bool(pol_raw.get("block_ip_literals", True)),
        block_punycode=bool(pol_raw.get("block_punycode", True)),
        block_mixed_script_idn=bool(pol_raw.get("block_mixed_script_idn", True)),
        block_userinfo=bool(pol_raw.get("block_userinfo", True)),
        max_url_length=int(pol_raw.get("max_url_length", 2048)),
    )
    return req, policy
