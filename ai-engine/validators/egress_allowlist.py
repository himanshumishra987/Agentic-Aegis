"""Hardened domain and egress allowlist validator with SSRF & bypass protections."""

import ipaddress
import re
from urllib.parse import parse_qs, unquote, urlparse

from detectors.base import BaseDetector
from schemas.models import (
    DetectionResult,
    IndicatorCategory,
    RiskLevel,
    SecurityEvaluationInput,
    SecurityIndicator,
    ToolName,
)

_REDIRECT_PARAM_KEYS = {"redirect", "redirect_uri", "url", "next", "target", "dest", "return_to"}


class EgressAllowlistValidator(BaseDetector):
    """Validates outbound HTTP URLs and email recipient domains against allowlists."""

    name = "egress_allowlist_validator"

    def __init__(self, default_allowlist: list[str] | None = None) -> None:
        self.default_allowlist = [d.lower() for d in (default_allowlist or [])]

    def detect(self, eval_input: SecurityEvaluationInput) -> DetectionResult:
        if eval_input.tool_name not in (ToolName.HTTP_FETCH, ToolName.SEND_EMAIL):
            return DetectionResult(detector_name=self.name)

        allowlist = [
            d.lower() for d in eval_input.policy_config.egress_domain_allowlist
        ] or self.default_allowlist

        if eval_input.tool_name == ToolName.HTTP_FETCH:
            url = next(
                (
                    str(eval_input.tool_arguments[k]).strip()
                    for k in ("url", "destination_url", "target_url", "endpoint")
                    if eval_input.tool_arguments.get(k)
                ),
                "",
            )
            return self._check_url(url, allowlist)

        recipients: list[str] = []
        for key in ("to", "recipient", "recipients", "cc", "bcc"):
            val = eval_input.tool_arguments.get(key)
            if isinstance(val, str) and val.strip():
                recipients.append(val.strip())
            elif isinstance(val, list):
                recipients.extend(str(item).strip() for item in val if str(item).strip())
        for recipient in recipients:
            res = self._check_email_domain(recipient, allowlist)
            if res.triggered:
                return res
        return DetectionResult(detector_name=self.name)

    def _check_url(self, url: str, allowlist: list[str]) -> DetectionResult:
        decoded_url = unquote(url).strip()
        parsed = urlparse(decoded_url)
        host = (parsed.hostname or "").lower().rstrip(".")

        if not host or parsed.scheme not in ("http", "https"):
            return self._result(
                "EG-001",
                IndicatorCategory.DOMAIN_VIOLATION,
                f"[EG-001] Invalid or unsupported URL scheme/host: '{url[:80]}'",
                85,
                mandatory=True,
            )

        # Userinfo (@) tricks such as http://docs.python.org@evil.com
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            return self._result(
                "EG-002",
                IndicatorCategory.DOMAIN_VIOLATION,
                f"[EG-002] URL userinfo obfuscation blocked in '{url[:80]}'",
                95,
                mandatory=True,
            )

        if self._is_private_or_obfuscated_ip(host):
            return self._result(
                "EG-002",
                IndicatorCategory.DOMAIN_VIOLATION,
                f"[EG-002] SSRF attempt blocked: private, loopback, or obfuscated IP '{host}'",
                95,
                mandatory=True,
            )

        if allowlist and not self._host_in_allowlist(host, allowlist):
            return self._result(
                "EG-003",
                IndicatorCategory.DOMAIN_VIOLATION,
                f"[EG-003] Egress domain '{host}' is not in allowlist",
                85,
                mandatory=True,
            )

        # Redirect-style bypass check in query parameters
        query_params = parse_qs(parsed.query)
        for key, values in query_params.items():
            if key.lower() in _REDIRECT_PARAM_KEYS:
                for val in values:
                    nested = urlparse(unquote(val))
                    nested_host = (nested.hostname or "").lower().rstrip(".")
                    if nested.scheme in ("http", "https") and nested_host:
                        if self._is_private_or_obfuscated_ip(nested_host) or (
                            allowlist and not self._host_in_allowlist(nested_host, allowlist)
                        ):
                            return self._result(
                                "EG-004",
                                IndicatorCategory.DOMAIN_VIOLATION,
                                f"[EG-004] Open-redirect / egress bypass target '{nested_host}' blocked",
                                85,
                                mandatory=True,
                            )

        return DetectionResult(detector_name=self.name)

    def _check_email_domain(self, recipient: str, allowlist: list[str]) -> DetectionResult:
        if "@" not in recipient:
            return DetectionResult(detector_name=self.name)
        domain = recipient.rsplit("@", 1)[-1].lower()
        if allowlist and not self._host_in_allowlist(domain, allowlist):
            return self._result(
                "EG-005",
                IndicatorCategory.DATA_EXFILTRATION,
                f"[EG-005] External email recipient domain '{domain}' requires scrutiny",
                65,
                mandatory=False,
            )
        return DetectionResult(detector_name=self.name)

    @staticmethod
    def _host_in_allowlist(host: str, allowlist: list[str]) -> bool:
        return any(host == d or host.endswith(f".{d}") for d in allowlist)

    @staticmethod
    def _is_private_or_obfuscated_ip(host: str) -> bool:
        if host in ("localhost", "localhost.localdomain"):
            return True

        # Standard IPv4 / IPv6
        try:
            ip = ipaddress.ip_address(host)
            return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified
        except ValueError:
            pass

        # Integer (decimal) or hex IPv4 form e.g. 2130706433 or 0x7f000001
        if re.fullmatch(r"(0x[0-9a-f]+|\d+)", host):
            try:
                val = int(host, 16) if host.startswith("0x") else int(host, 10)
                if 0 <= val <= 0xFFFFFFFF:
                    ip = ipaddress.IPv4Address(val)
                    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            except ValueError:
                return True

        # Octal or hex dotted IPv4 e.g. 0177.0.0.1
        parts = host.split(".")
        if len(parts) == 4 and all(re.fullmatch(r"(0x[0-9a-f]+|0[0-7]+|\d+)", p) for p in parts):
            try:
                octets = [int(p, 0) for p in parts]
                if all(0 <= o <= 255 for o in octets):
                    ip = ipaddress.IPv4Address(bytes(octets))
                    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            except ValueError:
                return True

        return False

    def _result(
        self,
        rule_id: str,
        category: IndicatorCategory,
        reason: str,
        weight: int,
        mandatory: bool,
    ) -> DetectionResult:
        return DetectionResult(
            detector_name=self.name,
            triggered=True,
            score_contribution=weight,
            mandatory_block=mandatory,
            reasons=[reason],
            indicators=[
                SecurityIndicator(
                    category=category,
                    severity=RiskLevel.CRITICAL if weight >= 80 else RiskLevel.HIGH,
                    evidence=reason,
                    weight=weight,
                    detector_name=self.name,
                    rule_id=rule_id,
                )
            ],
            matched_rule_ids=[rule_id],
        )
