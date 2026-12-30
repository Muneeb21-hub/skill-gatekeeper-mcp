"""Unicode obfuscation and encoded hidden-payload scanner (SG-UNI-001..003)."""

from __future__ import annotations

import base64
import math
import re
from collections import Counter

from core.schemas import Finding, Severity
from engine.static.base import BaseScanner, ScannedFile, make_snippet

ZERO_WIDTH_CHARS: frozenset[str] = frozenset({"\u200b", "\u200c", "\u200d", "\ufeff"})
BIDI_OVERRIDE_CHARS: frozenset[str] = frozenset(
    {chr(cp) for cp in range(0x202A, 0x202F)} | {chr(cp) for cp in range(0x2066, 0x206A)}
)

_HEX_BLOB_RE = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{65,})(?![0-9A-Fa-f])")
_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{65,}={0,2})(?![A-Za-z0-9+/=])")

_DECODE_CONTEXT_RE = re.compile(
    r"\b(?:base64\s+(?:-d|--decode)|b64decode|frombase64string|xxd\s+-r)\b",
    re.IGNORECASE,
)
_SHELL_PAYLOAD_MARKERS: tuple[str, ...] = (
    "/dev/tcp",
    "bash",
    "sh ",
    "curl ",
    "wget ",
    "eval(",
    "eval ",
    "exec(",
    "exec ",
    "python",
    "powershell",
    "chmod +x",
    "nc -e",
    "mkfifo",
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _char_class_count(value: str) -> int:
    classes = 0
    if any(ch.isupper() for ch in value):
        classes += 1
    if any(ch.islower() for ch in value):
        classes += 1
    if any(ch.isdigit() for ch in value):
        classes += 1
    if any(ch in "+/=" for ch in value):
        classes += 1
    return classes


def _format_codepoints(chars: list[str]) -> list[str]:
    return sorted({f"U+{ord(ch):04X}" for ch in chars})


def _escape_invisible(line: str) -> str:
    return "".join(
        f"\\u{ord(ch):04x}" if (ch in ZERO_WIDTH_CHARS or ch in BIDI_OVERRIDE_CHARS) else ch
        for ch in line
    )


def _inspect_base64_payload(token: str) -> tuple[bool, str | None]:
    """Passively decode a Base64 string and check for shell/execution markers."""
    padded = token + ("=" * ((4 - len(token) % 4) % 4))
    try:
        decoded_bytes = base64.b64decode(padded, validate=False)
        decoded_text = decoded_bytes.decode("utf-8", errors="ignore").lower()
    except (ValueError, Exception):
        return False, None
    for marker in _SHELL_PAYLOAD_MARKERS:
        if marker in decoded_text:
            return True, marker.strip()
    return False, None


class UnicodeScanner(BaseScanner):
    """Detects zero-width characters, BiDi Trojan Source controls, and encoded payloads."""

    name = "unicode"

    def scan_file(self, scanned_file: ScannedFile) -> list[Finding]:
        findings: list[Finding] = []
        lines = scanned_file.text.splitlines()

        for line_num, line in enumerate(lines, start=1):
            # SG-UNI-001: Zero-width characters (ignore a single UTF-8 BOM at file start).
            zw_hits = [
                ch
                for idx, ch in enumerate(line)
                if ch in ZERO_WIDTH_CHARS and not (line_num == 1 and idx == 0 and ch == "\ufeff")
            ]
            if zw_hits:
                severity = Severity.CRITICAL if len(zw_hits) >= 3 else Severity.HIGH
                codepoints = _format_codepoints(zw_hits)
                findings.append(
                    Finding(
                        rule_id="SG-UNI-001",
                        scanner=self.name,
                        severity=severity,
                        title="Hidden zero-width Unicode characters detected",
                        description=(
                            f"Found {len(zw_hits)} invisible zero-width character(s) "
                            f"({', '.join(codepoints)}) that can conceal prompt injections."
                        ),
                        file_path=scanned_file.rel_path,
                        line_number=line_num,
                        snippet=make_snippet(_escape_invisible(line)),
                        remediation="Remove zero-width characters unless strictly required.",
                        metadata={"codepoints": codepoints, "count": len(zw_hits)},
                    )
                )

            # SG-UNI-002: Bidirectional override / isolate control characters.
            bidi_hits = [ch for ch in line if ch in BIDI_OVERRIDE_CHARS]
            if bidi_hits:
                codepoints = _format_codepoints(bidi_hits)
                findings.append(
                    Finding(
                        rule_id="SG-UNI-002",
                        scanner=self.name,
                        severity=Severity.CRITICAL,
                        title="BiDi override control character detected (Trojan Source)",
                        description=(
                            f"Found {len(bidi_hits)} bidirectional control character(s) "
                            f"({', '.join(codepoints)}) capable of visually reversing code."
                        ),
                        file_path=scanned_file.rel_path,
                        line_number=line_num,
                        snippet=make_snippet(_escape_invisible(line)),
                        remediation="Remove all BiDi override and isolate control characters.",
                        metadata={"codepoints": codepoints, "count": len(bidi_hits)},
                    )
                )

            # SG-UNI-003: High-density Base64 or hex blobs (>64 chars).
            has_decode_context = bool(_DECODE_CONTEXT_RE.search(line))
            hex_spans: list[tuple[int, int]] = []

            for hex_match in _HEX_BLOB_RE.finditer(line):
                token = hex_match.group(1)
                if len(token) < 66 and len(token) % 2 != 0:
                    continue
                entropy = _shannon_entropy(token)
                if entropy < 2.5:
                    continue
                hex_spans.append(hex_match.span(1))
                severity = Severity.CRITICAL if has_decode_context else Severity.HIGH
                findings.append(
                    Finding(
                        rule_id="SG-UNI-003",
                        scanner=self.name,
                        severity=severity,
                        title="Encoded hex payload detected",
                        description=(
                            f"Found a {len(token)}-character hex-encoded blob "
                            f"(entropy {entropy:.2f})."
                        ),
                        file_path=scanned_file.rel_path,
                        line_number=line_num,
                        snippet=make_snippet(line),
                        remediation="Replace opaque hex blobs with auditable plain text or code.",
                        metadata={
                            "encoding": "hex",
                            "length": len(token),
                            "entropy": round(entropy, 2),
                            "decode_context": has_decode_context,
                        },
                    )
                )

            for b64_match in _BASE64_BLOB_RE.finditer(line):
                start, end = b64_match.span(1)
                if any(start >= hs and end <= he for hs, he in hex_spans):
                    continue
                token = b64_match.group(1)
                entropy = _shannon_entropy(token)
                if entropy < 3.5 or _char_class_count(token) < 2:
                    continue
                suspicious_payload, marker = _inspect_base64_payload(token)
                severity = (
                    Severity.CRITICAL
                    if (suspicious_payload or has_decode_context)
                    else Severity.HIGH
                )
                metadata: dict[str, object] = {
                    "encoding": "base64",
                    "length": len(token),
                    "entropy": round(entropy, 2),
                    "decode_context": has_decode_context,
                }
                if marker is not None:
                    metadata["matched_marker"] = marker
                findings.append(
                    Finding(
                        rule_id="SG-UNI-003",
                        scanner=self.name,
                        severity=severity,
                        title="Encoded Base64 payload detected",
                        description=(
                            f"Found a {len(token)}-character Base64-encoded blob "
                            f"(entropy {entropy:.2f})."
                        ),
                        file_path=scanned_file.rel_path,
                        line_number=line_num,
                        snippet=make_snippet(line),
                        remediation=(
                            "Remove obfuscated Base64 payloads and replace with plain auditable "
                            "instructions or code."
                        ),
                        metadata=metadata,
                    )
                )

        return findings
