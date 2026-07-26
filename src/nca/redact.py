"""Secret obfuscation for Cisco IOS-XR and NX-OS configs."""

from __future__ import annotations

import re

# Placeholders keep structure while removing secret material.
PASSWORD = "<REDACTED:PASSWORD>"
SECRET = "<REDACTED:SECRET>"
KEY = "<REDACTED:KEY>"
COMMUNITY = "<REDACTED:COMMUNITY>"
PEM = "<REDACTED:PEM>"

# Order matters: more specific patterns first.
_LINE_RULES: list[tuple[re.Pattern[str], str]] = [
    # enable secret / enable password
    (
        re.compile(
            r"^(\s*enable\s+(?:secret|password)(?:\s+\d+)?\s+)\S+(.*)$",
            re.IGNORECASE,
        ),
        rf"\g<1>{SECRET}\2",
    ),
    # username ... password|secret [level] [type] VALUE
    (
        re.compile(
            r"^(\s*username\s+\S+.*\b(?:password|secret)(?:\s+\d+)?\s+)\S+(.*)$",
            re.IGNORECASE,
        ),
        rf"\g<1>{PASSWORD}\2",
    ),
    # snmp-server community WORD ...
    (
        re.compile(
            r"^(\s*snmp-server\s+community\s+)\S+(.*)$",
            re.IGNORECASE,
        ),
        rf"\g<1>{COMMUNITY}\2",
    ),
    # OSPF message-digest-key N md5 [type] VALUE
    (
        re.compile(
            r"^(\s*message-digest-key\s+\d+\s+md5(?:\s+\d+)?\s+)\S+(.*)$",
            re.IGNORECASE,
        ),
        rf"\g<1>{KEY}\2",
    ),
    # crypto isakmp / ikev2 key
    (
        re.compile(
            r"^(\s*crypto\s+(?:isakmp|ikev2)\s+key\s+)\S+(.*)$",
            re.IGNORECASE,
        ),
        rf"\g<1>{KEY}\2",
    ),
    # key-string / pre-shared-key [type] VALUE  (redact final token)
    (
        re.compile(
            r"^(\s*(?:key-string|pre-shared-key)\b.*\s)\S+(\s*)$",
            re.IGNORECASE,
        ),
        rf"\g<1>{KEY}\2",
    ),
    # tacacs-server / radius-server key / key 7 ...
    (
        re.compile(
            r"^(\s*(?:tacacs-server|radius-server|tacacs|radius)\s+.*\bkey(?:\s+\d+)?\s+)\S+(.*)$",
            re.IGNORECASE,
        ),
        rf"\g<1>{KEY}\2",
    ),
    # standalone " key 7 VALUE" / " key VALUE" under server groups
    (
        re.compile(r"^(\s*key(?:\s+\d+)?\s+)\S+(.*)$", re.IGNORECASE),
        rf"\g<1>{KEY}\2",
    ),
    # BGP / generic password / secret with optional encryption type
    (
        re.compile(
            r"^(\s*(?:password|secret)(?:\s+\d+)?\s+)\S+(.*)$",
            re.IGNORECASE,
        ),
        rf"\g<1>{PASSWORD}\2",
    ),
]

_PEM_BEGIN = re.compile(
    r"^-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----$"
)
_PEM_END = re.compile(r"^-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----$")


def redact_text(text: str) -> str:
    """Return config text with secrets replaced by stable placeholders."""
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    in_pem = False

    for line in lines:
        newline = ""
        body = line
        if line.endswith("\r\n"):
            newline = "\r\n"
            body = line[:-2]
        elif line.endswith("\n"):
            newline = "\n"
            body = line[:-1]
        elif line.endswith("\r"):
            newline = "\r"
            body = line[:-1]

        stripped = body.strip()
        if in_pem:
            if _PEM_END.match(stripped):
                in_pem = False
            out.append(f"{PEM}{newline}" if newline or body else PEM)
            continue
        if _PEM_BEGIN.match(stripped):
            in_pem = True
            out.append(f"{PEM}{newline}" if newline or body else PEM)
            continue

        redacted = body
        for pattern, repl in _LINE_RULES:
            new_val, n = pattern.subn(repl, redacted)
            if n:
                redacted = new_val
                break
        out.append(f"{redacted}{newline}")

    return "".join(out)


_SECRETISH_LINE = re.compile(
    r"(?i)^\s*(?:"
    r"username\b.*\b(?:password|secret)\b|"
    r"enable\s+(?:password|secret)\b|"
    r"snmp-server\s+community\b|"
    r"password\b|secret\b|"
    r"key-string\b|pre-shared-key\b|"
    r"(?:tacacs-server|radius-server)\b.*\bkey\b|"
    r"key\b|"
    r"crypto\s+(?:isakmp|ikev2)\s+key\b|"
    r"message-digest-key\b"
    r")"
)

_SECRET_VALUE = re.compile(
    r"(?i)(?:\b(?:password|secret|pre-shared-key|community|md5)\b|"
    r"(?<![-])\bkey(?:-string)?\b)"
    r"(?:\s+\d+)?\s+(?!<REDACTED:)(\S+)"
)

_VALUE_ALLOWLIST = {
    "7",
    "5",
    "0",
    "8",
    "9",
    "TYPE-6",
    "TYPE-7",
    "TYPE7",
    "RO",
    "RW",
    "GROUP",
    "USE-IPV4",
    "USE-IPV6",
    "ADDRESS",
}


def contains_plaintext_secrets(text: str) -> bool:
    """Heuristic check used by tests — true if common secret shapes remain."""
    if "-----BEGIN" in text and "PRIVATE KEY-----" in text:
        return True
    for line in text.splitlines():
        if not _SECRETISH_LINE.search(line):
            continue
        for match in _SECRET_VALUE.finditer(line):
            value = match.group(1)
            if value.startswith("<REDACTED:"):
                continue
            if value.upper() in _VALUE_ALLOWLIST:
                continue
            return True
    return False
