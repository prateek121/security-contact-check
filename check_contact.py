#!/usr/bin/env python3
"""Check contact and expiration fields in a local plaintext security.txt file."""

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


FIELD = re.compile(r"([A-Za-z][A-Za-z0-9-]*):[ \t]*(.*)")
URI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.(?P<fraction>[0-9]+))?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


def valid_contact(value):
    """Perform basic URI checks without resolving the destination."""
    if not URI.fullmatch(value) or re.search(r"%(?![0-9A-Fa-f]{2})", value):
        return False
    try:
        parsed = urlsplit(value)
        if parsed.scheme in {"https", "http"}:
            # Accessing port also validates its syntax and range.
            _ = parsed.port
            return parsed.scheme == "https" and bool(parsed.hostname)
        if parsed.scheme == "mailto":
            return bool(parsed.path)
        return True
    except ValueError:
        return False


def check(content, now):
    findings = []
    contacts = 0
    expirations = 0

    def report(code, line, message):
        findings.append({"code": code, "line": line, "message": message})

    for line_no, raw in enumerate(content.split("\n"), 1):
        line = raw.removesuffix("\r")
        if not line.strip(" \t") or line.startswith("#"):
            continue
        match = FIELD.fullmatch(line)
        if not match:
            report("malformed-field", line_no, "Expected a field name followed by a colon.")
            continue
        name, value = match.groups()
        value = value.rstrip(" \t")
        if name.lower() == "contact":
            contacts += 1
            if not valid_contact(value):
                report("invalid-contact", line_no, "Provide an absolute contact URI. Web contacts must use HTTPS.")
        elif name.lower() == "expires":
            expirations += 1
            if expirations > 1:
                report("duplicate-expires", line_no, "Keep exactly one Expires field.")
            try:
                stamp = TIMESTAMP.fullmatch(value)
                if not stamp:
                    raise ValueError
                # Parse whole seconds separately to preserve arbitrary fractional precision.
                whole = re.sub(r"\.[0-9]+", "", value)
                expires = datetime.fromisoformat(re.sub(r"[Zz]$", "+00:00", whole))
                fraction = (stamp.group("fraction") or "").rstrip("0")
            except ValueError:
                report("invalid-expires", line_no, "Use a timestamp with a timezone, e.g. 2030-01-01T00:00:00Z.")
                continue
            now_second = now.replace(microsecond=0)
            now_fraction = f"{now.microsecond:06d}".rstrip("0")
            if expires < now_second or (expires == now_second and fraction <= now_fraction):
                report("expired", line_no, "The Expires timestamp has passed.")
    if not contacts:
        report("missing-contact", None, "Add at least one Contact field.")
    if not expirations:
        report("missing-expires", None, "Add an Expires field.")
    return findings


def as_of(value):
    try:
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
            raise ValueError
        return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected a calendar date in YYYY-MM-DD format") from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--json", action="store_true", help="emit machine-readable findings")
    parser.add_argument("--as-of", type=as_of, metavar="YYYY-MM-DD", help="evaluate at UTC midnight")
    args = parser.parse_args()
    try:
        content = args.file.read_bytes().decode("utf-8")
    except (OSError, UnicodeError) as exc:
        print(f"Cannot read UTF-8 input: {exc}", file=sys.stderr)
        return 2
    if content.startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
        print("Clear-signed documents are unsupported. Supply the plaintext content.", file=sys.stderr)
        return 2

    findings = check(content, args.as_of or datetime.now(timezone.utc))
    if args.json:
        print(json.dumps({"valid": not findings, "findings": findings}))
    elif findings:
        for finding in findings:
            line = finding["line"]
            prefix = f"line {line}: " if line is not None else ""
            print(f"{prefix}{finding['code']}: {finding['message']}")
    else:
        print("Contact and expiration checks passed.")
    return int(bool(findings))


if __name__ == "__main__":
    sys.exit(main())
