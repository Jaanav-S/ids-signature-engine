"""A small Snort-style signature engine."""

import ipaddress
import re
from dataclasses import dataclass, field

HEADER = re.compile(
    r"^(?P<action>alert|log|pass|drop)\s+(?P<proto>tcp|udp|icmp|ip)\s+(?P<src>\S+)\s+(?P<sport>\S+)\s+"
    r"(?P<dir>->|<>)\s+(?P<dst>\S+)\s+(?P<dport>\S+)\s*\((?P<options>.*)\)\s*$",
    re.I,
)


class RuleError(ValueError):
    pass


@dataclass
class Packet:
    proto: str
    src: str
    sport: int
    dst: str
    dport: int
    payload: bytes = b""


@dataclass
class Content:
    pattern: bytes
    nocase: bool = False
    offset: int | None = None
    depth: int | None = None
    distance: int | None = None
    within: int | None = None


@dataclass
class Rule:
    action: str
    proto: str
    src: object
    sport: object
    bidirectional: bool
    dst: object
    dport: object
    msg: str = ""
    sid: int = 0
    rev: int = 1
    classtype: str = ""
    contents: list = field(default_factory=list)
    pcres: list = field(default_factory=list)
    dsize: tuple | None = None
    text: str = ""


def parse_content(value):
    """Decode a content string, including |hex bytes| sections."""
    out = bytearray()
    for i, part in enumerate(re.split(r"\|", value)):
        if i % 2:
            out += bytes.fromhex(part.replace(" ", ""))
        else:
            out += part.replace('\\"', '"').replace("\\;", ";").replace("\\\\", "\\").encode()
    return bytes(out)


def split_options(text):
    """Split 'a:1; b:"x;y"; c;' on semicolons that aren't inside quotes."""
    options, buf, quoted, escaped = [], "", False, False
    for ch in text:
        if escaped:
            buf += ch
            escaped = False
        elif ch == "\\":
            buf += ch
            escaped = True
        elif ch == '"':
            quoted = not quoted
            buf += ch
        elif ch == ";" and not quoted:
            if buf.strip():
                options.append(buf.strip())
            buf = ""
        else:
            buf += ch
    if buf.strip():
        options.append(buf.strip())
    return options


def parse_addresses(spec, variables):
    """Return (negated, [networks]) or None for 'any'."""
    spec = spec.strip()
    negated = spec.startswith("!")
    spec = spec.lstrip("!")
    if spec.startswith("$"):
        name = spec[1:]
        if name not in variables:
            raise RuleError(f"undefined variable ${name}")
        return parse_addresses(("!" if negated else "") + variables[name], variables)
    if spec == "any":
        return (True, []) if negated else None
    items = spec.strip("[]").split(",")
    return negated, [ipaddress.ip_network(item.strip(), strict=False) for item in items]


def parse_ports(spec):
    spec = spec.strip()
    negated = spec.startswith("!")
    spec = spec.lstrip("!")
    if spec == "any":
        return None
    ranges = []
    for item in spec.strip("[]").split(","):
        if ":" in item:
            lo, hi = item.split(":")
            ranges.append((int(lo or 0), int(hi or 65535)))
        else:
            ranges.append((int(item), int(item)))
    return negated, ranges
