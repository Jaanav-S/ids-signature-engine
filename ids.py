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


def parse_rule(text, variables=None):
    match = HEADER.match(text.strip())
    if not match:
        raise RuleError(f"cannot parse rule header: {text[:60]}")
    variables = variables or {}
    rule = Rule(match["action"].lower(), match["proto"].lower(),
                parse_addresses(match["src"], variables), parse_ports(match["sport"]),
                match["dir"] == "<>", parse_addresses(match["dst"], variables), parse_ports(match["dport"]), text=text)
    for option in split_options(match["options"]):
        key, _, value = option.partition(":")
        key, value = key.strip().lower(), value.strip()
        unquoted = value[1:-1] if value.startswith('"') and value.endswith('"') else value
        if key == "msg":
            rule.msg = unquoted
        elif key == "sid":
            rule.sid = int(value)
        elif key == "rev":
            rule.rev = int(value)
        elif key == "classtype":
            rule.classtype = value
        elif key == "content":
            rule.contents.append(Content(parse_content(unquoted)))
        elif key in ("nocase", "offset", "depth", "distance", "within"):
            if not rule.contents:
                raise RuleError(f"{key} must follow a content option")
            if key == "nocase":
                rule.contents[-1].nocase = True
            else:
                setattr(rule.contents[-1], key, int(value))
        elif key == "pcre":
            m = re.match(r"^/(.*)/([ismx]*)$", unquoted, re.S)
            if not m:
                raise RuleError(f"bad pcre: {unquoted}")
            flags = sum({"i": re.I, "s": re.S, "m": re.M, "x": re.X}[f] for f in m.group(2))
            rule.pcres.append(re.compile(m.group(1).encode(), flags))
        elif key == "dsize":
            m = re.match(r"^([<>]?)(\d+)(?:<>(\d+))?$", value)
            rule.dsize = (m.group(1), int(m.group(2)), int(m.group(3)) if m.group(3) else None)
    if not rule.sid:
        raise RuleError("rule has no sid")
    return rule


def address_matches(spec, ip):
    if spec is None:
        return True
    negated, networks = spec
    addr = ipaddress.ip_address(ip)
    hit = any(addr in net for net in networks)
    return hit != negated


def port_matches(spec, port):
    if spec is None:
        return True
    negated, ranges = spec
    return any(lo <= port <= hi for lo, hi in ranges) != negated


def find_contents(contents, payload):
    """Match contents in order, honouring offset/depth/distance/within."""
    def search(i, prev_end):
        if i == len(contents):
            return True
        c = contents[i]
        hay = payload.lower() if c.nocase else payload
        needle = c.pattern.lower() if c.nocase else c.pattern
        if c.distance is not None or c.within is not None:
            start = prev_end + (c.distance or 0)
            end = prev_end + c.within + (c.distance or 0) if c.within is not None else len(hay)
        else:
            start = c.offset or 0
            end = start + c.depth if c.depth is not None else len(hay)
        pos = hay.find(needle, max(start, 0))
        while pos != -1 and pos + len(needle) <= end:
            if search(i + 1, pos + len(needle)):
                return True
            pos = hay.find(needle, pos + 1)
        return False

    return search(0, 0)


def dsize_matches(dsize, size):
    if dsize is None:
        return True
    op, a, b = dsize
    if b is not None:
        return a < size < b
    return {"<": size < a, ">": size > a, "": size == a}[op]


def header_matches(rule, p):
    if rule.proto != "ip" and rule.proto != p.proto.lower():
        return False
    forward = (address_matches(rule.src, p.src) and port_matches(rule.sport, p.sport)
               and address_matches(rule.dst, p.dst) and port_matches(rule.dport, p.dport))
    if forward or not rule.bidirectional:
        return forward
    return (address_matches(rule.src, p.dst) and port_matches(rule.sport, p.dport)
            and address_matches(rule.dst, p.src) and port_matches(rule.dport, p.sport))


class Engine:
    def __init__(self, rules):
        self.rules = rules

    @classmethod
    def from_text(cls, text, variables=None):
        rules = []
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                rules.append(parse_rule(line, variables))
        return cls(rules)

    def match(self, packet):
        alerts = []
        for rule in self.rules:
            if (header_matches(rule, packet) and dsize_matches(rule.dsize, len(packet.payload))
                    and find_contents(rule.contents, packet.payload)
                    and all(r.search(packet.payload) for r in rule.pcres)):
                if rule.action == "pass":
                    return []
                alerts.append(rule)
        return alerts
