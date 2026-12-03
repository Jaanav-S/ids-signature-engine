# snort-lite

A small intrusion detection engine that reads Snort-style rules and matches
them against packet records. It's meant for learning how signature IDS
engines work, and for testing rules offline against captured traffic.

## Rule format

```
alert tcp $EXTERNAL_NET any -> $HOME_NET 80 (msg:"Path traversal attempt"; content:"../"; content:"/etc/passwd"; distance:0; nocase; sid:100001; rev:1;)
```

**Header:** action, protocol (`tcp`, `udp`, `icmp`, `ip`), source address and
port, direction (`->` or `<>`), destination address and port. Addresses can
be `any`, a CIDR, a `[list]`, a `$VARIABLE`, or negated with `!`. Ports can
be `any`, `80`, `1024:`, `:1023`, `8000:8100` or a `[list]`.

**Options:**

| Option | Meaning |
|---|---|
| `content:"..."` | Bytes that must appear; `|0d 0a|` writes hex bytes |
| `nocase` | Previous content is case-insensitive |
| `offset` / `depth` | Where in the payload the content may start / how far to search |
| `distance` / `within` | Position relative to the end of the previous content match |
| `pcre:"/re/flags"` | Regular expression (`i`, `s`, `m` flags) |
| `dsize` | Payload size, e.g. `dsize:>500` |
| `msg`, `sid`, `rev`, `classtype` | Metadata |

## Usage

```python
from ids import Engine, Packet

engine = Engine.from_text(open("local.rules").read(), variables={"HOME_NET": "10.0.0.0/8"})
alerts = engine.match(Packet("tcp", "203.0.113.5", 51515, "10.0.0.8", 80, b"GET /../../etc/passwd"))
```

## Content matching

Contents are matched in order. Each one remembers where it ended, and
`distance`/`within` are measured from there, which is how a rule says "B
comes after A, within 20 bytes".

## Tests

```
python -m pytest
```
