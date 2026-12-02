import pytest

from ids import Engine, Packet, RuleError, find_contents, parse_content, parse_rule, Content

VARS = {"HOME_NET": "10.0.0.0/8", "EXTERNAL_NET": "!10.0.0.0/8"}
RULES = r"""
# demo rules
alert tcp $EXTERNAL_NET any -> $HOME_NET 80 (msg:"Path traversal"; content:"../"; content:"/etc/passwd"; distance:0; sid:1001;)
alert tcp any any -> $HOME_NET [80,8080] (msg:"SQLi union"; content:"union"; nocase; content:"select"; nocase; distance:1; within:20; sid:1002;)
alert udp any any -> any 53 (msg:"Long DNS query"; dsize:>200; sid:1003;)
alert tcp any any <> $HOME_NET 4444 (msg:"Suspicious port"; sid:1004;)
alert tcp any any -> any any (msg:"HTTP basic auth over cleartext"; content:"Authorization|3a| Basic"; pcre:"/^GET|^POST/"; sid:1005;)
"""


def sids(engine, packet):
    return [r.sid for r in engine.match(packet)]


engine = Engine.from_text(RULES, VARS)


def pkt(payload, proto="tcp", src="203.0.113.5", sport=51000, dst="10.0.0.8", dport=80):
    return Packet(proto, src, sport, dst, dport, payload)


def test_parse_header_and_metadata():
    rule = engine.rules[0]
    assert rule.msg == "Path traversal" and rule.sid == 1001 and len(rule.contents) == 2


def test_hex_content():
    assert parse_content("Authorization|3a| Basic") == b"Authorization: Basic"
    assert parse_content("|0d 0a 0d 0a|") == b"\r\n\r\n"


def test_relative_contents():
    assert sids(engine, pkt(b"GET /a/../../etc/passwd HTTP/1.1")) == [1001]
    assert sids(engine, pkt(b"GET /etc/passwd/../ HTTP/1.1")) == []


def test_negated_variable_source():
    assert sids(engine, pkt(b"GET /../etc/passwd", src="10.1.1.1")) == []


def test_nocase_and_within():
    assert 1002 in sids(engine, pkt(b"id=1 UNION ALL SELECT pass", dport=8080))
    assert 1002 not in sids(engine, pkt(b"union" + b"x" * 40 + b"select"))


def test_dsize_on_udp():
    assert sids(engine, pkt(b"a" * 300, proto="udp", dport=53)) == [1003]
    assert sids(engine, pkt(b"a" * 30, proto="udp", dport=53)) == []


def test_bidirectional_rule():
    assert 1004 in sids(engine, pkt(b"", src="10.0.0.8", sport=4444, dst="198.51.100.1", dport=50000))


def test_pcre_with_content():
    assert 1005 in sids(engine, pkt(b"GET / HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\n"))
    assert 1005 not in sids(engine, pkt(b"PUT / HTTP/1.1\r\nAuthorization: Basic x\r\n"))


def test_offset_and_depth():
    contents = [Content(b"MZ", offset=0, depth=2)]
    assert find_contents(contents, b"MZ\x90\x00")
    assert not find_contents(contents, b"xxMZ")


def test_backtracking_finds_later_occurrence():
    contents = [Content(b"a"), Content(b"b", distance=0, within=1)]
    assert find_contents(contents, b"a..ab")


def test_pass_rule_suppresses_alerts():
    e = Engine.from_text('pass tcp 10.0.0.99 any -> any any (msg:"scanner"; sid:1;)\n'
                         'alert tcp any any -> any any (msg:"all"; sid:2;)')
    assert sids(e, pkt(b"", src="10.0.0.99")) == []
    assert sids(e, pkt(b"", src="10.0.0.98")) == [2]


def test_rule_errors():
    with pytest.raises(RuleError):
        parse_rule("alert tcp any any -> any any (msg:\"no sid\";)")
    with pytest.raises(RuleError):
        parse_rule("alert tcp $NOPE any -> any any (sid:1;)")
    with pytest.raises(RuleError):
        parse_rule("not a rule")
