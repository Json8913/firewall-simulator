from dataclasses import replace

import pytest

import firewall_simulator as firewall


def packet(source="192.168.1.25", protocol="tcp", port=443):
    return {"source": source, "protocol": protocol, "destination_port": port}


def test_allow_https_from_lab_subnet():
    assert firewall.decide(packet()) == ("ALLOW", "HTTPS from trusted lab subnet", "2")


def test_blocked_host_overrides_subnet_allow():
    action, reason, rule = firewall.decide(packet(source="192.168.1.50"))
    assert (action, rule) == ("DENY", "1")
    assert reason == "blocked lab host"


@pytest.mark.parametrize("source,protocol,port", [
    ("10.0.0.8", "udp", 53),
    ("192.168.1.25", "tcp", 8080),
    ("192.168.1.25", "udp", 443),
])
def test_unmatched_traffic_is_denied(source, protocol, port):
    assert firewall.decide(packet(source, protocol, port)) == ("DENY", "default deny", "default")


def test_ssh_rule():
    assert firewall.decide(packet(port=22))[0] == "ALLOW"


def test_rule_order_is_first_match(monkeypatch):
    initial = firewall.Rule("deny", "192.168.1.0/24", "tcp", 443, "temporary block")
    monkeypatch.setattr(firewall, "RULES", [initial, *firewall.RULES])
    assert firewall.decide(packet()) == ("DENY", "temporary block", "1")


def test_rule_protocol_and_port_match():
    rule = firewall.Rule("allow", "192.168.1.0/24", "tcp", 443, "test")
    assert rule.matches(packet())
    assert not rule.matches(packet(protocol="udp"))
    assert not rule.matches(packet(port=80))
