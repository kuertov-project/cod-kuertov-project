# -*- coding: utf-8 -*-
"""Тесты kuertov.whitelist: разбор YAML-списков и логика совпадений."""
from kuertov.whitelist import Whitelist, parse_pairs, net24, _split_hostport

YAML = """
- ip: "1.2.3.4"
  port: "443"
- ip: 5.6.7.8
  port: 80
- ip: 9.9.9.9
  # порт отсутствует — не должен попасть в пары
- unrelated: item
  port: 1234
"""


def make_wl():
    return Whitelist(
        pairs={("1.2.3.4", 443), ("2001:db8::1", 443)},
        cidrs={"10.0.0.0/8", "2a00::/12"},
        nets={"1.2.3"},
        ru_asn={12345},
    )


class TestParsePairs:
    def test_basic(self):
        pairs = parse_pairs(YAML)
        assert ("1.2.3.4", 443) in pairs
        assert ("5.6.7.8", 80) in pairs
        assert all(p is not None for _, p in pairs)

    def test_no_orphan_ports(self):
        # порт у элемента без ip не приписывается предыдущему ip
        pairs = parse_pairs(YAML)
        assert ("9.9.9.9", 1234) not in pairs
        assert len(pairs) == 2


class TestWhitelistMatch:
    def test_exact_pair(self):
        assert make_wl().match("1.2.3.4", 443) == "port"

    def test_exact_pair_ipv6_normalized(self):
        assert make_wl().match("2001:db8:0:0::1", 443) == "port"

    def test_ip_only(self):
        assert make_wl().match("1.2.3.4", 8443) == "ip"

    def test_cidr(self):
        assert make_wl().match("10.1.2.3", 1) == "cidr"
        assert make_wl().match("2a01::1", 1) == "cidr"

    def test_subnet24(self):
        assert make_wl().match("1.2.3.99", 1) == "subnet"

    def test_ru_asn(self):
        assert make_wl().match("8.8.8.8", 1, asn="AS12345") == "ru_asn"

    def test_ru_asn_int(self):
        assert make_wl().match("8.8.8.8", 1, asn=12345) == "ru_asn"

    def test_ru_cc(self):
        assert make_wl().match("8.8.8.8", 1, country="ru") == "ru_cc"

    def test_no_match(self):
        assert make_wl().match("8.8.8.8", 1) is None

    def test_bad_ip_no_crash(self):
        assert make_wl().match("not-an-ip", 1) is None

    def test_bad_port_no_crash(self):
        assert make_wl().match("1.2.3.4", None) == "ip"


class TestHelpers:
    def test_net24(self):
        assert net24("1.2.3.4") == "1.2.3"
        assert net24("2001:db8::1") is None
        assert net24("garbage") is None

    def test_split_hostport_v6(self):
        assert _split_hostport("[2001:db8::1]:443") == ("2001:db8::1", 443)

    def test_split_hostport_v4(self):
        assert _split_hostport("1.2.3.4:8388") == ("1.2.3.4", 8388)

    def test_split_hostport_no_port(self):
        assert _split_hostport("1.2.3.4")[1] is None
