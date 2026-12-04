# -*- coding: utf-8 -*-
"""Тесты kuertov.links: парсинг ссылок, base64, extract_links, конвертация."""
import base64
import json

import pytest

from kuertov import links


def vmess_b64(d):
    return base64.b64encode(json.dumps(d).encode()).decode()


class TestCleanHost:
    def test_ipv6_brackets(self):
        assert links.clean_host("[2001:db8::1]") == "2001:db8::1"

    def test_trailing_dot(self):
        assert links.clean_host("example.com.") == "example.com"

    def test_space_rejected(self):
        assert links.clean_host("exa mple.com") is None

    def test_label_edge_dash_rejected(self):
        assert links.clean_host("-bad.example.com") is None

    def test_empty(self):
        assert links.clean_host("") is None
        assert links.clean_host(None) is None


class TestB64:
    def test_standard(self):
        assert links.b64_any("aGVsbG8=") == "hello"

    def test_urlsafe(self):
        raw = base64.urlsafe_b64encode("привет-data".encode()).decode()
        assert links.b64_any(raw) == "привет-data"

    def test_no_padding(self):
        assert links.b64_any("aGVsbG8") == "hello"

    def test_invalid_raises_skip(self):
        # декодируется в байты, которые не являются валидным UTF-8
        with pytest.raises(links.Skip):
            links.b64_any("ab@cd")

    def test_looks_b64_gates_garbage(self):
        # мусор до b64_any не доходит: looks_b64 отфильтровывает
        assert links.looks_b64("%%%%%%") is False
        assert links.looks_b64("YWVzLTI1Ni1nY206cGFzcw==") is True


class TestParseLinkVless:
    LINK = ("vless://11111111-2222-3333-4444-555555555555@example.com:443"
            "?type=ws&security=tls&sni=sni.example.com&host=h.example.com&path=%2Fws")

    def test_basic(self):
        ob = links.parse_link(self.LINK)
        assert ob["protocol"] == "vless"
        v = ob["settings"]["vnext"][0]
        assert v["address"] == "example.com"
        assert v["port"] == 443
        assert v["users"][0]["id"].startswith("1111")

    def test_stream(self):
        st = links.parse_link(self.LINK)["streamSettings"]
        assert st["method"] == "websocket"
        assert st["security"] == "tls"
        assert st["tlsSettings"]["serverName"] == "sni.example.com"
        assert st["wsSettings"]["path"] == "/ws"

    def test_no_id_rejected(self):
        with pytest.raises(links.Skip):
            links.parse_link("vless://@example.com:443")

    def test_bad_port_rejected(self):
        with pytest.raises(links.Skip):
            links.parse_link("vless://uid@example.com:70000")

    def test_reality_requires_pbk(self):
        with pytest.raises(links.Skip):
            links.parse_link("vless://uid@example.com:443?security=reality")


class TestParseLinkVmess:
    def test_json_base64(self):
        d = {"add": "1.2.3.4", "port": "443", "id": "uid-1", "net": "ws",
             "tls": "tls", "host": "h.com", "path": "/p", "ps": "name"}
        ob = links.parse_link("vmess://" + vmess_b64(d))
        assert ob["protocol"] == "vmess"
        assert ob["settings"]["vnext"][0]["address"] == "1.2.3.4"
        assert ob["streamSettings"]["method"] == "websocket"

    def test_grpc(self):
        d = {"add": "1.2.3.4", "port": 443, "id": "uid", "net": "grpc", "path": "svc"}
        ob = links.parse_link("vmess://" + vmess_b64(d))
        assert ob["streamSettings"]["grpcSettings"]["serviceName"] == "svc"

    def test_not_json_rejected(self):
        with pytest.raises(links.Skip):
            links.parse_link("vmess://" + vmess_b64(["not", "a", "dict"]))


class TestParseLinkTrojan:
    def test_basic(self):
        ob = links.parse_link("trojan://pass-word@1.2.3.4:443?security=tls&sni=x.com#t")
        assert ob["protocol"] == "trojan"
        assert ob["settings"]["password"] == "pass-word"
        assert ob["streamSettings"]["security"] == "tls"

    def test_no_password_rejected(self):
        with pytest.raises(links.Skip):
            links.parse_link("trojan://@1.2.3.4:443")


class TestParseLinkSS:
    def test_sip002_plain_userinfo(self):
        ob = links.parse_link("ss://aes-256-gcm:secret@1.2.3.4:8388#s")
        assert ob["protocol"] == "shadowsocks"
        assert ob["settings"]["method"] == "aes-256-gcm"
        assert ob["settings"]["password"] == "secret"

    def test_sip002_b64_userinfo(self):
        ui = base64.b64encode(b"aes-256-gcm:secret").decode()
        ob = links.parse_link("ss://%s@1.2.3.4:8388" % ui)
        assert ob["settings"]["password"] == "secret"

    def test_legacy_b64(self):
        body = base64.b64encode(b"aes-256-gcm:secret@1.2.3.4:8388").decode()
        ob = links.parse_link("ss://" + body)
        assert ob["settings"]["port"] == 8388

    def test_plugin_rejected(self):
        with pytest.raises(links.Skip):
            links.parse_link("ss://aes-256-gcm:p@1.2.3.4:8388?plugin=obfs-local%3Bobfs=http")

    def test_none_method_rejected(self):
        with pytest.raises(links.Skip):
            links.parse_link("ss://none:pw@1.2.3.4:8388")


class TestParseLinkHysteria2:
    def test_basic(self):
        ob = links.parse_link("hysteria2://authstr@1.2.3.4:443?sni=x.com&alpn=h3#h")
        assert ob["protocol"] == "hysteria"
        assert ob["settings"]["version"] == 2
        assert ob["streamSettings"]["hysteriaSettings"]["auth"] == "authstr"

    def test_obfs_rejected(self):
        with pytest.raises(links.Skip):
            links.parse_link("hysteria2://a@1.2.3.4:443?obfs=salamander")

    def test_hy2_alias(self):
        ob = links.parse_link("hy2://authstr@1.2.3.4:443")
        assert ob["protocol"] == "hysteria"


class TestParseLinkRejects:
    @pytest.mark.parametrize("link", [
        "tuic://u@h:443",
        "happ://ab12",
        "foo://bar",
        "just text",
        "vless://uid@example.com:443?type=masque",
    ])
    def test_skip(self, link):
        with pytest.raises(links.Skip):
            links.parse_link(link)

    def test_too_long_rejected(self):
        with pytest.raises(links.Skip):
            links.parse_link("ss://aes-256-gcm:p@1.2.3.4:8388#" + "x" * 3000)


class TestHelpers:
    def test_server_addr(self):
        ob = links.parse_link("vless://uid@host.com:1234")
        assert links.server_addr(ob) == ("host.com", 1234)

    def test_canonical_ignores_tag(self):
        a = links.parse_link("vless://uid@host.com:1234#tag1")
        b = links.parse_link("vless://uid@host.com:1234#tag2")
        assert links.canonical(a) == links.canonical(b)

    def test_to_legacy_reality(self):
        ob = links.parse_link("vless://uid@h.com:443?security=reality&pbk=PUBKEY&sid=abcd")
        lg = links.to_legacy(ob)
        rs = lg["streamSettings"]["realitySettings"]
        assert rs["publicKey"] == "PUBKEY"
        assert "password" not in rs
        # raw -> tcp: легаси-имя транспорта для xray
        assert lg["streamSettings"]["network"] == "tcp"

    def test_set_remark_plain(self):
        out = links.set_remark("vless://uid@h.com:443", "имя")
        assert out.endswith("#" + links.quote("имя", safe=""))

    def test_set_remark_vmess(self):
        d = {"add": "1.2.3.4", "port": 1, "id": "u", "ps": "old"}
        out = links.set_remark("vmess://" + vmess_b64(d), "новое")
        pad = "=" * (-len(out[8:]) % 4)
        assert json.loads(base64.b64decode(out[8:] + pad))["ps"] == "новое"


class TestExtractLinks:
    def test_plain_lines(self):
        got, unsup = links.extract_links(
            "vless://uid@h.com:443#1\n# comment\n\ntrojan://p@h2.com:443#2")
        assert len(got) == 2
        assert unsup == 0

    def test_b64_subscription(self):
        text = base64.b64encode(
            b"vless://uid@h.com:443#x\nvmess://" + vmess_b64({"add": "1.1.1.1", "port": 1, "id": "u"}).encode()
        ).decode()
        got, _ = links.extract_links(text)
        assert len(got) == 2

    def test_unsupported_counted(self):
        got, unsup = links.extract_links("tuic://a@b:1\nvless://uid@h.com:443")
        assert len(got) == 1
        assert unsup == 1

    def test_recursion_depth(self):
        # base64, вложенный 5 раз подряд — должен остановиться по глубине
        text = "vless://uid@h.com:443"
        for _ in range(5):
            text = base64.b64encode(text.encode()).decode()
        got, _ = links.extract_links(text)
        assert got == []

    def test_content_hint(self):
        assert links.content_hint("") == "пустой ответ"
        assert links.content_hint("<!doctype html><html>") == "HTML"
