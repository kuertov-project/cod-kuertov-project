# -*- coding: utf-8 -*-
"""Тесты юнитов pipeline: скоринг, имена, режимы --wl-match, запись подписки."""
import json
import os
import time

from kuertov import pipeline


class TestScore:
    NOW = 1_000_000.0

    def test_no_stats(self):
        assert pipeline.score_of(None, self.NOW) == -1.0

    def test_never_ok(self):
        assert pipeline.score_of({"oks": 0, "checks": 5}, self.NOW) == -1.0

    def test_fresh_fast(self):
        st = {"oks": 10, "checks": 10, "last_ok": self.NOW, "ewma": 100.0, "streak": 5}
        sc = pipeline.score_of(st, self.NOW)
        assert 0.0 < sc <= 1.6

    def test_stale_slow_scores_lower(self):
        fresh = {"oks": 10, "checks": 10, "last_ok": self.NOW, "ewma": 100.0, "streak": 5}
        stale = {"oks": 10, "checks": 10, "last_ok": self.NOW - 48 * 3600, "ewma": 3000.0, "streak": 0}
        assert pipeline.score_of(stale, self.NOW) < pipeline.score_of(fresh, self.NOW)


class TestSanitizeName:
    def test_url_becomes_server(self):
        assert pipeline._sanitize_name("https://t.me/chan") == "Server"

    def test_domain_becomes_server(self):
        assert pipeline._sanitize_name("example.com") == "Server"

    def test_normal_name_kept(self):
        assert pipeline._sanitize_name("Германия - Франкфурт") == "Германия - Франкфурт"

    def test_long_name_truncated(self):
        out = pipeline._sanitize_name("x" * 80)
        assert len(out) <= 40

    def test_empty_fallback(self):
        assert pipeline._sanitize_name("   ") == "Server"


class TestRenumber:
    def test_duplicates_numbered(self):
        assert pipeline._renumber(["A", "A", "B"]) == ["A", "A 2", "B"]

    def test_unique_untouched(self):
        assert pipeline._renumber(["A", "B"]) == ["A", "B"]


class TestStrictLoose:
    def test_subnet_default(self):
        strict, loose = pipeline._strict_loose("subnet")
        assert strict == {"port", "ip"}
        assert "cidr" in loose and "sni" in loose
        # главное исправление: RU-признаки теперь спорные, а не публикуются
        assert "ru_asn" in loose and "ru_cc" in loose

    def test_port_mode(self):
        strict, loose = pipeline._strict_loose("port")
        assert strict == {"port"}
        assert "ip" in loose

    def test_unknown_mode_falls_back(self):
        strict, _ = pipeline._strict_loose("no-such-mode")
        assert strict == {"port", "ip"}


class TestSniAndChain:
    def test_sni_hosts_from_query(self):
        link = "vless://uid@h.com:443?sni=a.com&host=b.com&sni=1.2.3.4"
        hosts = pipeline._sni_hosts(link, {})
        assert "a.com" in hosts and "b.com" in hosts
        assert "1.2.3.4" not in hosts  # IP в SNI не годится

    def test_chain_hops(self):
        link = "vless://uid@h.com:443?chain=US,DE&via=NL"
        assert pipeline._chain_hops(link, {}) == ["US", "DE", "NL"]

    def test_chain_from_object(self):
        ob = {"chain": ["US"]}
        assert pipeline._chain_hops("vless://uid@h.com:443", ob) == ["US"]


class TestWriteSub:
    ROWS_META = ("ms", "link", "ob", "key")

    def test_writes_four_files(self, tmp_path):
        os.chdir(tmp_path)
        ob = {"protocol": "vless", "settings": {"vnext": [{"address": "h.com", "port": 1}]}},
        rows = [(10, "vless://uid@h.com:443", ob[0], "k1")]
        names = ["Имя 1"]
        written = pipeline.write_sub("sub_test", rows, names, False, {})
        assert len(written) == 4
        for f in written:
            assert os.path.isfile(f)
        body = open("sub_test.txt", encoding="utf-8").read().strip().splitlines()
        assert body[0].startswith("vless://uid@h.com:443#")
        js = json.load(open("sub_test.json", encoding="utf-8"))
        assert js[0]["name"] == "Имя 1"
        assert js[0]["ms"] == 10

    def test_empty_rows(self, tmp_path):
        os.chdir(tmp_path)
        written = pipeline.write_sub("sub_empty", [], [], False, {})
        assert os.path.isfile("sub_empty.txt")
        assert open("sub_empty.txt", encoding="utf-8").read() == ""
        # b64 от пустого тела — пустая строка, но файл создаётся
        assert open("sub_empty_b64.txt", encoding="utf-8").read().strip() == ""

    def test_header_in_report(self, tmp_path):
        # диагностика БС попадает первой строкой в отчёт
        os.chdir(tmp_path)
        pipeline.write_sub("sub_hdr", [], [], True, {},
                           header="БС: 5 IP, 4 IP:порт, 3 /24, RU-ASN 2 (режим subnet)")
        rep = open("sub_hdr_report.txt", encoding="utf-8").read().splitlines()
        assert rep[0] == "БС: 5 IP, 4 IP:порт, 3 /24, RU-ASN 2 (режим subnet)"
        assert rep[1] == "sub_hdr: 0 серверов"

    def test_no_header_keeps_old_format(self, tmp_path):
        os.chdir(tmp_path)
        pipeline.write_sub("sub_nohdr", [], [], True, {})
        assert open("sub_nohdr_report.txt", encoding="utf-8").read() == "sub_nohdr: 0 серверов\n"


class TestDefaults:
    def test_units_are_hours_and_days(self):
        # регрессионный тест на главные баги юнитов
        assert pipeline._DEFAULTS["wl_ttl"] == 24.0      # часы, было 3600
        assert pipeline._DEFAULTS["dead_ttl"] == 3.0     # дни, было 604800
        assert pipeline._DEFAULTS["dead_after"] == 1
        assert pipeline._DEFAULTS["tcp_timeout"] == 6.0
        assert pipeline._DEFAULTS["confirm"] == 3

    def test_with_defaults_fills_missing(self):
        class NS:
            pass
        a = pipeline._with_defaults(NS())
        assert a.workers == 64
        assert a.wl_match == "subnet"


class TestStages:
    def test_stage_counters(self):
        pipeline.reset_stages()
        pipeline.stage_inc("x")
        pipeline.stage_inc("x", 4)
        assert pipeline.stages()["x"] == 5
        pipeline.reset_stages()
        assert pipeline.stages() == {}
