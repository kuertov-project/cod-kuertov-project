# -*- coding: utf-8 -*-
"""Юниты устойчивости к локальному сбою старта Xray.

Регрессия прогона 06.12.2026: xray не поднялся в 1925 проверках (перегрузка ПК),
а код помечал такие ссылки мёртвыми навсегда (fatal=True), включая все 28 живых
серверов на финальной перепроверке. Теперь: конфиг валиден -> без записи в кеш,
одна повторная попытка старта, сервер оставляется на перепроверке.
"""
import pytest

from kuertov import checker, pipeline
from kuertov import xray as X


class FakeStore:
    def __init__(self):
        self.dead = []
        self.stats = []
        self.alive = []

    def mark_dead(self, k, reason, fatal=False):
        self.dead.append((k, reason, fatal))

    def stats_update(self, k, ok, ms, ep, *a, **kw):
        self.stats.append((k, ok, ms, ep))

    def mark_alive(self, k):
        self.alive.append(k)


def _stub_net(monkeypatch):
    monkeypatch.setattr(checker, "dns_check", lambda ob: ("ok", ""))
    monkeypatch.setattr(checker, "tcp_alive", lambda h, p, t: True)


def _fail_start(tmp_path, log_text=""):
    d = tmp_path / "d1"
    d.mkdir(exist_ok=True)
    (d / "xray.log").write_text(log_text, encoding="utf-8")
    lf = open(d / "xray.log", "ab")
    return None, None, str(d), lf


@pytest.fixture
def ob():
    return {"protocol": "vless",
            "settings": {"vnext": [{"address": "1.2.3.4", "port": 443}]},
            "streamSettings": {"network": "tcp"}}


class TestStartFailNoPoison:
    def test_env_start_fail_not_cached(self, monkeypatch, tmp_path, ob):
        # xray не поднялся, конфиг валиден -> БЕЗ mark_dead (раньше fatal=True)
        _stub_net(monkeypatch)
        monkeypatch.setattr(X, "start", lambda *a, **kw: _fail_start(tmp_path))
        monkeypatch.setattr(X, "syntax_test", lambda *a, **kw: (True, ""))
        st = FakeStore()
        r = checker.check_one("x", "vless://u@1.2.3.4:443#t", ob, "k1", st,
                              2.0, 1.0, False, 1, "off", skip_cdn=True)
        assert r["stage"] == "network"
        assert r["reason"].startswith("XrayStartError")
        assert st.dead == [] and st.stats == []

    def test_env_start_fail_retries_then_ok(self, monkeypatch, tmp_path, ob):
        # первая попытка не поднялась, вторая удалась -> сервер жив
        _stub_net(monkeypatch)
        calls = {"n": 0}

        def start(*a, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                return _fail_start(tmp_path)
            d = tmp_path / "d2"
            d.mkdir(exist_ok=True)
            lf = open(d / "xray.log", "wb")
            return object(), 12345, str(d), lf

        monkeypatch.setattr(X, "start", start)
        monkeypatch.setattr(X, "syntax_test", lambda *a, **kw: (True, ""))
        monkeypatch.setattr(X, "proxies", lambda port: {"http": "socks5h://127.0.0.1:%d" % port})
        monkeypatch.setattr(checker, "l7",
                            lambda px, timeout=8.0, rounds=3, delay=0.5: (True, 10, 12, ""))
        st = FakeStore()
        r = checker.check_one("x", "vless://u@1.2.3.4:443#t", ob, "k2", st,
                              2.0, 1.0, False, 1, "off", skip_cdn=True)
        assert calls["n"] == 2
        assert r["ok"] is True
        assert st.alive == ["k2"]

    def test_broken_config_still_fatal(self, monkeypatch, tmp_path, ob):
        # битый конфиг (синтаксис не прошёл) -> по-прежнему fatal, как раньше
        _stub_net(monkeypatch)
        monkeypatch.setattr(X, "start", lambda *a, **kw: _fail_start(tmp_path))
        monkeypatch.setattr(X, "syntax_test", lambda *a, **kw: (False, "invalid address"))
        st = FakeStore()
        r = checker.check_one("x", "vless://u@1.2.3.4:443#t", ob, "k3", st,
                              2.0, 1.0, False, 1, "off", skip_cdn=True)
        assert r["stage"] == "config"
        assert st.dead and st.dead[0][2] is True


class TestRecheckEnvFail:
    def test_start_error_is_env_fail(self):
        assert pipeline._recheck_env_fail({"ok": False, "reason": "XrayStartError: "})
        assert pipeline._recheck_env_fail({"ok": False, "reason": "XrayStartError: panic"})

    def test_real_failure_is_not_env(self):
        assert not pipeline._recheck_env_fail({"ok": False, "reason": "L7: timeout"})
        assert not pipeline._recheck_env_fail({"ok": False, "reason": ""})
        assert not pipeline._recheck_env_fail({"ok": True, "reason": "XrayStartError: x"})
