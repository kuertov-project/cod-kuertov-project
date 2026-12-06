# -*- coding: utf-8 -*-
"""Ремонт кеша: записи с причиной "XrayStartError: ..." вычищаются при открытии БД.

Регрессия прогона 06.12.2026: старый код пометил ~1900 живых ссылок мёртвыми
(fatal=True), потому что xray не поднялся на перегруженном ПК. Теперь такой
мусс вычищается автоматически при каждом запуске, ссылки снова проверяются.
"""
import pytest

from kuertov.storage import DeadCache


def test_purges_xray_start_errors(tmp_path):
    db = str(tmp_path / "cache.db")
    s1 = DeadCache(db, 30.0)
    s1.mark_dead("k1", "XrayStartError: ")
    s1.mark_dead("k2", "L7: timeout")
    assert s1.is_dead("k1") and s1.is_dead("k2")
    # свежая база: чистить ещё нечего
    assert s1.purged_start_errors == 0

    # повторное открытие: запись XrayStartError вычищается, обычная остаётся
    s2 = DeadCache(db, 30.0)
    assert s2.purged_start_errors == 1
    assert not s2.is_dead("k1")
    assert s2.is_dead("k2")


def test_purge_keeps_other_reasons(tmp_path):
    db = str(tmp_path / "cache.db")
    s1 = DeadCache(db, 30.0)
    s1.mark_dead("a", "DNS: nxdomain (NXDOMAIN)", fatal=True)
    s1.mark_dead("b", "XrayStartError: ConnectionError")
    s1.mark_dead("c", "L4: tcp нет соединения")
    s2 = DeadCache(db, 30.0)
    assert s2.purged_start_errors == 1
    assert s2.is_dead("a") and s2.is_dead("c")
    assert not s2.is_dead("b")
