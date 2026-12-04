import argparse, os, sys, traceback
from kuertov.config import (SOURCES, TG_SOURCES, CACHE, OUT, MOSHUB_TOKEN_FILE,
                            MOSHUB_CONFIG, log)
from kuertov import pipeline, report, moshub


def build():
    p = argparse.ArgumentParser(description="kuertov parser")
    p.add_argument("cmd", nargs="?", default="run", choices=("run", "stats", "menu"))
    p.add_argument("--sources", default=SOURCES)
    p.add_argument("--tg-sources", default=TG_SOURCES)
    p.add_argument("--tg-limit", type=int, default=20000)
    p.add_argument("--tg-days", type=int, default=7)
    p.add_argument("--tg-proxy", default=None)
    p.add_argument("--tg-check", choices=("off", "any", "web", "dc", "both"), default="dc")
    p.add_argument("--no-whitelist", action="store_true")
    p.add_argument("--wl-match", choices=("port", "ip", "subnet"), default="subnet")
    p.add_argument("--wl-ttl", type=float, default=24.0)
    p.add_argument("--wl-file", default="whitelist_ips.txt")
    p.add_argument("--lte-name", default="LTE")
    p.add_argument("--out", default=OUT)
    p.add_argument("--xray", default=None)
    p.add_argument("--workers", type=int, default=64)
    p.add_argument("--src-workers", type=int, default=96)
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--tcp-timeout", type=float, default=6.0)
    p.add_argument("--confirm", type=int, default=3)
    p.add_argument("--recheck-delay", type=int, default=45)
    p.add_argument("--max-latency", type=int, default=2000)
    p.add_argument("--min-uptime", type=float, default=0.0)
    p.add_argument("--min-checks", type=int, default=1)
    p.add_argument("--fresh-minutes", type=int, default=30)
    p.add_argument("--per-endpoint", type=int, default=2)
    p.add_argument("--top", type=int, default=0)
    p.add_argument("--max", type=int, default=0)
    p.add_argument("--no-final-recheck", action="store_true")
    p.add_argument("--cache", default=CACHE)
    p.add_argument("--dead-ttl", type=float, default=3.0)
    p.add_argument("--dead-after", type=int, default=1)
    p.add_argument("--recheck-dead", action="store_true")
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--no-rename", action="store_true")
    p.add_argument("--no-geo", action="store_true")
    p.add_argument("--no-cdn", action="store_true")
    p.add_argument("--insecure-sources", action="store_true")
    p.add_argument("--no-push", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--skip-version-check", action="store_true")
    p.add_argument("--moshub-project", default=None, help="ID проекта на МосХаб")
    p.add_argument("--moshub-host", default=None)
    p.add_argument("--moshub-branch", default=None)
    p.add_argument("--moshub-token", default=None)
    return p


def _moshub_status():
    st = moshub.settings()
    tok = moshub.token()
    if not st["project"]:
        return "МосХаб: НЕ НАСТРОЕН — впиши project в %s" % MOSHUB_CONFIG
    if not tok:
        return "МосХаб: проект %s, но НЕТ ТОКЕНА в %s" % (st["project"], MOSHUB_TOKEN_FILE)
    return "МосХаб: проект %s, ветка %s — готов" % (st["project"], st["branch"])


def _run(p, extra, title):
    print("\n=== %s ===" % title, flush=True)
    a = p.parse_args(["run"] + extra)
    try:
        pipeline.run(a)
    except KeyboardInterrupt:
        log("[!] прервано пользователем")
    except SystemExit as e:
        log(str(e))
    except Exception as e:
        log("[!] сбой: %s: %s" % (type(e).__name__, e))
        tb = traceback.format_exc()
        # полный стек — иначе падение в проде не отладить
        log(tb[-2000:] if len(tb) > 2000 else tb)


def menu(p):
    while True:
        os.system("cls" if os.name == "nt" else "clear")
        print("=" * 64)
        print("  KUERTOV PARSER")
        print("  " + _moshub_status())
        print("=" * 64)
        print("  1. Проверка + отправка на МосХаб")
        print("  2. Проверка без отправки")
        print("  3. Перепроверка мёртвых (без отправки)")
        print("  4. Полная проверка: всё заново + отправка на МосХаб")
        print("  0. Выход")
        print("-" * 64)
        try:
            c = input("Выбор: ").strip()
        except (KeyboardInterrupt, EOFError):
            return 0
        if c in ("0", "", "q"):
            return 0
        if c == "1":
            _run(p, [], "ПРОВЕРКА + ОТПРАВКА НА МОСХАБ")
        elif c == "2":
            _run(p, ["--no-push"], "ПРОВЕРКА БЕЗ ОТПРАВКИ")
        elif c == "3":
            _run(p, ["--recheck-dead", "--no-push"], "ПЕРЕПРОВЕРКА МЁРТВЫХ")
        elif c == "4":
            _run(p, ["--recheck-dead"], "ПОЛНАЯ ПРОВЕРКА + ОТПРАВКА")
        else:
            continue
        try:
            input("\nEnter — в меню... ")
        except (KeyboardInterrupt, EOFError):
            return 0


def main():
    p = build()
    a = p.parse_args()
    if a.cmd == "menu":
        return menu(p)
    if a.cmd == "stats":
        report.stats(a.out)
        return 0
    return pipeline.run(a)


if __name__ == "__main__":
    sys.exit(main())