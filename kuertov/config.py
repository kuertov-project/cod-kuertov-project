import os, sys, threading, time

# Корень проекта. По умолчанию — папка на уровень выше той, где лежит config.py
# (если config.py лежит прямо в корне проекта — оставь один os.path.dirname).
# Можно переопределить переменной окружения PARSER_ROOT.
ROOT = os.environ.get("PARSER_ROOT") or os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))


def p(name):
    """Абсолютный путь внутри ROOT (не зависит от текущей рабочей папки)."""
    return os.path.join(ROOT, name)


SOURCES = "sources.txt"
TG_SOURCES = "tg_sources.txt"
TG_URLS = "tg_urls.txt"
CACHE = "dead_cache.db"
OUT = "kuertov_sub"
METRICS = "parser_metrics.jsonl"
LTE_DEBUG = "lte_debug.txt"
LOG_FILE = "log.txt"

# Значения можно задать переменными окружения (удобно для CI),
# токен лучше не хранить в репозитории — см. moshub_token().
MOSHUB_CONFIG = "moshub_config.json"
MOSHUB_HOST = os.environ.get("MOSHUB_HOST", "https://hub.mos.ru")
MOSHUB_PROJECT = os.environ.get("MOSHUB_PROJECT", "")  # было "" — укажи проект
MOSHUB_BRANCH = os.environ.get("MOSHUB_BRANCH", "main")
MOSHUB_TOKEN_FILE = "moshub_token.txt"
REPO = MOSHUB_PROJECT
BRANCH = MOSHUB_BRANCH


def moshub_token():
    """Токен: сначала переменная MOSHUB_TOKEN, потом файл MOSHUB_TOKEN_FILE."""
    t = os.environ.get("MOSHUB_TOKEN", "").strip()
    if t:
        return t
    try:
        # utf-8-sig — на случай BOM, который добавляет Блокнот Windows
        with open(MOSHUB_TOKEN_FILE, encoding="utf-8-sig") as f:
            return f.read().strip()
    except OSError:
        return ""


MIN_XRAY = (26, 10, 31)  # v26.10.31 — экстренный security-релиз Xray-core (31.10.2026)
TRACE = "https://cp.cloudflare.com/cdn-cgi/trace"
GEN_PROBES = ("https://cp.cloudflare.com/generate_204",
              "https://www.gstatic.com/generate_204")
TG_WEB = ("https://t.me/", "https://web.telegram.org/")
TG_DC = ("149.154.167.50", "149.154.175.50", "91.108.56.130",
         "91.108.4.200", "91.108.8.100")
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
DOH_URL = "https://1.1.1.1/dns-query"
CDN_EXCLUDE_FILE = "cdn_exclude.txt"
RU_ASN_FILE = "ru_hosting_asn.txt"

SOURCE_TTL = 7 * 86400
SOFT_SOURCE_TTL = 86400
NET_SOURCE_TTL = 6 * 3600
GEO_TTL = 30 * 86400
TCP_CACHE_TTL = 300.0
MIN_HOST_INTERVAL = 0.25
HOST_COOLDOWN_SEC = 30.0

_STAGES = {}
_STAGES_LOCK = threading.Lock()
_LOG_LOCK = threading.Lock()


def stage_inc(name, n=1):
    with _STAGES_LOCK:
        _STAGES[name] = _STAGES.get(name, 0) + n


def stages():
    with _STAGES_LOCK:
        return dict(_STAGES)


def reset_stages():
    with _STAGES_LOCK:
        _STAGES.clear()


def _safe_print(s):
    # print не должен ронять поток: кириллица в консоли с ascii/cp1251,
    # закрытый stdout, BrokenPipe и т.п.
    try:
        print(s, flush=True)
    except UnicodeEncodeError:
        try:
            enc = getattr(sys.stdout, "encoding", None) or "ascii"
            print(s.encode(enc, "replace").decode(enc), flush=True)
        except Exception:
            pass
    except Exception:
        pass


_LOG_MAX = 5 * 1024 * 1024  # 5 МБ — дальше log.txt уезжает в log.txt.1


def log(m):
    now = time.localtime()
    s = "%s  %s" % (time.strftime("%H:%M:%S", now), m)
    # в файл пишем с датой — иначе записи за разные дни не различить
    fs = "%s  %s" % (time.strftime("%Y-%m-%d %H:%M:%S", now), m)
    with _LOG_LOCK:
        _safe_print(s)
        try:
            # ротация: иначе log.txt за несколько недель вырастает на сотни МБ
            if os.path.isfile(LOG_FILE) and os.path.getsize(LOG_FILE) > _LOG_MAX:
                try:
                    os.replace(LOG_FILE, LOG_FILE + ".1")
                except OSError:
                    pass
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(fs + "\n")
        except Exception:
            pass