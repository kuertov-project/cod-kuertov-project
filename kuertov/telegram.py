import json, logging, os, re, time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from kuertov.config import TG_URLS, log
from kuertov import links

for name in ("telethon", "telethon.network", "telethon.client",
             "telethon.crypto", "telethon.extensions", "asyncio"):
    logging.getLogger(name).setLevel(logging.CRITICAL)

CFG = "tg_config.json"
SCHEME = re.compile(r"\b(?:vless|vmess|trojan|ss|ssr|hysteria2?|hy2|happ)://[^\s\"'<>\)\]]+", re.I)
URL = re.compile(r"https?://[^\s\"'<>\)\]]+", re.I)
NOISE = ("t.me", "youtu", "vk.com", "instagram", "twitter", "x.com", "tiktok", "boosty", "patreon",
         "google.", "apps.apple", "play.google")
HINTS = ("sub", "config", "key", "token", "subscribe", "raw", "gist", ".txt", ".json", ".b64")


def _cfg():
    try:
        with open(CFG, "r", encoding="utf-8-sig") as f:
            return json.load(f)
    except Exception:
        return {}


def is_tg_target(s):
    s = (s or "").strip().lower()
    return s.startswith("tg:") or s.startswith(("https://t.me/", "http://t.me/"))


def _session_path(cfg):
    return (cfg.get("session") or "kuertov") + ".session"


def probe_proxy(proxy, timeout=4.0):
    cfg = _cfg()
    api_id, api_hash = cfg.get("api_id"), cfg.get("api_hash")
    if not api_id or not api_hash:
        return False, None
    try:
        from telethon.sync import TelegramClient
        from telethon.sessions import StringSession
    except Exception:
        return False, None
    kw = {"connection_retries": 0, "request_retries": 0, "retry_delay": 0,
          "timeout": timeout, "auto_reconnect": False, "flood_sleep_threshold": 0}
    try:
        from python_socks import ProxyType
        kw["proxy"] = (ProxyType.SOCKS5, proxy[0], int(proxy[1]))
    except Exception:
        kw["proxy"] = ("socks5", proxy[0], int(proxy[1]))
    c = None
    t0 = time.perf_counter()
    try:
        c = TelegramClient(StringSession(), int(api_id), api_hash, **kw)
        c.connect()
        c.get_me()
        return True, int((time.perf_counter() - t0) * 1000)
    except Exception:
        return False, None
    finally:
        if c is not None:
            try:
                c.disconnect()
            except Exception:
                pass


def _subs(text):
    out = []
    for u in URL.findall(text or ""):
        u = u.rstrip(".,;:)]}\"'")
        try:
            h = (urlsplit(u).hostname or "").lower()
        except Exception:
            continue
        if not h or any(n in h for n in NOISE):
            continue
        low = u.lower()
        if "github.com" in h and "/raw/" not in low and "/releases/" not in low:
            continue
        if any(x in low for x in HINTS):
            out.append(u)
    return out


def _resolve(client, s):
    from telethon.tl.types import PeerChannel
    m = re.match(r"https?://t\.me/c/(\d+)", s, re.I)
    if m:
        return client.get_entity(PeerChannel(int(m.group(1)))), None
    m = re.match(r"https?://t\.me/([A-Za-z0-9_]+)", s, re.I)
    if m:
        return client.get_entity(m.group(1)), None
    if "/" in s:
        name, _, tid = s.partition("/")
        try:
            return client.get_entity(name.lstrip("@")), int(tid)
        except ValueError:
            return client.get_entity(name.lstrip("@")), None
    return client.get_entity(s.lstrip("@")), None


def _read(client, ent, topic, cutoff, limit, m):
    from telethon.errors import FloodWaitError
    texts = []
    offset = 0
    n = 0
    stop = False
    retry = 0
    while not stop:
        try:
            kw = {"limit": None, "offset_id": offset}
            if topic:
                kw["reply_to"] = topic
            for msg in client.iter_messages(ent, **kw):
                d = msg.date
                if d and d.tzinfo is None:
                    d = d.replace(tzinfo=timezone.utc)
                if d and d < cutoff:
                    stop = True
                    break
                n += 1
                offset = msg.id
                if msg.raw_text:
                    texts.append(msg.raw_text)
                for e in (msg.entities or []):
                    u = getattr(e, "url", None)
                    if u:
                        texts.append(u)
                if n % 100 == 0:
                    time.sleep(0.5)
                if n >= limit:
                    stop = True
                    break
            break
        except FloodWaitError as e:
            w = min(int(e.seconds) + 1, 120)
            retry += 1
            log("[!] Telegram FloodWait %ds" % w)
            if retry > 2:
                m["error"] = "flood"
                break
            time.sleep(w)
        except (TypeError, AttributeError) as e:
            m["error"] = "%s: %s" % (type(e).__name__, e)
            break
        except Exception as e:
            retry += 1
            m["error"] = type(e).__name__
            if retry > 2:
                break
            time.sleep(2 * retry)
    m["messages"] = n
    return texts


def fetch_tg(targets, days=7, limit=20000, proxy=None):
    cfg = _cfg()
    api_id, api_hash = cfg.get("api_id"), cfg.get("api_hash")
    cutoff = datetime.now(timezone.utc) - timedelta(days=int(days))
    out = {}
    urls = []
    seen_u = set()

    if not api_id or not api_hash:
        log("[!] Telegram: нет api_id/api_hash в %s" % CFG)
        return out
    try:
        from telethon.sync import TelegramClient
    except Exception as e:
        log("[!] telethon не установлен: %s" % type(e).__name__)
        return out

    sp = _session_path(cfg)
    if not os.path.isfile(sp):
        log("[!] Telegram: нет сессии %s. Авторизуйся один раз: python auth_qr.py" % sp)
        return out
    if os.path.getsize(sp) < 1000:
        log("[!] Telegram: сессия %s повреждена. Переавторизуйся: python auth_qr.py" % sp)
        return out

    try:
        kw = {"connection_retries": 1, "request_retries": 1, "retry_delay": 1,
              "timeout": 15, "flood_sleep_threshold": 120, "auto_reconnect": True}
        if proxy:
            try:
                from python_socks import ProxyType
                kw["proxy"] = (ProxyType.SOCKS5, proxy[0], int(proxy[1]))
            except Exception:
                kw["proxy"] = ("socks5", proxy[0], int(proxy[1]))
        client = TelegramClient(cfg.get("session") or "kuertov", int(api_id), api_hash, **kw)
    except Exception as e:
        log("[!] Telegram: клиент не создан (%s)" % type(e).__name__)
        return out

    ok_conn = False
    for attempt in range(1, 4):
        try:
            client.connect()
            if not client.is_user_authorized():
                log("[!] Telegram: сессия не авторизована. Запусти: python auth_qr.py")
                try:
                    client.disconnect()
                except Exception:
                    pass
                return out
            ok_conn = True
            log("[+] Telegram: соединение и авторизация ок (попытка %d)" % attempt)
            break
        except Exception as e:
            log("[!] Telegram: попытка %d оборвалась (%s)" % (attempt, type(e).__name__))
            try:
                client.disconnect()
            except Exception:
                pass
            time.sleep(2)
    if not ok_conn:
        log("[!] Telegram: туннель не держит соединение — каналы пропущены, сессия сохранена")
        return out

    try:
        client.get_dialogs(limit=300)
    except Exception:
        pass

    try:
        for t in targets:
            s = t[3:].strip() if t.lower().startswith("tg:") else t
            t0 = time.time()
            m = {"messages": 0, "error": None}
            texts = []
            try:
                ent, topic = _resolve(client, s)
                texts = _read(client, ent, topic, cutoff, limit, m)
            except Exception as e:
                m["error"] = "no_access:%s" % type(e).__name__
                log("[!] Telegram %s: %s — вступи этим аккаунтом" % (s[:50], type(e).__name__))
            joined = "\n".join(texts)
            raw = SCHEME.findall(joined)
            for ln in joined.splitlines():
                ln = ln.strip()
                if "://" not in ln and re.fullmatch(r"[A-Za-z0-9+/=_\-]{40,}", ln):
                    dec = links.try_b64(ln)
                    if dec:
                        raw += SCHEME.findall(dec)
                        joined += "\n" + dec
            for u in _subs(joined):
                if u not in seen_u and len(urls) < 300:
                    seen_u.add(u)
                    urls.append(u)
            uniq = []
            seen = set()
            for l in raw:
                if l not in seen:
                    seen.add(l)
                    uniq.append(l)
            out[t] = "\n".join(uniq)
            log("[+] TG %-44s | соо %5d | ссылок %4d | %5.1fs%s" % (
                s[:44], m["messages"], len(uniq), time.time() - t0,
                " (%s)" % m["error"] if m["error"] else ""))
    finally:
        try:
            client.disconnect()
        except Exception:
            pass
    try:
        with open(TG_URLS, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(urls) + ("\n" if urls else ""))
    except Exception:
        pass
    log("[i] Telegram: URL-подписок найдено %d" % len(urls))
    return out