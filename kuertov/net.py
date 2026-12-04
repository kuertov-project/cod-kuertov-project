import os, re, shutil, socket, threading, time
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED
from urllib.parse import urlsplit
import requests
from kuertov.config import (TG_URLS, SOURCE_TTL, SOFT_SOURCE_TTL, NET_SOURCE_TTL,
                            MIN_HOST_INTERVAL, HOST_COOLDOWN_SEC, TG_DC, log)
from kuertov import links, telegram, httputil

SUB_PROFILES = [
    {"user-agent": "Happ/4.8.0/Android/17921395329952009531", "x-device-locale": "ru",
     "x-hwid": "318aa84b01aa12a6", "x-device-os": "Android", "x-ver-os": "17",
     "x-device-model": "Pixel 6", "accept-encoding": "gzip"},
    {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
     "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Accept": "*/*"},
]
PROFILES_TRY = 2
FETCH_TIMEOUT = 5.0
CONNECT_TIMEOUT = 2.5
SRC_WORKERS = 96
TG_PROXY_FILE = "tg_proxy.txt"
TG_PROXY_CACHE = "tg_proxy_cache.txt"
TG_MIN_KBPS = 16
TG_TCP_BUDGET = 15
TG_TCP_WORKERS = 32
TG_TCP_TIMEOUT = 1.5
TG_MAX_PROBE = 120
TG_BOOTSTRAP_TIMEOUT = 20
TG_WORKERS = 8
TG_DIRECT_TIMEOUT = 1.0
TG_THROUGHPUT_SEC = 3.0
# DC-адреса Telegram — единственный источник правды в config.TG_DC (использует и checker).
# Здесь заранее превращаем строки в октеты для SOCKS5-коннекта (bytes(ip_bytes)).
TG_DC_BYTES = tuple(tuple(int(p) for p in ip.split(".")) for ip in TG_DC)
_LAST = {}
_COOL = {}
_LOCK = threading.Lock()


def _tcp_open(host, port, timeout=TG_TCP_TIMEOUT):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except Exception:
        return False


def _socks5_connect(local_port, ip_bytes, dst_port, timeout):
    s = None
    try:
        s = socket.create_connection(("127.0.0.1", int(local_port)), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        r = s.recv(2)
        if len(r) < 2 or r[0] != 0x05 or r[1] != 0x00:
            return False
        s.sendall(b"\x05\x01\x00\x01" + bytes(ip_bytes) + int(dst_port).to_bytes(2, "big"))
        head = s.recv(4)
        if len(head) < 4 or head[1] != 0x00:
            return False
        atyp = head[3]
        if atyp == 0x01:
            s.recv(6)
        elif atyp == 0x04:
            s.recv(18)
        elif atyp == 0x03:
            ln = s.recv(1)
            if ln:
                s.recv(ln[0] + 2)
        return True
    except Exception:
        return False
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass


def _tg_probe(local_port, timeout=3.0):
    t0 = time.perf_counter()
    for ip in TG_DC_BYTES:
        if _socks5_connect(local_port, ip, 443, timeout):
            return True, int((time.perf_counter() - t0) * 1000)
    return False, None


def _direct_dc_ok(timeout=TG_DIRECT_TIMEOUT):
    for ip in TG_DC:
        if _tcp_open(ip, 443, timeout):
            return True
    return False


def _throttle(host):
    with _LOCK:
        now = time.time()
        base = max(_LAST.get(host, 0), _COOL.get(host, 0))
        wait_s = min(base + MIN_HOST_INTERVAL - now, 10.0)
        _LAST[host] = now + max(wait_s, 0)
    if wait_s > 0:
        time.sleep(wait_s)


def _cooldown(host, sec):
    with _LOCK:
        _COOL[host] = time.time() + sec


def fetch_url(url, insecure=False):
    host = urlsplit(url).hostname or ""
    last = ""
    got_any = False
    verify = True
    last_exc = None
    sess = httputil.session()
    for headers in SUB_PROFILES[:PROFILES_TRY]:
        _throttle(host)
        try:
            r = sess.get(url, headers=headers,
                         timeout=(CONNECT_TIMEOUT, FETCH_TIMEOUT), verify=verify)
        except requests.exceptions.SSLError as e:
            last_exc = e
            if verify and insecure:
                verify = False
                log("[!] %s: ошибка SSL, повтор без проверки сертификата (--insecure-sources)" % (host or url))
                try:
                    r = sess.get(url, headers=headers,
                                 timeout=(CONNECT_TIMEOUT, FETCH_TIMEOUT), verify=False)
                except Exception as e2:
                    last_exc = e2
                    break
            else:
                break
        except (requests.exceptions.InvalidSchema, requests.exceptions.MissingSchema,
                requests.exceptions.TooManyRedirects):
            raise
        except Exception as e:
            last_exc = e
            break
        if r.status_code == 429 or r.status_code >= 500:
            if r.status_code == 429:
                _cooldown(host, HOST_COOLDOWN_SEC)
            r.raise_for_status()
        if 400 <= r.status_code < 500:
            r.raise_for_status()
        last = r.content.decode("utf-8", "replace")
        got_any = True
        if links.extract_links(last)[0]:
            return last
        continue
    if not got_any and last_exc is not None:
        raise last_exc
    return last


def fetch_source(target, store, recheck, insecure=False):
    if not target.lower().startswith(("http://", "https://")):
        if os.path.isfile(target):
            try:
                with open(target, "r", encoding="utf-8-sig", errors="replace") as f:
                    return f.read(), "file"
            except Exception as e:
                return None, "error:%s" % type(e).__name__
        return target, "inline"
    if store and not recheck and store.is_source_dead(target):
        return None, "cached"
    try:
        return fetch_url(target, insecure), "ok"
    except requests.exceptions.HTTPError as e:
        code = e.response.status_code if e.response is not None else 0
        if code in (404, 410, 451):
            if store:
                store.mark_source_dead(target, "HTTP %d" % code, SOURCE_TTL)
            return None, "dead:HTTP %d" % code
        if code in (401, 402, 403):
            if store:
                store.mark_source_dead(target, "HTTP %d" % code, SOFT_SOURCE_TTL)
            return None, "dead:HTTP %d" % code
        return None, "error:HTTP %d" % code
    except (requests.exceptions.InvalidSchema, requests.exceptions.MissingSchema,
            requests.exceptions.TooManyRedirects) as e:
        if store:
            store.mark_source_dead(target, type(e).__name__, SOURCE_TTL)
        return None, "dead:%s" % type(e).__name__
    except Exception as e:
        n = type(e).__name__
        if n in ("ConnectionError", "ConnectTimeout", "ReadTimeout", "Timeout", "SSLError",
                 "ChunkedEncodingError"):
            # сетевой блик не должен хоронить источник на 6 часов — один повтор
            time.sleep(1.0)
            try:
                return fetch_url(target, insecure), "ok"
            except requests.exceptions.HTTPError as e2:
                code = e2.response.status_code if e2.response is not None else 0
                if code in (404, 410, 451) and store:
                    store.mark_source_dead(target, "HTTP %d" % code, SOURCE_TTL)
                    return None, "dead:HTTP %d" % code
                return None, "error:HTTP %d" % code
            except Exception as e2:
                n2 = type(e2).__name__
                if store and n2 in ("ConnectionError", "ConnectTimeout", "ReadTimeout",
                                    "Timeout", "SSLError", "ChunkedEncodingError"):
                    store.mark_source_dead(target, n2, NET_SOURCE_TTL)
                return None, "error:%s" % n2
        return None, "error:%s" % n


def _read_links(path, limit=4000):
    if not path or not os.path.isfile(path):
        return []
    out = []
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
            for ln in f:
                s = ln.strip()
                if s and not s.startswith("#") and "://" in s:
                    out.append(s)
                if len(out) >= limit:
                    break
    except Exception:
        pass
    return out


def _tg_candidates_from_cache(store, limit=500):
    if store is None:
        return []
    out = []
    try:
        for key, st in store.stats.items():
            if st and st.get("tg_dc"):
                link = st.get("link")
                if link:
                    out.append(link)
                if len(out) >= limit:
                    break
    except Exception:
        pass
    return out


def _preload_links_from_sources(sources_path, limit=20, max_links=1500, insecure=False, timeout=25):
    if not os.path.isfile(sources_path):
        return []
    with open(sources_path, "r", encoding="utf-8-sig") as f:
        urls = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")][:limit]
    links_out = []
    seen = set()
    deadline = time.time() + timeout

    def fetch_one(url):
        if time.time() > deadline:
            return []
        try:
            text = fetch_url(url, insecure)
            got, _ = links.extract_links(text)
            return got
        except Exception:
            return []

    pool = ThreadPoolExecutor(max_workers=max(1, min(limit, 10)))
    try:
        futs = [pool.submit(fetch_one, u) for u in urls
                if u.lower().startswith(("http://", "https://"))]
        while futs and time.time() < deadline and len(links_out) < max_links:
            done, left = wait(futs, timeout=1, return_when=FIRST_COMPLETED)
            futs = list(left)
            for fu in done:
                try:
                    for l in fu.result():
                        if l not in seen and len(links_out) < max_links:
                            seen.add(l)
                            links_out.append(l)
                except Exception:
                    pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return links_out


def _tg_candidates(sources_path, sub_file, store):
    personal = _read_links(TG_PROXY_FILE, 50) + _read_links(TG_PROXY_CACHE, 5)
    from_cache = _tg_candidates_from_cache(store, limit=500)
    alive = _read_links("alive_partial.txt", 2000)
    prev = _read_links(sub_file, 2000)
    total = len(personal) + len(from_cache) + len(alive) + len(prev)
    groups = [personal, from_cache, alive, prev]
    if total < 20:
        log("[i] Telegram-бутстрап: мало кандидатов (%d), предзагрузка из sources.txt..." % total)
        t0 = time.time()
        preloaded = _preload_links_from_sources(sources_path)
        if preloaded:
            groups.append(preloaded)
            log("[i] предзагружено %d ссылок за %dс" % (len(preloaded), int(time.time() - t0)))
    seen = set()
    ranked = []
    for group in groups:
        for link in group:
            if link in seen:
                continue
            seen.add(link)
            try:
                ob = links.parse_link(link)
            except Exception:
                continue
            ranked.append((link, ob))
    return ranked


def _cleanup(proc, d, lf):
    from kuertov import xray as X
    X.stop_proc(proc)
    try:
        if lf is not None:
            lf.close()
    except Exception:
        pass
    if d:
        shutil.rmtree(d, ignore_errors=True)


def _tcp_prefilter(cand):
    t0 = time.time()
    deadline = t0 + TG_TCP_BUDGET
    reachable = []
    tested = 0
    seen_ep = set()
    pool = ThreadPoolExecutor(max_workers=TG_TCP_WORKERS)
    try:
        futs = {}
        for link, ob in cand[:1200]:
            try:
                h, p = links.server_addr(ob)
            except Exception:
                continue
            if not h or not p:
                continue
            ep = (h, int(p))
            if ep in seen_ep:
                continue
            seen_ep.add(ep)
            futs[pool.submit(_tcp_open, h, int(p))] = (link, ob)
        pending = list(futs)
        while pending and time.time() < deadline and len(reachable) < TG_MAX_PROBE:
            done, left = wait(pending, timeout=1, return_when=FIRST_COMPLETED)
            pending = list(left)
            for fu in done:
                tested += 1
                try:
                    if fu.result():
                        reachable.append(futs[fu])
                except Exception:
                    pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    log("[i] TCP-отсев: доступно %d из %d проверенных за %dс"
        % (len(reachable), tested, int(time.time() - t0)))
    return reachable


def bootstrap_tg_proxy(xray, sources_path, sub_file, timeout=3.0, store=None):
    from kuertov import xray as X, checker
    if not xray:
        return None
    cand = _tg_candidates(sources_path, sub_file, store)
    if not cand:
        log("[!] Telegram-бутстрап: нет кандидатов")
        return None
    log("[i] Telegram-бутстрап: кандидатов %d" % len(cand))
    if _direct_dc_ok():
        log("[+] Telegram DC доступен напрямую — бутстрап не нужен")
        return {"direct": True}

    reachable = _tcp_prefilter(cand)
    if not reachable:
        log("[!] Telegram-бутстрап: ни один порт не открыт")
        return None

    log("[i] Telegram-бутстрап: проба Telegram на %d доступных, окно %d, лимит %dс"
        % (len(reachable), TG_WORKERS, TG_BOOTSTRAP_TIMEOUT))
    deadline = time.time() + TG_BOOTSTRAP_TIMEOUT
    lock = threading.Lock()
    chosen = {}
    tested = [0]
    reach_tg = [0]

    def work(link, ob):
        if chosen or time.time() > deadline:
            return
        proc = port = d = lf = None
        try:
            proc, port, d, lf = X.start(xray, ob)
            if proc is None:
                return
            if chosen or time.time() > deadline:
                return
            ok, ms = _tg_probe(port, timeout)
            with lock:
                tested[0] += 1
                n = tested[0]
                if ok:
                    reach_tg[0] += 1
            if not ok:
                return
            log("[+] Telegram DC доступен: %d ms (проверено %d)" % (ms, n))
            if chosen or time.time() > deadline:
                return
            ok2, kbps, reason = checker.throughput(X.proxies(port), TG_THROUGHPUT_SEC, TG_MIN_KBPS)
            if not ok2:
                log("[i] туннель %d ms отклонён по скорости: %s" % (ms, reason))
                return
            with lock:
                if not chosen:
                    chosen.update(proc=proc, port=port, dir=d, lf=lf, link=link)
                    log("[+] Telegram-туннель выбран: DC %d ms, скорость %d КБ/с" % (ms, kbps))
        except Exception:
            pass
        finally:
            with lock:
                mine = proc is not None and chosen.get("proc") is proc
            if not mine:
                _cleanup(proc, d, lf)

    pool = ThreadPoolExecutor(max_workers=TG_WORKERS)
    try:
        futs = []
        for link, ob in reachable:
            if chosen or time.time() > deadline:
                break
            futs.append(pool.submit(work, link, ob))
        while futs and not chosen and time.time() < deadline:
            done, left = wait(futs, timeout=1, return_when=FIRST_COMPLETED)
            futs = list(left)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    if chosen:
        if chosen.get("link"):
            try:
                with open(TG_PROXY_CACHE, "w", encoding="utf-8", newline="\n") as f:
                    f.write(chosen["link"] + "\n")
            except Exception:
                pass
        return {"proc": chosen["proc"], "port": chosen["port"],
                "dir": chosen["dir"], "lf": chosen["lf"]}
    log("[!] Telegram-бутстрап: проверено %d, Telegram DC доступен у %d, годных нет"
        % (tested[0], reach_tg[0]))
    return None


def load_sources(path, cache=None, recheck=False, workers=SRC_WORKERS, tg_path="tg_sources.txt",
                 tg_limit=20000, tg_days=7, insecure=False, xray=None, sub_file="kuertov_sub.txt",
                 tg_proxy=None):
    if not os.path.isfile(path):
        raise SystemExit("[!] нет файла источников: %s" % path)
    with open(path, "r", encoding="utf-8-sig") as f:
        lines = [l.strip() for l in f]
    targets = []
    seen_t = set()
    tg = []
    seen_tg = set()
    dup = 0
    b64n = 0

    def add_tg(t):
        nonlocal dup
        t = t[3:].strip() if t.lower().startswith("tg:") else t.strip()
        if not t:
            return
        if re.match(r"https?://t\.me/\+", t, re.I):
            log("[!] invite-ссылка пропущена (вступи вручную): %s" % t[:60])
            return
        if t in seen_tg:
            dup += 1
            return
        seen_tg.add(t)
        tg.append(t)

    if tg_path and os.path.isfile(tg_path):
        commented = 0
        with open(tg_path, "r", encoding="utf-8-sig") as f:
            for ln in f:
                s = ln.strip()
                if not s:
                    continue
                if s.startswith("#"):
                    if "t.me/" in s:
                        commented += 1
                    continue
                add_tg(s)
        log("[i] Telegram-источников: %d" % len(tg))
        if not tg and commented:
            log("[!] в %s %d строк с каналами ЗАКОММЕНТИРОВАНЫ (#) — сними #" % (tg_path, commented))
    for line in lines:
        if not line or line.startswith("#"):
            continue
        t = line
        if (not t.lower().startswith(("http://", "https://")) and not t.lower().startswith(links.SUPPORTED)
                and not t.lower().startswith(links.HAPP) and not os.path.isfile(t) and links.looks_b64(t)):
            dec = links.try_b64(t)
            if dec and "://" in dec:
                t = dec.strip()
                b64n += 1
        if telegram.is_tg_target(t):
            add_tg(t)
            continue
        key = t.split("#", 1)[0].strip() if t.lower().startswith(("http://", "https://")) else t
        if not key:
            continue
        if key in seen_t:
            dup += 1
            continue
        seen_t.add(key)
        targets.append(key)
    log("[i] подписок: %d, Telegram: %d (дублей %d, base64-строк %d)" % (len(targets), len(tg), dup, b64n))
    tg_texts = {}
    if tg:
        boot = None
        direct = False
        proxy = tg_proxy
        try:
            if proxy is None:
                boot = bootstrap_tg_proxy(xray, path, sub_file, store=cache)
                if boot and boot.get("direct"):
                    direct = True
                elif boot:
                    proxy = ("127.0.0.1", boot["port"])
            if proxy is None and not direct:
                log("[!] Telegram пропущен: нет туннеля, через который проходит MTProto")
            else:
                tg_texts = telegram.fetch_tg(tg, days=tg_days, limit=tg_limit, proxy=proxy)
        except Exception as e:
            log("[!] Telegram: %s: %s" % (type(e).__name__, e))
        finally:
            if boot and not boot.get("direct"):
                _cleanup(boot["proc"], boot["dir"], boot["lf"])
    if tg and os.path.isfile(TG_URLS):
        added = 0
        with open(TG_URLS, "r", encoding="utf-8") as f:
            for ln in f:
                u = ln.strip().split("#", 1)[0]
                if u and u not in seen_t:
                    seen_t.add(u)
                    targets.append(u)
                    added += 1
        log("[i] из Telegram добавлено URL-подписок: %d" % added)
    fetched = {}
    if targets:
        # раньше флаг --src-workers игнорировался (max с константой) — теперь работает
        nw = max(1, int(workers or 0))
        with ThreadPoolExecutor(max_workers=nw) as ex:
            futs = {ex.submit(fetch_source, t, cache, recheck, insecure): t for t in targets}
            done = 0
            for fu in as_completed(futs):
                t = futs[fu]
                try:
                    fetched[t] = fu.result()
                except Exception as e:
                    fetched[t] = (None, "error:%s" % type(e).__name__)
                done += 1
                if done % 500 == 0 or done == len(targets):
                    log("[i] подписок загружено: %d/%d" % (done, len(targets)))
    for t in tg:
        txt = tg_texts.get(t)
        fetched[t] = (txt, "ok") if txt else (None, "error:Telegram пусто")
    out = []
    seen = set()
    unsup = 0
    ok_n = 0
    bad_n = 0
    cached = 0
    jobs = []
    for t in tg + targets:
        text, status = fetched.get(t, (None, "error:нет результата"))
        if text is None:
            if status == "cached":
                cached += 1
            else:
                bad_n += 1
            continue
        ok_n += 1
        jobs.append(text)
    extracted = []
    if jobs:
        with ThreadPoolExecutor(max_workers=16) as ep:
            extracted = list(ep.map(links.extract_links, jobs))
    for got, u in extracted:
        unsup += u
        for l in got:
            if l not in seen:
                seen.add(l)
                out.append(l)
    log("[i] источников ок/ошибка: %d/%d (в кеше %d), ссылок %d, отброшенных схем %d" % (
        ok_n, bad_n, cached, len(out), unsup))
    return out