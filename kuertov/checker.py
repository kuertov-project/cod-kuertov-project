import copy, os, shutil, socket, statistics, struct, sys, threading, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit
from kuertov.config import TRACE, GEN_PROBES, TG_WEB, TG_DC, UA, TCP_CACHE_TTL, stage_inc
from kuertov import links, xray as X, dns, cdn, ratelimit, httputil

try:
    import socks
except ImportError:
    socks = None

_TCP = {}
_TCP_MAX = 20000
_TLOCK = threading.Lock()
_WARNED = set()
SPEED_BYTES = 262144
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=%d" % SPEED_BYTES
UDP_NETWORKS = ("kcp", "mkcp", "quic", "hysteria")
_POOL = ThreadPoolExecutor(max_workers=96, thread_name_prefix="probe")


def _warn_once(msg):
    with _TLOCK:
        if msg in _WARNED:
            return
        _WARNED.add(msg)
    print(msg, file=sys.stderr, flush=True)


def _close(*objs):
    for o in objs:
        if o is not None:
            try:
                o.close()
            except Exception:
                pass


def _cancel(futs):
    """Снимает ещё не начатые задачи, чтобы они не занимали общий пул."""
    for f in futs:
        f.cancel()


def _cached(k):
    with _TLOCK:
        ts = _TCP.get(k)
        return ts is not None and time.time() - ts < TCP_CACHE_TTL


def _mark(k):
    now = time.time()
    with _TLOCK:
        _TCP[k] = now
        if len(_TCP) > _TCP_MAX:
            for kk in [kk for kk, ts in _TCP.items() if now - ts >= TCP_CACHE_TTL]:
                del _TCP[kk]


def _connect(ip, port, timeout):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = None
    try:
        ratelimit.wait()
        s = socket.socket(fam, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except OSError:
            pass
        s.settimeout(timeout)
        s.connect((ip, port))
        return True
    except OSError:
        return False
    finally:
        _close(s)


def tcp_alive(host, port, timeout):
    host = links.clean_host(host)
    if not host:
        return False
    if _cached((host, port)):
        return True
    for ip in dns.resolve_all(host):
        if _cached((ip, port)) or _connect(ip, port, timeout):
            _mark((ip, port))
            _mark((host, port))
            return True
    return False


def _hit(sess, url, code, timeout, need_body=False):
    ratelimit.wait()
    t0 = time.perf_counter()
    r = sess.get(url, timeout=(min(5.0, timeout), timeout),
                 headers={"User-Agent": UA}, allow_redirects=False, stream=True)
    ms = int((time.perf_counter() - t0) * 1000)
    try:
        if r.status_code != code:
            return False, ms, "HTTP %d" % r.status_code
        buf = b""
        for ch in r.iter_content(4096):
            buf += ch
            if len(buf) >= 4096:
                break
        if need_body:
            if b"ip=" not in buf:
                return False, ms, "подменённое тело"
        elif code == 204 and buf.strip():
            return False, ms, "не пустое тело 204"
        return True, ms, ""
    finally:
        r.close()


def _probe_pair(url, proxies, timeout):
    """cold + warm на одном URL. Своя сессия — cold честный."""
    s = httputil.new_session()
    s.proxies = dict(proxies)
    try:
        ok1, c, err = _hit(s, url, 204, timeout)
        if not ok1:
            return False, None, None, err
        ok2, w, _ = _hit(s, url, 204, timeout)
        return True, c, (w if ok2 else c), ""
    except Exception as e:
        return False, None, None, type(e).__name__
    finally:
        _close(s)


def _round(proxies, timeout):
    """Один раунд: gen-пробы параллельно, затем обязательный trace."""
    futs = [_POOL.submit(_probe_pair, u, proxies, timeout) for u in GEN_PROBES]
    win = None
    last = "нет ответа"
    try:
        for fu in as_completed(futs, timeout=timeout * 2 + 6):
            try:
                ok, c, w, err = fu.result()
            except Exception as e:
                last = type(e).__name__
                continue
            if ok:
                win = (c, w)
                break
            if err:
                last = err
    except Exception:
        pass
    finally:
        _cancel(futs)
    if win is None:
        return False, None, None, last
    s = httputil.new_session()
    s.proxies = dict(proxies)
    try:
        ok, _, err = _hit(s, TRACE, 200, timeout, need_body=True)
        if not ok:
            return False, None, None, err or "trace"
    except Exception as e:
        return False, None, None, type(e).__name__
    finally:
        _close(s)
    return True, win[1], win[0], ""


def l7(proxies, timeout=8.0, rounds=3, delay=0.5):
    rounds = max(1, int(rounds))
    colds = []
    warms = []
    last = "нет ответа"
    for i in range(rounds):
        ok, warm, cold, reason = _round(proxies, timeout)
        if not ok:
            return False, None, None, reason or last
        colds.append(cold)
        warms.append(warm)
        if i + 1 < rounds:
            time.sleep(delay)
    med = lambda v: int(statistics.median(v)) if v else None
    return True, med(warms), med(colds), ""


def throughput(proxies, timeout=8.0, min_kbps=64):
    """Качает 256 КБ через прокси. Ловит серверы, которые отвечают, но не пропускают трафик.
    min_kbps — в КБ/с (килобайты), как и возвращаемое значение."""
    s = httputil.new_session()
    s.proxies = dict(proxies)
    r = None
    try:
        ratelimit.wait()
        t0 = time.perf_counter()
        r = s.get(SPEED_URL, timeout=(min(5.0, timeout), timeout), stream=True,
                  headers={"User-Agent": UA})
        if r.status_code != 200:
            return False, 0, "HTTP %d" % r.status_code
        got = 0
        deadline = t0 + timeout * 2  # общий лимит: read-timeout действует только на один recv
        for ch in r.iter_content(65536):
            got += len(ch)
            if got >= SPEED_BYTES or time.perf_counter() > deadline:
                break
        dt = max(time.perf_counter() - t0, 0.001)
        kbps = int(got / 1024 / dt)
        if got < 65536:
            return False, kbps, "скачано мало: %d КБ" % (got // 1024)
        if kbps < min_kbps:
            return False, kbps, "медленно: %d КБ/с" % kbps
        return True, kbps, ""
    except Exception as e:
        return False, 0, type(e).__name__
    finally:
        _close(r, s)


def _web_one(url, proxies, timeout):
    s = httputil.new_session()
    s.proxies = dict(proxies)
    try:
        return _hit(s, url, 200, timeout)[0]
    except Exception:
        return False
    finally:
        _close(s)


def _dc_one(host, port, ip, timeout):
    sk = None
    try:
        ratelimit.wait()
        sk = socks.socksocket()
        sk.set_proxy(socks.SOCKS5, host, port, rdns=True)
        sk.settimeout(timeout)
        sk.connect((ip, 443))
        return True
    except Exception:
        return False
    finally:
        _close(sk)


def _first_true(futs, wait):
    """True, как только любая задача вернула True. Остальные отменяются."""
    try:
        for fu in as_completed(futs, timeout=wait):
            try:
                if fu.result():
                    return True
            except Exception:
                continue
    except Exception:
        pass
    finally:
        _cancel(futs)
    return False


def telegram(proxies, timeout=8.0, mode="both"):
    web = dc = False
    want_web = mode in ("web", "any", "both")
    want_dc = mode in ("dc", "any", "both")
    if want_web:
        web = _first_true([_POOL.submit(_web_one, u, proxies, timeout) for u in TG_WEB],
                          timeout + 4)
    if want_dc and not (mode == "any" and web):
        if socks is None:
            _warn_once("telegram(): PySocks не установлен (pip install PySocks), DC-проверка пропущена")
        else:
            u = urlsplit(proxies.get("https") or "")
            host, port = u.hostname, u.port
            if host and port:
                t = min(timeout, 4.0)
                dc = _first_true([_POOL.submit(_dc_one, host, port, ip, t) for ip in TG_DC],
                                 t + 3)
    if mode == "any":
        web = dc = (web or dc)
    return web, dc


def dns_check(ob):
    h, _ = links.server_addr(ob)
    if not h:
        return "no_host", "нет хоста"
    if dns.is_ip(h):
        return "ok", "ip"
    st, sys_ips, doh_ips, note = dns.check(h)
    return st, note


def cdn_check(ob):
    h, _ = links.server_addr(ob)
    if not h:
        return False, None, None
    ip = dns.resolve(h)
    if not ip:
        return False, None, None
    if cdn.is_excluded(ip):
        asn, org = cdn.asn_of(ip)
        return True, asn, org
    return False, None, None


def _is_udp(ob):
    """UDP-транспорты не проверяем через TCP-connect.
    В xray-конфиге транспорт лежит в streamSettings.network (method оставлен для совместимости)."""
    if ob.get("protocol") == "hysteria":
        return True
    ss = ob.get("streamSettings") or {}
    return (ss.get("network") or ss.get("method")) in UDP_NETWORKS


def check_one(xray, link, ob, key, store, timeout, tcp_timeout, dry, confirm, tg_mode,
              skip_cdn=False, deep=False):
    ep = links.endpoint_of(ob)
    res = {"link": link, "ok": False, "ms": None, "ms_cold": None, "stage": "dns",
           "reason": "", "tg_web": False, "tg_dc": False, "endpoint": ep,
           "cdn": False, "dns_status": "ok", "kbps": None}
    st, note = dns_check(ob)
    res["dns_status"] = st
    if st not in ("ok", "private"):
        res["reason"] = "DNS: %s (%s)" % (st, note)
        stage_inc("dns_fail")
        if store:
            store.mark_dead(key, res["reason"], fatal=(st == "nxdomain"))
        return res
    if not skip_cdn:
        is_cdn, asn, org = cdn_check(ob)
        if is_cdn:
            res["cdn"] = True
            res["reason"] = "CDN: AS%s %s" % (asn, org or "?")
            stage_inc("cdn_skip")
            if store:
                store.mark_dead(key, res["reason"], fatal=True)
            return res
    host, port = links.server_addr(ob)
    if not _is_udp(ob) and host and port and not tcp_alive(host, port, tcp_timeout):
        res["reason"] = "L4: tcp нет соединения"
        res["stage"] = "network"
        stage_inc("l4_fail")
        if store:
            store.mark_dead(key, res["reason"])
            store.stats_update(key, False, None, ep)
        return res
    if ob.get("protocol") == "hysteria":
        # UDP-транспорт: единственный способ валидации — подбор варианта через -test
        ok, reason = False, "hysteria: ни один вариант не прошёл -test"
        for hs in links.hysteria_variants(ob):
            trial = copy.deepcopy(ob)
            trial.setdefault("streamSettings", {})["hysteriaSettings"] = hs
            ok, reason = X.syntax_test(xray, trial)
            if ok:
                ob = trial
                break
        if not ok:
            res["reason"] = reason
            res["stage"] = "config"
            stage_inc("cfg_fail")
            if store:
                store.mark_dead(key, reason, fatal=True)
                store.stats_update(key, False, None, ep)
            return res
    elif dry:
        # dry-run без сети: единственная проверка — синтаксис конфига
        ok, reason = X.syntax_test(xray, ob)
        if not ok:
            res["reason"] = reason
            res["stage"] = "config"
            stage_inc("cfg_fail")
            if store:
                store.mark_dead(key, reason, fatal=True)
                store.stats_update(key, False, None, ep)
            return res
        res.update(ok=True, ms=0, ms_cold=0, stage="config-only")
        return res
    if dry:
        # hysteria + dry-run: вариант уже подобран выше, сеть не трогаем
        res.update(ok=True, ms=0, ms_cold=0, stage="config-only")
        return res
    # Живая проверка: конфиг собран самим парсером, поэтому не тратим второй
    # процесс на "xray -test" до старта — при неудаче ставим диагноз ниже.
    # Раньше каждая ссылка порождала ДВА запуска xray; теперь обычно один.
    try:
        proc, lport, d, lf = X.start(xray, ob)
    except Exception as e:
        # локальный сбой запуска: ключ мёртвым не помечаем
        res["reason"] = "XrayStartError: %s" % type(e).__name__
        res["stage"] = "network"
        stage_inc("start_fail")
        return res
    try:
        if proc is None:
            # xray не поднялся: отличаем битый конфиг от локального сбоя старта
            ok, syn = X.syntax_test(xray, ob)
            if not ok:
                res["reason"] = syn
                res["stage"] = "config"
                stage_inc("cfg_fail")
                if store:
                    store.mark_dead(key, res["reason"], fatal=True)
                    store.stats_update(key, False, None, ep)
                return res
            # конфиг валиден, а xray не поднялся — это ЛОКАЛЬНЫЙ сбой старта на ПК
            # (нехватка памяти, Defender, занятый порт), а не мёртвый сервер.
            # Раньше такая ссылка метилась мёртвой навсегда (fatal=True) — один
            # перегруженный прогон травил кеш сотнями живых ссылок. Теперь:
            # одна повторная попытка старта и БЕЗ записи в кеш.
            res["reason"] = ("XrayStartError: " + X.tail(os.path.join(d, "xray.log")))[-200:]
            res["stage"] = "network"
            stage_inc("start_fail")
            _close(lf)
            shutil.rmtree(d, ignore_errors=True)
            try:
                proc, lport, d, lf = X.start(xray, ob, wait=9.0)
            except Exception:
                proc = None
            if proc is None:
                return res
        px = X.proxies(lport)
        ok, warm, cold, reason = l7(px, timeout, rounds=confirm)
        tw = td = False
        kbps = None
        no_traffic = False
        if ok and deep:
            ok2, kbps, r2 = throughput(px, timeout)
            if not ok2:
                ok = False
                no_traffic = True
                reason = "L7: нет трафика: %s" % r2
                warm = cold = None
        if ok and tg_mode != "off":
            tw, td = telegram(px, timeout, tg_mode)
        res.update(ok=ok, ms=warm, ms_cold=cold, reason=reason, kbps=kbps,
                   stage="live" if ok else "network", tg_web=tw, tg_dc=td)
        stage_inc("live_ok" if ok else "live_fail")
        if no_traffic:
            stage_inc("no_traffic")
        if store:
            store.stats_update(key, ok, warm, ep, tw, td)
            if ok:
                store.mark_alive(key)
            elif not no_traffic:
                store.mark_dead(key, reason)
        return res
    finally:
        X.stop_proc(proc)
        _close(lf)
        shutil.rmtree(d, ignore_errors=True)
