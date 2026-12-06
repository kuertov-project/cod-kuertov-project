import base64, json, re, threading, time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import urlsplit, parse_qs, quote
from kuertov.config import log, stage_inc, stages, reset_stages
from kuertov import links, xray as X, storage, geo, net, checker, whitelist, report, publish, cdn, dns

PROTO_BONUS = {"vless": 0.10, "trojan": 0.05, "vmess": 0.0,
               "shadowsocks": -0.05, "hysteria": -0.10}
SNI_KEYS = ("sni", "peer", "host", "serverName", "servername", "authority")
# Классификация по --wl-match: строгие совпадения -> БС, слабые -> карантин ("спорно").
# ru_asn/ru_cc теперь тоже слабые признаки: раньше сервер с RU-гео/ру-хостингом
# попадал в публикуемую подписку как "иностранный", теперь уходит в карантин.
WL_STRICT = {
    "port": {"port"},
    "ip": {"port", "ip"},
    "subnet": {"port", "ip"},
}
WL_LOOSE = {
    "port": {"ip", "cidr", "subnet", "sni", "ru_asn", "ru_cc"},
    "ip": {"cidr", "subnet", "sni", "ru_asn", "ru_cc"},
    "subnet": {"cidr", "subnet", "sni", "ru_asn", "ru_cc"},
}


def _strict_loose(mode):
    """-> (строгие виды совпадений, спорные виды) для режима --wl-match."""
    mode = mode if mode in WL_STRICT else "subnet"
    return WL_STRICT[mode], WL_LOOSE[mode]


RECHECK_WORKERS = 32
_ALIVE_LOCK = threading.Lock()

_DEFAULTS = {
    "xray": r"xray-bin\xray.exe", "sources": "sources.txt", "cache": "dead_cache.db",
    # wl_ttl — в ЧАСАХ (см. whitelist.load), dead_ttl — в ДНЯХ (см. storage.DeadCache)
    "wl_file": "ru_whitelist.txt", "wl_ttl": 24.0, "wl_match": "subnet",
    "workers": 64, "src_workers": 96, "timeout": 8.0, "tcp_timeout": 6.0, "confirm": 3,
    "tg_check": "dc", "tg_sources": "tg_sources.txt", "tg_limit": 20000, "tg_days": 7,
    "tg_proxy": None, "insecure_sources": False, "no_cdn": False, "dry_run": False,
    "recheck_dead": False, "max": 0, "recheck_delay": 0, "no_final_recheck": False,
    "max_latency": 0, "no_whitelist": False, "min_uptime": 0, "min_checks": 0,
    "fresh_minutes": 0, "per_endpoint": 0, "top": 0, "no_rename": False, "no_geo": False,
    "lte_name": "BS", "no_cache": False, "dead_ttl": 3.0, "dead_after": 1,
    "skip_version_check": False, "no_push": False,
    "moshub_project": None, "moshub_host": None, "moshub_branch": None, "moshub_token": None,
}

from kuertov.geo_names import RU_CC, CITY_CC, COUNTRY_CC  # гео-таблицы вынесены в отдельный модуль
CHAIN_KEYS = ("chain", "cascade", "via", "entry", "parent", "upstream")



def _with_defaults(a):
    for k, v in _DEFAULTS.items():
        if not hasattr(a, k):
            setattr(a, k, v)
    return a


def _sanitize_name(name):
    n = " ".join(str(name).split())
    if "://" in n:
        return "Server"
    if re.match(r"^[\w.-]+\.[a-z]{2,}$", n, re.I):
        return "Server"
    m = re.match(r"^(.*?)\s*\d+$", n)
    base = m.group(1).strip() if m else n
    parts = [p.strip() for p in base.split("-")]
    if len(parts) >= 2:
        city, country = parts[0], parts[-1]
        ccc = CITY_CC.get(city) or CITY_CC.get(city.title())
        gcc = COUNTRY_CC.get(country) or COUNTRY_CC.get(country.title())
        if ccc and gcc and ccc != gcc:
            base = country
    if len(base) > 40:
        base = base[:40].rstrip()
    return base or "Server"


def _renumber(names):
    cnt = {}
    out = []
    for n in names:
        cnt[n] = cnt.get(n, 0) + 1
        out.append(n if cnt[n] == 1 else "%s %d" % (n, cnt[n]))
    return out


def score_of(st, now):
    if not st or not st.get("oks"):
        return -1.0
    checks = max(1, st.get("checks") or 1)
    up = (st.get("oks") or 0) / checks
    fresh = max(0.0, 1.0 - max(0.0, (now - (st.get("last_ok") or 0)) / 3600.0) / 24.0)
    latf = 1.0 / (1.0 + (st.get("ewma") or 3000.0) / 1000.0)
    bonus = 1.0 + 0.05 * min(max(0, st.get("streak") or 0), 10)
    return up * (0.4 + 0.6 * fresh) * (0.5 + 0.5 * latf) * bonus


def _ips_of(host):
    host = (host or "").strip().rstrip(".")
    if not host:
        return []
    if dns.is_ip(host):
        return [host]
    out = []
    try:
        out = [i for i in (geo.resolve_all_ips(host) or []) if i]
    except Exception:
        out = []
    if not out:
        try:
            one = geo.resolve_ip_cached(host)
            if one:
                out = [one]
        except Exception:
            pass
    return out


def _sni_hosts(link, ob):
    out = []
    try:
        q = parse_qs(urlsplit(link).query)
        for k in SNI_KEYS:
            for v in q.get(k, []):
                v = (v or "").strip()
                if v:
                    out.append(v)
    except Exception:
        pass
    try:
        for k in SNI_KEYS:
            v = ob.get(k)
            if isinstance(v, str) and v.strip():
                out.append(v.strip())
    except Exception:
        pass
    seen = set()
    uniq = []
    for h in out:
        h = h.lower().rstrip(".")
        if h and h not in seen and not dns.is_ip(h):
            seen.add(h)
            uniq.append(h)
    return uniq


def _chain_hops(link, ob):
    hops = []
    try:
        q = parse_qs(urlsplit(link).query)
    except Exception:
        q = {}
    for k in CHAIN_KEYS:
        for v in q.get(k, []):
            for part in v.replace(";", ",").split(","):
                part = part.strip()
                if part:
                    hops.append(part)
    extra = ob.get("chain") or ob.get("cascade") or []
    if isinstance(extra, str):
        extra = [extra]
    for part in extra or []:
        p = str(part).strip()
        if p:
            hops.append(p)
    return hops


def _cc_of(host, store):
    ips = _ips_of(host)
    if not ips or not store:
        return None
    try:
        cc, _ = store.geo_get(ips[0])
        return cc
    except Exception:
        return None


def _display_name(row, store):
    """Каскад -> 'РФ -> США'. Одиночный сервер -> None (имя как раньше)."""
    ms, l, ob, key = row
    hops = _chain_hops(l, ob)
    if not hops:
        return None
    h, p = links.server_addr(ob)
    hops = hops + [h]
    seen = []
    for hop in hops:
        cc = _cc_of(hop, store)
        name = RU_CC.get((cc or "").upper(), (cc or "?").upper())
        if not seen or seen[-1] != name:
            seen.append(name)
    return " -> ".join(seen) if len(seen) > 1 else None


def write_sub(base, rows, names, is_bs, info, header=None):
    lines = []
    for (ms, l, ob, key), nm in zip(rows, names):
        clean = l.split("#", 1)[0]
        lines.append(clean + "#" + quote(nm, safe=""))
    body = "\n".join(lines)
    with open(base + ".txt", "w", encoding="utf-8", newline="\n") as f:
        f.write(body + ("\n" if body else ""))
    with open(base + "_b64.txt", "w", encoding="utf-8", newline="\n") as f:
        f.write(base64.b64encode(body.encode("utf-8")).decode("ascii") + "\n")
    js = [{"name": nm, "link": l.split("#", 1)[0], "ms": ms, "bs": bool(is_bs),
           "kind": info.get(l, {}).get("bs_kind")}
          for (ms, l, ob, key), nm in zip(rows, names)]
    with open(base + ".json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(js, f, ensure_ascii=False, indent=1)
    with open(base + "_report.txt", "w", encoding="utf-8", newline="\n") as f:
        if header:
            f.write(header + "\n")
        f.write("%s: %d серверов\n" % (base, len(rows)))
        for (ms, l, ob, key), nm in zip(rows, names):
            f.write("%6s ms  %-32s %s\n" % (ms, nm, info.get(l, {}).get("bs_kind") or "-"))
    return [base + ".txt", base + "_b64.txt", base + ".json", base + "_report.txt"]


def _recheck_env_fail(r):
    """Перепроверка не доказала смерть сервера: локальный сбой старта Xray
    (нехватка ресурсов ПК и т.п.), а не недоступность сервера."""
    return (not r.get("ok")) and (r.get("reason") or "").startswith("XrayStartError")


def run(a):
    a = _with_defaults(a)
    reset_stages()
    t0 = time.time()
    xray = X.ensure_xray(a.xray)
    X.check_version(xray, a.skip_version_check)
    X.selfcheck_hysteria2(xray)
    cdn._load_exclude()
    store = None if a.no_cache else storage.DeadCache(a.cache, a.dead_ttl, a.dead_after)
    if store:
        log("[i] кеш: %d мёртвых, %d источников" % (len(store.dead), len(store.dead_sources)))
        if getattr(store, "purged_start_errors", 0):
            log("[i] ремонт кеша: вычищено %d записей XrayStartError (локальный сбой "
                "старта Xray, не смерть сервера) — ссылки снова в проверке"
                % store.purged_start_errors)
    wl = None
    if not a.no_whitelist:
        try:
            wl = whitelist.load(a.wl_ttl, a.wl_file, log)
            log("[i] БС: %d IP, %d IP:порт, %d /24, RU-ASN %d (режим %s)" % (
                len(wl.ips), len(wl.pairs), len(wl.nets24), len(wl.ru_asn), a.wl_match))
        except Exception as e:
            log("[!] БС не загружены (%s)" % type(e).__name__)
    try:
        raw = net.load_sources(a.sources, cache=store, recheck=a.recheck_dead,
                               workers=a.src_workers, tg_path=a.tg_sources,
                               tg_limit=a.tg_limit, tg_days=a.tg_days,
                               insecure=a.insecure_sources, xray=xray,
                               sub_file="whitelist.txt", tg_proxy=a.tg_proxy)
        if store and store.dead_sources:
            with open("dead_sources.txt", "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(sorted(store.dead_sources)) + "\n")

        uniq = []
        seen = set()
        seen_raw = set()
        skipped = Counter()
        for l in raw:
            if l in seen_raw:
                skipped["дубликат"] += 1
                continue
            seen_raw.add(l)
            try:
                ob = links.parse_link(l)
            except links.Skip as e:
                skipped[str(e)] += 1
                continue
            except Exception as e:
                skipped["parse: %s" % type(e).__name__] += 1
                continue
            k = storage.DeadCache.key(links.canonical(ob))
            if k in seen:
                skipped["дубликат"] += 1
                continue
            seen.add(k)
            uniq.append((l, ob, k))

        ep_seen = set()
        deduped = []
        for l, ob, k in uniq:
            try:
                h, p = links.server_addr(ob)
                ep = (h, int(p))
            except Exception:
                ep = None
            if ep is not None:
                if ep in ep_seen:
                    skipped["дубль эндпоинта"] += 1
                    continue
                ep_seen.add(ep)
            deduped.append((l, ob, k))
        uniq = deduped
        log("[i] уникальных: %d; пропущено: %d" % (len(uniq), sum(skipped.values())))
        for r, n in skipped.most_common(12):
            log("    - %s: %d" % (r, n))

        dead_cached = 0
        if store and not a.recheck_dead:
            before = len(uniq)
            uniq = [t for t in uniq if not store.is_dead(t[2])]
            dead_cached = before - len(uniq)
            log("[i] по кешу пропущено %d, осталось %d" % (dead_cached, len(uniq)))
        if a.max > 0:
            uniq = uniq[:a.max]

        log("[i] DNS-предпроверка %d ссылок..." % len(uniq))
        hosts = []
        seen_h = set()
        for l, ob, k in uniq:
            h, _ = links.server_addr(ob)
            if h and not dns.is_ip(h) and h not in seen_h:
                seen_h.add(h)
                hosts.append(h)
        host_cache = {}
        if hosts:
            with ThreadPoolExecutor(max_workers=max(8, min(int(a.workers or 64), 64))) as dpool:
                dfuts = {dpool.submit(dns.check, h): h for h in hosts}
                for fu in as_completed(dfuts):
                    h = dfuts[fu]
                    try:
                        st, _s, _d, note = fu.result()
                    except Exception:
                        st, note = "unresolvable", "exception"
                    host_cache[h] = (st, note)
        tasks = []
        dns_skip = Counter()
        for l, ob, k in uniq:
            h, _ = links.server_addr(ob)
            if not h or dns.is_ip(h):
                tasks.append((l, ob, k))
                continue
            st, note = host_cache.get(h, ("ok", ""))
            if st in ("ok", "private"):
                tasks.append((l, ob, k))
            else:
                dns_skip[st] += 1
                stage_inc("dns_" + st)
                if store:
                    store.mark_dead(k, "DNS: %s (%s)" % (st, note), fatal=(st == "nxdomain"))
        stage_inc("dns_ok", len(tasks))
        log("[i] DNS: ок %d, пропущено %d (%s)" % (
            len(tasks), sum(dns_skip.values()),
            ", ".join("%s=%d" % kv for kv in dns_skip.most_common(5))))
        by_link = {l: (ob, k) for l, ob, k in tasks}

        results = []
        alive_n = 0
        open("alive_partial.txt", "w", encoding="utf-8").close()
        nw = max(1, int(a.workers or 0))
        if tasks:
            log("[i] проверка %d: потоков %d, раундов %d, TG=%s, CDN-фильтр=%s%s" % (
                len(tasks), nw, a.confirm, a.tg_check, not a.no_cdn,
                " (dry-run)" if a.dry_run else ""))
            with ThreadPoolExecutor(max_workers=nw) as pool:
                futs = [pool.submit(checker.check_one, xray, l, ob, k, store,
                                    a.timeout, a.tcp_timeout, a.dry_run, a.confirm,
                                    a.tg_check, skip_cdn=a.no_cdn)
                        for l, ob, k in tasks]
                done = 0
                for fu in as_completed(futs):
                    try:
                        r = fu.result()
                    except Exception as e:
                        r = {"link": "", "ok": False, "stage": "error",
                             "reason": "%s: %s" % (type(e).__name__, e)}
                    results.append(r)
                    done += 1
                    alive_n += 1 if r.get("ok") else 0
                    if r.get("ok") and r.get("link"):
                        with _ALIVE_LOCK:
                            with open("alive_partial.txt", "a", encoding="utf-8") as f:
                                f.write(r["link"] + "\n")
                    if done % 200 == 0 or done == len(tasks):
                        log("[%d/%d] живых: %d" % (done, len(tasks), alive_n))
        else:
            log("[i] нечего проверять")

        rc = Counter((r.get("stage"), (r.get("reason") or "")[:60])
                     for r in results if not r.get("ok"))
        if rc:
            log("[i] топ причин отказа:")
            for (s, reason), n in rc.most_common(6):
                log("    - %s: %s: %d" % (s, reason or "-", n))

        sf_n = stages().get("start_fail", 0)
        if sf_n and tasks and sf_n * 10 >= len(tasks):
            log("[!] Xray не стартовал в %d из %d проверок (%d%%) — похоже на нехватку "
                "ресурсов ПК (память/Defender/порты); ссылки не помечены мёртвыми "
                "и будут перепроверены в следующем прогоне"
                % (sf_n, len(tasks), sf_n * 100 // len(tasks)))

        alive = sorted([(r.get("ms") or 0, r["link"]) for r in results
                        if r.get("ok") and r.get("link")])

        recheck = []
        if alive and not a.dry_run:
            if a.recheck_delay > 0:
                # раньше значение обрезалось до 15с и флаг --recheck-delay врал — теперь честно
                log("[i] пауза %dс перед перепроверкой..." % a.recheck_delay)
                time.sleep(a.recheck_delay)
            log("[i] финальная перепроверка %d (потоков %d)..." % (len(alive), RECHECK_WORKERS))
            ms0 = {l: ms for ms, l in alive}
            surv = {}
            kept_sf = 0
            with ThreadPoolExecutor(max_workers=RECHECK_WORKERS) as pool:
                futs = {pool.submit(checker.check_one, xray, l, by_link[l][0], by_link[l][1],
                                    store, a.timeout, a.tcp_timeout, False, a.confirm,
                                    a.tg_check, skip_cdn=a.no_cdn, deep=True): l
                        for _, l in alive if l in by_link}
                for fu in as_completed(futs):
                    l = futs[fu]
                    try:
                        r = fu.result()
                    except Exception:
                        continue
                    recheck.append(r)
                    if r.get("ok"):
                        surv[l] = r.get("ms") or 0
                    elif _recheck_env_fail(r):
                        # сбой старта Xray при перепроверке не доказывает смерть:
                        # сервер был жив минуту назад — оставляем с результатом прогона
                        kept_sf += 1
                        surv[l] = ms0.get(l) or 0
            log("[i] перепроверка: отсеяно %d, осталось %d%s" % (
                len(alive) - len(surv), len(surv),
                (", сбоев старта %d (оставлены)" % kept_sf) if kept_sf else ""))
            alive = sorted((ms, l) for l, ms in surv.items())

        info = {r["link"]: r for r in results if r.get("link")}
        for r in recheck:
            # результат перепроверки публикуем только при успехе; при локальном
            # сбое старта сервер оставлен живым с результатом основного прогона
            if r.get("link") and r.get("ok"):
                info[r["link"]] = r

        slow = 0
        if a.max_latency > 0 and not a.dry_run:
            slow = sum(1 for ms, _ in alive if ms > a.max_latency)
            alive = [(ms, l) for ms, l in alive if ms <= a.max_latency]

        kinds = {}
        sni_cache = {}
        diag = []
        strict_bs, loose_bs = _strict_loose(getattr(a, "wl_match", "subnet") or "subnet")
        if wl:
            for ms, l in alive:
                if l not in by_link:
                    continue
                ob, _ = by_link[l]
                h, p = links.server_addr(ob)
                best = None
                ips = _ips_of(h)
                cc = None
                asn = None
                if ips:
                    if store:
                        try:
                            cc, _ = store.geo_get(ips[0])
                        except Exception:
                            cc = None
                    try:
                        asn, _ = cdn.asn_of(ips[0])
                    except Exception:
                        asn = None
                for ip2 in ips:
                    k = wl.match(ip2, p, country=cc, asn=asn)
                    if k in strict_bs:
                        best = k
                        break
                    if k and not best:
                        best = k
                if not best:
                    for host in _sni_hosts(l, ob):
                        if host in sni_cache:
                            sips = sni_cache[host]
                        else:
                            sips = _ips_of(host)
                            sni_cache[host] = sips
                        for ip2 in sips:
                            if wl.match(ip2, p, country=None, asn=None):
                                best = "sni"
                                break
                        if best:
                            break
                kinds[l] = best
                info.setdefault(l, {})["bs_kind"] = best
                if len(diag) < 10:
                    verdict = ("БС" if best in strict_bs
                               else "спорно" if best in loose_bs else "ЧС")
                    diag.append("%s -> %s : %s (%s)" % (
                        h, ",".join(ips) or "нет IP", best or "мимо", verdict))
            c = Counter(kinds.values())
            log("[i] совпадения: строгих %s | спорных (карантин): %s" % (
                ", ".join("%s=%d" % (k, c.get(k, 0)) for k in sorted(strict_bs)),
                ", ".join("%s=%d" % (k, c.get(k, 0)) for k in sorted(loose_bs))))
            for line in diag:
                log("    %s" % line)

        now = time.time()
        gates = Counter()
        tg_on = a.tg_check != "off"
        scored = []
        quarantine = []
        for ms, l in alive:
            if l not in by_link:
                continue
            ob, key = by_link[l]
            kind = kinds.get(l)
            if kind in loose_bs:
                gates["ambiguous"] += 1
                quarantine.append((ms, l, kind))
                continue
            bs = kind in strict_bs
            if not bs:
                st = store.stats_get(key) if store else None
                if st and a.min_uptime > 0:
                    if (st.get("checks") or 0) < a.min_checks:
                        gates["checks"] += 1
                        continue
                    if (st.get("oks") or 0) / max(1, st.get("checks") or 1) < a.min_uptime:
                        gates["uptime"] += 1
                        continue
                if st and a.fresh_minutes > 0 and (st.get("last_ok") or 0) > 0 and \
                        now - st["last_ok"] > a.fresh_minutes * 60:
                    gates["fresh"] += 1
                    continue
            st = store.stats_get(key) if store else None
            scored.append((bs, score_of(st, now) + PROTO_BONUS.get(ob.get("protocol"), 0.0),
                           ms, l, ob, key))

        if quarantine:
            with open("quarantine.txt", "w", encoding="utf-8", newline="\n") as f:
                for ms, l, kind in sorted(quarantine):
                    f.write("%s  # %s %s ms\n" % (l.split("#", 1)[0], kind, ms))
            log("[i] спорных не опубликовано: %d (см. quarantine.txt)" % len(quarantine))

        scored.sort(key=lambda x: (not x[0], -x[1]))
        per_ep = {}
        capped = []
        ep_drop = 0
        for bs, sc, ms, l, ob, key in scored:
            ep = links.endpoint_of(ob)
            if not bs and a.per_endpoint > 0 and per_ep.get(ep, 0) >= a.per_endpoint:
                ep_drop += 1
                continue
            if not bs:
                per_ep[ep] = per_ep.get(ep, 0) + 1
            capped.append((bs, sc, ms, l, ob, key))
        top_drop = 0
        if a.top > 0 and len(capped) > a.top:
            top_drop = len(capped) - a.top
            capped = capped[:a.top]

        bs_keys = set()
        chs_keys = set()
        bs_rows = []
        chs_rows = []
        for bs, sc, ms, l, ob, key in capped:
            if bs:
                if key in bs_keys:
                    continue
                bs_keys.add(key)
                bs_rows.append((ms, l, ob, key))
            else:
                if key in chs_keys:
                    continue
                chs_keys.add(key)
                chs_rows.append((ms, l, ob, key))
        both = bs_keys & chs_keys
        if both:
            chs_rows = [r for r in chs_rows if r[3] not in both]
            chs_keys -= both
            log("[!] пересечение устранено: %d ключей только в whitelist" % len(both))

        log("[i] к публикации: whitelist %d (только точный IP), blacklist %d, спорных %d"
            % (len(bs_rows), len(chs_rows), gates["ambiguous"]))
        log("[i] гейты: uptime %d, мало проверок %d, несвежие %d, медленные %d, "
            "дублей IP:порт %d, сверх топа %d" % (
                gates["uptime"], gates["checks"], gates["fresh"], slow, ep_drop, top_drop))

        items = bs_rows + chs_rows
        meta = {l: {"is_lte": bool(bs),
                    "tg_web": bool(info.get(l, {}).get("tg_web")),
                    "tg_dc": bool(info.get(l, {}).get("tg_dc")),
                    "tg_checked": tg_on}
                for bs, _, _, l, _, _ in capped}
        if not a.no_rename:
            try:
                names = geo.make_names(items, store, not a.no_geo, meta)
            except Exception:
                names = ["Server %d" % (i + 1) for i in range(len(items))]
        else:
            names = ["Server %d" % (i + 1) for i in range(len(items))]
        if len(names) != len(items):
            names = ["Server %d" % (i + 1) for i in range(len(items))]

        for i, row in enumerate(items):
            dn = _display_name(row, store)
            if dn:
                names[i] = dn

        names = [_sanitize_name(n) for n in names]
        names[len(bs_rows):] = _renumber(names[len(bs_rows):])

        b_names = []
        for i, (ms, l, ob, key) in enumerate(bs_rows):
            h, p = links.server_addr(ob)
            kind = info.get(l, {}).get("bs_kind") or "ip"
            b_names.append("BS %d · %s · %s" % (i + 1, kind, h))
        c_names = names[len(bs_rows):] if len(names) >= len(items) else \
            ["Server %d" % (i + 1) for i in range(len(chs_rows))]

        if wl:
            # строка-диагностика в отчётах: по GitHub сразу видно, почему whitelist 0 —
            # либо БС не скачался (0 IP), либо серверы не совпали с большим БС
            wl_header = "БС: %d IP, %d IP:порт, %d /24, RU-ASN %d (режим %s)" % (
                len(wl.ips), len(wl.pairs), len(wl.nets24), len(wl.ru_asn), a.wl_match)
        elif a.no_whitelist:
            wl_header = "БС: отключены (--no-whitelist)"
        else:
            wl_header = "БС: НЕ ЗАГРУЖЕНЫ — сбой загрузки, ищи строки [!] БС в log.txt"
        sf_n = stages().get("start_fail", 0)
        if sf_n and tasks and sf_n * 10 >= len(tasks):
            wl_header += ("; [!] Xray не стартовал в %d из %d проверок — локальный сбой ПК, "
                          "ссылки не помечены мёртвыми" % (sf_n, len(tasks)))
        written = []
        written += write_sub("whitelist", bs_rows, b_names, True, info, wl_header)
        log("[+] whitelist.txt: %d серверов, только точный IP из БС" % len(bs_rows))
        written += write_sub("blacklist", chs_rows, c_names, False, info, wl_header)
        log("[+] blacklist.txt: %d серверов, только рабочие ЧС" % len(chs_rows))

        dur = int(time.time() - t0)
        log("[i] итог за %dс: whitelist %d, blacklist %d, спорных %d" % (
            dur, len(bs_rows), len(chs_rows), gates["ambiguous"]))
        log("[i] стадии: " + ", ".join("%s=%d" % kv for kv in sorted(stages().items())))
        try:
            report.metrics({"at": datetime.now(timezone.utc).isoformat(), "duration_sec": dur,
                            "links_in": len(raw), "unique": len(seen), "checked": len(results),
                            "alive": alive_n, "whitelist": len(bs_rows), "blacklist": len(chs_rows),
                            "ambiguous": gates["ambiguous"], "dead_cached": dead_cached,
                            "gates": dict(gates), "slow": slow, "stages": stages()})
        except Exception:
            pass

        if a.no_push or a.dry_run:
            log("[i] отправка пропущена (--no-push / --dry-run)")
            return 0
        msg = "kuertov: БС %d, ЧС %d (%s)" % (
            len(bs_rows), len(chs_rows),
            datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
        publish.push(written, msg, project=a.moshub_project, host=a.moshub_host,
                     branch=a.moshub_branch, token=a.moshub_token)
        return 0
    finally:
        if store:
            store.close()
