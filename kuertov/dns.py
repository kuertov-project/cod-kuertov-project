import ipaddress, socket, threading, time
import requests
from kuertov.config import DOH_URL, log
from kuertov import ratelimit

_IPS = {}          # host -> (ip, ts) — с TTL, иначе записи живут вечно
_IPS_TTL = 1800.0  # 30 минут
_LOCK = threading.Lock()
_DOH_CACHE = {}
_DOH_LOCK = threading.Lock()
_ALL_CACHE = {}
_ALL_LOCK = threading.Lock()
_ALL_TTL = 300.0


def is_ip(h):
    try:
        ipaddress.ip_address(h)
        return True
    except Exception:
        return False


def resolve_all(host):
    """Все IP хоста. Сначала IPv4 (быстро), IPv6 только если IPv4 нет. Кеш 5 минут."""
    if not host:
        return []
    if is_ip(host):
        return [host]
    now = time.time()
    with _ALL_LOCK:
        rec = _ALL_CACHE.get(host)
        if rec and now - rec[0] < _ALL_TTL:
            return list(rec[1])
    infos = []
    try:
        ratelimit.wait()
        infos = socket.getaddrinfo(host, None, family=socket.AF_INET, proto=socket.IPPROTO_TCP)
    except Exception:
        infos = []
    if not infos:
        try:
            infos = socket.getaddrinfo(host, None, family=socket.AF_INET6, proto=socket.IPPROTO_TCP)
        except Exception:
            infos = []
    out = []
    for i in infos:
        ip = i[4][0]
        if ip not in out:
            out.append(ip)
    with _ALL_LOCK:
        _ALL_CACHE[host] = (now, list(out))
    return out


def resolve(host):
    if not host:
        return None
    if is_ip(host):
        return host
    now = time.time()
    with _LOCK:
        rec = _IPS.get(host)
        if rec and now - rec[1] < _IPS_TTL:
            return rec[0]
    ips = resolve_all(host)
    ip = None
    for c in ips:
        try:
            if not ipaddress.ip_address(c).is_private:
                ip = c
                break
        except Exception:
            pass
    ip = ip or (ips[0] if ips else None)
    with _LOCK:
        _IPS[host] = (ip, time.time())
        if len(_IPS) > 20000:
            stale = [hh for hh, (_, ts) in _IPS.items() if time.time() - ts >= _IPS_TTL]
            for hh in stale:
                _IPS.pop(hh, None)
    return ip


def doh(host):
    with _DOH_LOCK:
        if host in _DOH_CACHE:
            rec = _DOH_CACHE[host]
            if time.time() - rec[0] < 300:
                return rec[1]
    try:
        ratelimit.wait()
        r = requests.get(DOH_URL, params={"name": host, "type": "A"},
                         headers={"Accept": "application/dns-json"}, timeout=5)
        if r.status_code != 200:
            return None
        data = r.json()
        if data.get("Status") not in (0, 3):
            return None
        ips = []
        for ans in data.get("Answer", []):
            if ans.get("type") in (1, 28):
                v = ans.get("data", "")
                try:
                    ipaddress.ip_address(v)
                    ips.append(v)
                except Exception:
                    pass
        with _DOH_LOCK:
            _DOH_CACHE[host] = (time.time(), ips)
        return ips
    except Exception:
        return None


def check(host):
    sys_ips = resolve_all(host)
    if not sys_ips:
        return "unresolvable", [], [], "системный DNS не вернул IP"
    priv = [ip for ip in sys_ips if ipaddress.ip_address(ip).is_private]
    if len(priv) == len(sys_ips):
        return "private", sys_ips, [], "только приватные IP"
    doh_ips = doh(host)
    if doh_ips is None:
        return "ok", sys_ips, [], "DoH недоступен"
    if not doh_ips:
        return "nxdomain", sys_ips, doh_ips, "домен не существует по DoH"
    if set(sys_ips) != set(doh_ips):
        return "spoof", sys_ips, doh_ips, "расхождение DNS"
    return "ok", sys_ips, doh_ips, ""


def precheck(links, parse_fn, server_fn):
    out = []
    cache = {}
    for link in links:
        try:
            ob = parse_fn(link)
        except Exception as e:
            out.append((link, None, "parse", "%s" % type(e).__name__))
            continue
        h, _ = server_fn(ob)
        if not h or is_ip(h):
            out.append((link, ob, "ok", ""))
            continue
        if h in cache:
            st, note = cache[h]
            out.append((link, ob, st, note))
            continue
        st, sys_ips, doh_ips, note = check(h)
        cache[h] = (st, note)
        out.append((link, ob, st, note))
    return out