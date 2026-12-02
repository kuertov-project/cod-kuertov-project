import base64, bisect, ipaddress, json, os, re, time
import requests
from kuertov.config import log

RAW = "https://raw.githubusercontent.com/openlibrecommunity/rewl/master/"
API = "https://api.github.com/repos/openlibrecommunity/rewl"
FILES = ("data/pub/ru.alive.yaml", "data/pub/ru.refined.yaml", "data/pub/ru.verified.yaml")
REPORT = "data/pub/ru.report.yaml"
CACHE = "whitelist_cache.json"
UA = {"User-Agent": "kuertov/1.0"}
_IP = re.compile(r"""^(\s*)-\s*ip:\s*["']?([0-9a-fA-F:.]+)["']?\s*(?:#.*)?$""")
_PORT = re.compile(r"""^\s*port:\s*["']?(\d+)["']?\s*(?:#.*)?$""")
_ITEM = re.compile(r"^(\s*)-(?:\s|$)")
_CIDR = re.compile(r"""cidr:\s*["']?([0-9a-fA-F:.]+/\d+)""")
_HOSTPORT6 = re.compile(r"^\[([0-9a-fA-F:.]+)\]:(\d+)$")


def _norm_host(h):
    h = str(h or "").strip().strip("[]").lower()
    try:
        return ipaddress.ip_address(h).compressed
    except ValueError:
        return h


def _valid_ip(s):
    try:
        return ipaddress.ip_address(s).compressed
    except ValueError:
        return None


def _asn_int(v):
    s = str(v if v is not None else "").strip().upper()
    if s.startswith("AS"):
        s = s[2:]
    return int(s) if s.isdigit() else None


def _split_hostport(s):
    m = _HOSTPORT6.match(s)
    if m:
        p = int(m.group(2))
        return m.group(1), (p if 0 < p < 65536 else None)
    if s.count(":") == 1:
        h, _, p = s.partition(":")
        if p.isdigit() and 0 < int(p) < 65536:
            return h, int(p)
    return s, None


def _fetch(path, timeout=180):
    tmo = (10, timeout)
    try:
        r = requests.get(RAW + path, timeout=tmo, headers=UA)
        if r.status_code == 200 and r.content:
            return r.content.decode("utf-8-sig", "replace")
    except Exception:
        pass
    try:
        r = requests.get("%s/contents/%s?ref=master" % (API, path),
                         headers={**UA, "Accept": "application/vnd.github.raw"}, timeout=tmo)
        if r.status_code == 200 and r.content:
            return r.content.decode("utf-8-sig", "replace")
    except Exception:
        pass
    r = requests.get("%s/git/trees/master?recursive=1" % API, headers=UA, timeout=tmo)
    r.raise_for_status()
    sha = next((x.get("sha") for x in r.json().get("tree", []) if x.get("path") == path), None)
    if not sha:
        raise RuntimeError("не найден " + path)
    r = requests.get("%s/git/blobs/%s" % (API, sha), headers=UA, timeout=tmo)
    r.raise_for_status()
    b = r.json()
    content = b.get("content") or ""
    if b.get("encoding") == "base64":
        return base64.b64decode(content).decode("utf-8-sig", "replace")
    return content


def parse_pairs(text):
    pairs = set()
    cur = None
    cur_indent = 0
    for line in (text or "").splitlines():
        m = _IP.match(line)
        if m:
            cur = _valid_ip(m.group(2))
            cur_indent = len(m.group(1))
            continue
        m = _ITEM.match(line)
        if m and len(m.group(1)) <= cur_indent:
            # начался другой элемент списка без ip — порт к старому ip не привязываем
            cur = None
            continue
        m = _PORT.match(line)
        if m and cur:
            port = int(m.group(1))
            if 0 < port < 65536:
                pairs.add((cur, port))
    return pairs


def net24(ip):
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    if a.version != 4:
        return None
    return str(a).rsplit(".", 1)[0]


def load_ru_asn(logger=None):
    if not os.path.isfile("ru_hosting_asn.txt"):
        return set()
    out = set()
    try:
        with open("ru_hosting_asn.txt", "r", encoding="utf-8-sig") as f:
            for ln in f:
                n = _asn_int(ln.split("#", 1)[0])
                if n is not None:
                    out.add(n)
    except Exception:
        pass
    if out:
        (logger or log)("[i] RU-хостинги: %d ASN из ru_hosting_asn.txt" % len(out))
    return out


class Whitelist:
    def __init__(self, pairs, cidrs, nets, ru_asn=None):
        self.pairs = {(_norm_host(ip), p) for ip, p in pairs}
        self.ips = {ip for ip, _ in self.pairs}
        self.nets24 = set(nets)
        self.ru_asn = ru_asn or set()
        self.nets = []
        raw = {4: [], 6: []}
        for c in cidrs:
            try:
                n = ipaddress.ip_network(str(c).strip(), strict=False)
            except ValueError:
                continue
            lo, hi = int(n.network_address), int(n.broadcast_address)
            self.nets.append((lo, hi, n.version))
            raw[n.version].append((lo, hi))
        self.nets.sort()
        # сливаем пересекающиеся диапазоны, чтобы искать бинарным поиском
        self._iv = {}
        for ver, ivs in raw.items():
            ivs.sort()
            merged = []
            for lo, hi in ivs:
                if merged and lo <= merged[-1][1] + 1:
                    if hi > merged[-1][1]:
                        merged[-1][1] = hi
                else:
                    merged.append([lo, hi])
            self._iv[ver] = ([x[0] for x in merged], [x[1] for x in merged])

    def _in_nets(self, a):
        starts, ends = self._iv[a.version]
        v = int(a)
        i = bisect.bisect_right(starts, v) - 1
        return i >= 0 and v <= ends[i]

    def match(self, ip, port, country=None, asn=None):
        host = _norm_host(ip)
        if not host:
            return None
        try:
            p = int(port)
        except (TypeError, ValueError):
            p = None
        if p is not None and (host, p) in self.pairs:
            return "port"
        if host in self.ips:
            return "ip"
        try:
            a = ipaddress.ip_address(host)
        except ValueError:
            a = None  # домен: CIDR/подсеть не проверяем, но ASN и страну — да
        if a is not None:
            if self._in_nets(a):
                return "cidr"
            n = net24(host)
            if n and n in self.nets24:
                return "subnet"
        asn_i = _asn_int(asn)
        if asn_i is not None and asn_i in self.ru_asn:
            return "ru_asn"
        if country and str(country).strip().upper() == "RU":
            return "ru_cc"
        return None


def _read_cache():
    try:
        with open(CACHE, "r", encoding="utf-8") as f:
            d = json.load(f)
    except Exception:
        return None
    return d if isinstance(d, dict) else None


def _is_fresh(d, now, ttl_hours):
    try:
        age = now - float(d.get("ts") or 0)
    except (TypeError, ValueError):
        return False
    return 0 <= age < ttl_hours * 3600


def _unpack(d):
    pairs = set()
    for s in d.get("pairs") or []:
        host, _, p = str(s).rpartition(":")
        if host and p.isdigit():
            pairs.add((host, int(p)))
    return pairs, {str(c) for c in (d.get("cidrs") or [])}


def _write_cache(now, pairs, cidrs):
    data = {"ts": now, "pairs": ["%s:%d" % (h, p) for h, p in sorted(pairs)],
            "cidrs": sorted(cidrs)}
    tmp = CACHE + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, CACHE)  # атомарно, чтобы параллельный запуск не прочитал обрубок
    except OSError:
        pass


def _download(say):
    pairs, failed = set(), False
    for path in FILES:
        try:
            got = parse_pairs(_fetch(path))
        except Exception as e:
            failed = True
            say("[!] БС %s: %s" % (path, type(e).__name__))
            continue
        new = len(got - pairs)
        pairs |= got
        say("[i] БС %s: в файле %d, новых %d (всего %d)" % (path.rsplit("/", 1)[-1], len(got), new, len(pairs)))
    cidrs = set()
    try:
        cidrs = set(_CIDR.findall(_fetch(REPORT)))
    except Exception as e:
        failed = True
        say("[!] БС %s: %s" % (REPORT, type(e).__name__))
    return pairs, cidrs, failed


def load(ttl_hours=24, extra="whitelist_ips.txt", logger=None):
    def say(m):
        if logger:
            logger(m)
        else:
            print(m, flush=True)

    now = time.time()
    cached = _read_cache()
    if cached is not None and _is_fresh(cached, now, ttl_hours):
        pairs, cidrs = _unpack(cached)
    else:
        pairs, cidrs, failed = _download(say)
        if failed and cached is not None:
            # часть источников недоступна — не теряем то, что было в старом кэше
            old_pairs, old_cidrs = _unpack(cached)
            pairs |= old_pairs
            cidrs |= old_cidrs
            say("[!] БС: источники доступны не полностью, добавлен прошлый кэш")
        elif not failed and pairs:
            # кэшируем только полный и непустой результат, иначе сбой сети
            # «отравил» бы кэш пустым списком на ttl_hours часов
            _write_cache(now, pairs, cidrs)

    n24 = {n for n in (net24(ip) for ip, _ in pairs) if n}

    if extra and os.path.isfile(extra):
        try:
            with open(extra, "r", encoding="utf-8-sig") as f:
                lines = f.read().splitlines()
        except OSError as e:
            say("[!] %s: %s" % (extra, type(e).__name__))
            lines = []
        for ln in lines:
            s = ln.split("#", 1)[0].strip()
            if not s:
                continue
            if "/" in s:
                cidrs.add(s)
                continue
            host, port = _split_hostport(s)
            host = _norm_host(host)
            if not host:
                continue
            if port:
                pairs.add((host, port))
            else:
                pairs.add((host, 443))
                pairs.add((host, 80))
            n = net24(host)
            if n:
                n24.add(n)

    return Whitelist(pairs, cidrs, n24, load_ru_asn(logger))