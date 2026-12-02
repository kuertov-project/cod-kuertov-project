import os, re, time, threading
import requests
from kuertov.config import CDN_EXCLUDE_FILE, log
from kuertov import ratelimit

_ASN_CACHE = {}
_LOCK = threading.Lock()
_EXCLUDE = None


def _load_exclude():
    global _EXCLUDE
    if _EXCLUDE is not None:
        return _EXCLUDE
    _EXCLUDE = set()
    if not os.path.isfile(CDN_EXCLUDE_FILE):
        _write_default()
    try:
        with open(CDN_EXCLUDE_FILE, "r", encoding="utf-8-sig") as f:
            for ln in f:
                s = ln.split("#", 1)[0].strip()
                if s.isdigit():
                    _EXCLUDE.add(int(s))
    except Exception:
        pass
    log("[i] CDN-исключения: %d ASN" % len(_EXCLUDE))
    return _EXCLUDE


def _write_default():
    default = [("13335", "Cloudflare"), ("15169", "Google"), ("8075", "Microsoft"),
               ("16509", "Amazon"), ("20940", "Akamai"), ("54113", "Fastly"),
               ("14061", "DigitalOcean"), ("16276", "OVH"), ("20473", "Vultr"),
               ("63949", "Linode/Akamai"), ("36351", "SoftLayer"), ("24940", "Hetzner"),
               ("12876", "Scaleway")]
    with open(CDN_EXCLUDE_FILE, "w", encoding="utf-8", newline="\n") as f:
        f.write("# ASN, которые исключаем (CDN/облака)\n# Формат: ASN # имя\n")
        for asn, name in default:
            f.write("%s # %s\n" % (asn, name))


def asn_of(ip):
    if not ip:
        return None, None
    with _LOCK:
        if ip in _ASN_CACHE:
            rec = _ASN_CACHE[ip]
            if rec[2] is None or time.time() - rec[2] < 86400:
                return rec[0], rec[1]
    try:
        ratelimit.wait()
        r = requests.get("https://stat.ripe.net/data/whois/data.json?resource=%s" % ip, timeout=8)
        if r.status_code != 200:
            return None, None
        data = r.json()
        for rec in data.get("data", {}).get("records", []):
            for field in rec:
                if field.get("key") == "origin":
                    v = field.get("value", "")
                    m = re.match(r"AS(\d+)", v)
                    if m:
                        asn = int(m.group(1))
                        org = ""
                        for f2 in rec:
                            if f2.get("key") in ("descr", "org-name", "orgname"):
                                org = f2.get("value", "")
                                break
                        with _LOCK:
                            _ASN_CACHE[ip] = (asn, org, time.time())
                        return asn, org
    except Exception:
        pass
    with _LOCK:
        _ASN_CACHE[ip] = (None, None, time.time())
    return None, None


def is_excluded(ip):
    asn, _ = asn_of(ip)
    if asn is None:
        return False
    return asn in _load_exclude()