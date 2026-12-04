import ipaddress, re, socket, threading, time
from collections import Counter
from urllib.parse import unquote
import requests
from kuertov.config import log

COUNTRY_RU = {
    "RU": "Россия", "DE": "Германия", "NL": "Нидерланды", "FR": "Франция", "GB": "Великобритания",
    "US": "США", "FI": "Финляндия", "EE": "Эстония", "LV": "Латвия", "LT": "Литва", "PL": "Польша",
    "CZ": "Чехия", "SK": "Словакия", "AT": "Австрия", "CH": "Швейцария", "SE": "Швеция", "NO": "Норвегия",
    "DK": "Дания", "IS": "Исландия", "IE": "Ирландия", "ES": "Испания", "PT": "Португалия", "IT": "Италия",
    "GR": "Греция", "TR": "Турция", "UA": "Украина", "BY": "Беларусь", "KZ": "Казахстан", "MD": "Молдова",
    "GE": "Грузия", "AM": "Армения", "AZ": "Азербайджан", "RS": "Сербия", "BG": "Болгария", "RO": "Румыния",
    "HU": "Венгрия", "HR": "Хорватия", "SI": "Словения", "BA": "Босния", "MK": "Македония", "AL": "Албания",
    "ME": "Черногория", "LU": "Люксембург", "BE": "Бельгия", "CA": "Канада", "MX": "Мексика", "BR": "Бразилия",
    "AR": "Аргентина", "CL": "Чили", "CO": "Колумбия", "PE": "Перу", "AU": "Австралия", "NZ": "Новая Зеландия",
    "JP": "Япония", "KR": "Южная Корея", "CN": "Китай", "HK": "Гонконг", "TW": "Тайвань", "SG": "Сингапур",
    "IN": "Индия", "ID": "Индонезия", "TH": "Таиланд", "VN": "Вьетнам", "MY": "Малайзия", "PH": "Филиппины",
    "AE": "ОАЭ", "IL": "Израиль", "SA": "Саудовская Аравия", "QA": "Катар", "EG": "Египет", "ZA": "ЮАР",
    "NG": "Нигерия", "KE": "Кения", "MA": "Марокко", "IR": "Иран", "IQ": "Ирак", "PK": "Пакистан", "BD": "Бангладеш",
    "UZ": "Узбекистан", "KG": "Кыргызстан", "TJ": "Таджикистан", "TM": "Туркменистан", "MN": "Монголия",
    "CY": "Кипр", "MT": "Мальта", "LI": "Лихтенштейн", "MC": "Монако", "AD": "Андорра", "GI": "Гибралтар",
    "FO": "Фареры", "GL": "Гренландия", "IM": "Остров Мэн", "JE": "Джерси", "GG": "Гернси", "AX": "Аланды",
    "SC": "Сейшелы", "PA": "Панама", "XK": "Косово",
}
ALIAS = {
    "usa": "US", "сша": "US", "америка": "US", "germany": "DE", "германия": "DE", "netherlands": "NL",
    "нидерланды": "NL", "голландия": "NL", "france": "FR", "франция": "FR", "uk": "GB", "britain": "GB",
    "великобритания": "GB", "finland": "FI", "финляндия": "FI", "estonia": "EE", "эстония": "EE", "latvia": "LV",
    "латвия": "LV", "lithuania": "LT", "литва": "LT", "poland": "PL", "польша": "PL", "sweden": "SE", "швеция": "SE",
    "norway": "NO", "норвегия": "NO", "spain": "ES", "испания": "ES", "italy": "IT", "италия": "IT", "turkey": "TR",
    "турция": "TR", "russia": "RU", "россия": "RU", "ukraine": "UA", "украина": "UA", "kazakhstan": "KZ",
    "казахстан": "KZ", "moldova": "MD", "молдова": "MD", "georgia": "GE", "грузия": "GE", "serbia": "RS",
    "сербия": "RS", "bulgaria": "BG", "болгария": "BG", "romania": "RO", "румыния": "RO", "hungary": "HU",
    "венгрия": "HU", "austria": "AT", "австрия": "AT", "switzerland": "CH", "швейцария": "CH", "czech": "CZ",
    "чехия": "CZ", "ireland": "IE", "ирландия": "IE", "canada": "CA", "канада": "CA", "japan": "JP", "япония": "JP",
    "korea": "KR", "корея": "KR", "singapore": "SG", "сингапур": "SG", "hong kong": "HK", "гонконг": "HK",
    "china": "CN", "китай": "CN", "india": "IN", "индия": "IN", "australia": "AU", "австралия": "AU",
    "emirates": "AE", "оаэ": "AE", "israel": "IL", "израиль": "IL", "cyprus": "CY", "кипр": "CY", "greece": "GR",
    "греция": "GR", "portugal": "PT", "португалия": "PT", "belgium": "BE", "бельгия": "BE", "luxembourg": "LU",
    "люксембург": "LU", "iceland": "IS", "исландия": "IS", "croatia": "HR", "хорватия": "HR", "slovakia": "SK",
    "словакия": "SK", "albania": "AL", "албания": "AL",
}

_IPS = {}          # host -> (ip, ts) — с TTL, иначе при долгой работе копится мусор и устаревшие IP
_IPS_TTL = 1800.0  # 30 минут
_LOCK = threading.Lock()
_UA = {"User-Agent": "kuertov/1.0"}


def is_ip(h):
    try:
        ipaddress.ip_address(h)
        return True
    except Exception:
        return False


def resolve_all_ips(host):
    if not host:
        return []
    if is_ip(host):
        return [host]
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except Exception:
        return []
    out = []
    for i in infos:
        ip = i[4][0]
        if ip not in out:
            out.append(ip)
    return out


def resolve_ip_cached(host):
    if not host:
        return None
    if is_ip(host):
        return host
    now = time.time()
    with _LOCK:
        rec = _IPS.get(host)
        if rec and now - rec[1] < _IPS_TTL:
            return rec[0]
    ips = resolve_all_ips(host)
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


def flag_of(cc):
    if not cc or len(cc) != 2 or not cc.isalpha():
        return "🌐"
    cc = cc.upper()
    return chr(0x1F1E6 + ord(cc[0]) - 65) + chr(0x1F1E6 + ord(cc[1]) - 65)


def cc_from_text(text):
    if not text:
        return None
    for i in range(len(text) - 1):
        a, b = ord(text[i]), ord(text[i + 1])
        if 0x1F1E6 <= a <= 0x1F1FF and 0x1F1E6 <= b <= 0x1F1FF:
            cc = chr(65 + a - 0x1F1E6) + chr(65 + b - 0x1F1E6)
            if cc in COUNTRY_RU:
                return cc
    m = re.search(r"[\[\(\|_\-]([A-Za-z]{2})[\]\)\|_\-]", text)
    if m and m.group(1).upper() in COUNTRY_RU:
        return m.group(1).upper()
    low = text.lower()
    for a in sorted(ALIAS, key=len, reverse=True):
        if a in low:
            return ALIAS[a]
    return None


def _ripe_geo(ip, timeout=12):
    """RIPE Stat — тот же сервис, что уже работает в CDN-фильтре."""
    try:
        r = requests.get("https://stat.ripe.net/data/maxmind-geo-lite/data.json",
                         params={"resource": ip}, headers=_UA, timeout=timeout)
        if r.status_code != 200:
            return None, None
        data = r.json().get("data") or {}
        for res in data.get("located_resources") or []:
            for loc in res.get("locations") or []:
                cc = str(loc.get("country") or loc.get("country_code") or "").strip().upper()
                city = str(loc.get("city") or "").strip()
                if len(cc) == 2 and cc.isalpha():
                    return cc, city or None
    except Exception:
        pass
    return None, None


def _ipwho_geo(ip, timeout=12):
    """Резервный источник, HTTPS, без ключа."""
    try:
        r = requests.get("https://ipwho.is/%s" % ip, headers=_UA, timeout=timeout)
        if r.status_code != 200:
            return None, None
        d = r.json()
        if d.get("success") is False:
            return None, None
        cc = str(d.get("country_code") or "").strip().upper()
        city = str(d.get("city") or "").strip()
        if len(cc) == 2 and cc.isalpha():
            return cc, city or None
    except Exception:
        pass
    return None, None


def _geo_batch(ips):
    res = {}
    if not ips:
        return res
    ripe_fail = 0
    for n, ip in enumerate(ips, 1):
        cc = city = None
        if ripe_fail < 3:
            cc, city = _ripe_geo(ip)
            if not cc:
                ripe_fail += 1
        if not cc:
            cc, city = _ipwho_geo(ip)
        if cc:
            res[ip] = (cc, city)
        if n % 25 == 0:
            log("[i] гео: %d/%d" % (n, len(ips)))
        time.sleep(0.15)
    if not res:
        log("[i] геолокация недоступна — имена без городов")
    else:
        log("[i] гео определено: %d из %d" % (len(res), len(ips)))
    return res


def make_names(items, store, online=True, info=None):
    info = info or {}
    rows = []
    need = {}
    from kuertov import links
    for ms, link, ob, key in items:
        remark = unquote(link.split("#", 1)[1]) if "#" in link else ""
        ccr = cc_from_text(remark)
        host, _ = links.server_addr(ob)
        ip = resolve_ip_cached(host) if host else None
        cc = city = None
        if ip and store:
            cc, city = store.geo_get(ip)
        rows.append({"cc": cc or ccr, "city": city, "ip": ip, "link": link})
        if ip and (not cc or not city) and online:
            need[ip] = True
    if need and online:
        got = _geo_batch(sorted(need))
        if store:
            for ip, (cc, city) in got.items():
                store.geo_set(ip, cc, city)
        for r in rows:
            if r["ip"] and r["ip"] in got:
                cc, city = got[r["ip"]]
                if not r["city"]:
                    r["city"] = city
                if not r["cc"]:
                    r["cc"] = cc
    bases = []
    for r in rows:
        cc = (r["cc"] or "").upper()
        country = COUNTRY_RU.get(cc, cc or "")
        city = r["city"]
        if city and country:
            base = "%s - %s" % (city, country)
        else:
            base = city or country or "Неизвестно"
        bases.append(base)
    cnt = Counter(bases)
    seen = Counter()
    names = []
    for r, base in zip(rows, bases):
        seen[base] += 1
        cand = base if cnt[base] == 1 else "%s %d" % (base, seen[base])
        li = info.get(r["link"], {})
        if not li.get("is_lte") and li.get("tg_checked"):
            if not li.get("tg_web") and not li.get("tg_dc"):
                cand += " (нет TG)"
            elif not li.get("tg_dc"):
                cand += " (TG только web)"
        names.append(("%s %s" % (flag_of((r["cc"] or "").upper()), cand)).strip())
    return names