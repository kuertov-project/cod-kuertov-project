import base64, ipaddress, json, re
from urllib.parse import urlsplit, parse_qs, unquote, quote, urlencode

SUPPORTED = ("vless://", "vmess://", "trojan://", "ss://", "ssr://",
             "hysteria://", "hysteria2://", "hy2://")
DROPPED = ("tuic://", "anytls://", "wireguard://", "wg://", "socks://", "socks5://", "snell://",
           "naive+https://", "naive+http://", "ssr+udp://")
HAPP = ("happ://",)
NET_MAP = {"tcp": "raw", "raw": "raw", "ws": "websocket", "websocket": "websocket", "grpc": "grpc",
           "httpupgrade": "httpupgrade", "xhttp": "xhttp", "splithttp": "xhttp",
           "kcp": "mkcp", "mkcp": "mkcp"}
REMOVED_NET = {"h2", "h3", "http", "quic"}
UNSUPPORTED_NET = {"xdrive", "masque"}
_HOST = re.compile(r"[A-Za-z0-9_\-\u0080-\uffff]+")
_B64L = re.compile(r"[A-Za-z0-9+/=_\-]+")
_B64B = re.compile(r"[A-Za-z0-9+/=_\-\s]+")
MAX_LINE = 2048


class Skip(Exception):
    pass


def clean_host(h):
    if h is None:
        return None
    h = str(h).strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1].strip()
    if not h:
        return None
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    if any(c.isspace() for c in h):
        return None
    h = h.rstrip(".")
    if not h or h.startswith(".") or ".." in h or len(h) > 253:
        return None
    for lab in h.split("."):
        if not lab or len(lab) > 63 or lab.startswith("-") or lab.endswith("-"):
            return None
        if not _HOST.fullmatch(lab):
            return None
    try:
        return h.encode("idna").decode("ascii")
    except Exception:
        return None


def b64_any(s):
    s = re.sub(r"\s+", "", s)
    s += "=" * (-len(s) % 4)
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return dec(s).decode("utf-8", "strict")
        except Exception:
            continue
    raise Skip("не удалось декодировать base64")


def decode_happ(p):
    if not p:
        return None
    try:
        p = p.replace("-", "+").replace("_", "/")
        p += "=" * (-len(p) % 4)
        return base64.b64decode(p).decode("utf-8", "replace")
    except Exception:
        return None


def looks_b64(s):
    s = s.strip()
    return len(s) >= 16 and bool(_B64L.fullmatch(s))


def try_b64(s):
    try:
        return b64_any(s)
    except Skip:
        return None


def qflat(u):
    return {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}


def _split(link):
    try:
        return urlsplit(link)
    except ValueError:
        raise Skip("некорректный URL")


def hostport(u):
    try:
        port = u.port
    except ValueError:
        raise Skip("некорректный порт")
    host = clean_host(u.hostname)
    if not host:
        raise Skip("нет/некорректный host")
    if not port or not 1 <= port <= 65535:
        raise Skip("нет/некорректный порт")
    return host, port


def build_stream(q, default_security="none"):
    net = (q.get("type") or q.get("network") or "tcp").lower()
    if net in REMOVED_NET:
        raise Skip("транспорт %s удалён в Xray 26.x" % net)
    if net in UNSUPPORTED_NET:
        raise Skip("транспорт %s: нет стандарта ссылки" % net)
    if net not in NET_MAP:
        raise Skip("неизвестный транспорт: %s" % net)
    net = NET_MAP[net]
    sec = (q.get("security") or default_security).lower()
    if sec not in ("tls", "reality"):
        sec = "none"
    st = {"method": net, "security": sec}
    host = q.get("host", "")
    path = q.get("path", "") or "/"
    if net == "raw":
        if (q.get("headerType") or "none").lower() == "http":
            req = {"path": [p.strip() for p in path.split(",") if p.strip()] or ["/"]}
            if host:
                req["headers"] = {"Host": [h.strip() for h in host.split(",") if h.strip()]}
            st["rawSettings"] = {"header": {"type": "http", "request": req}}
        else:
            st["rawSettings"] = {"header": {"type": "none"}}
    elif net == "websocket":
        ed = q.get("ed")
        if ed and "ed=" not in path:
            path += ("&" if "?" in path else "?") + "ed=" + ed
        ws = {"path": path}
        if host:
            ws["host"] = host
        st["wsSettings"] = ws
    elif net == "httpupgrade":
        hu = {"path": path}
        if host:
            hu["host"] = host
        st["httpupgradeSettings"] = hu
    elif net == "grpc":
        st["grpcSettings"] = {"serviceName": q.get("serviceName") or q.get("path") or "",
                              "authority": q.get("authority") or host,
                              "multiMode": (q.get("mode") or "").lower() == "multi"}
    elif net == "xhttp":
        x = {"path": path, "mode": q.get("mode") or "auto"}
        if host:
            x["host"] = host
        if q.get("extra"):
            try:
                x["extra"] = json.loads(q["extra"])
            except Exception:
                pass
        st["xhttpSettings"] = x
    elif net == "mkcp":
        k = {"header": {"type": (q.get("headerType") or "none").lower()}}
        if q.get("seed"):
            k["seed"] = q["seed"]
        st["kcpSettings"] = k
    if sec == "tls":
        t = {}
        sni = q.get("sni") or q.get("peer") or (host.split(",")[0].strip() if host else "")
        if sni:
            t["serverName"] = sni
        if q.get("alpn"):
            t["alpn"] = [a.strip() for a in q["alpn"].split(",") if a.strip()]
        for s, d in (("fp", "fingerprint"), ("pcs", "pinnedPeerCertSha256"),
                     ("vcn", "verifyPeerCertByName"), ("ech", "echConfigList"),
                     ("cs", "cipherSuites")):
            if q.get(s):
                t[d] = q[s]
        st["tlsSettings"] = t
    elif sec == "reality":
        if not q.get("pbk"):
            raise Skip("REALITY: нет publicKey (pbk)")
        r = {"serverName": q.get("sni") or host, "fingerprint": q.get("fp") or "chrome",
             "password": q["pbk"], "shortId": q.get("sid", ""), "spiderX": q.get("spx", "")}
        if q.get("pqv"):
            r["mldsa65Verify"] = q["pqv"]
        st["realitySettings"] = r
    return st


def parse_link(link):
    link = link.strip()
    low = link.lower()
    if len(link) > MAX_LINE:
        raise Skip("слишком длинная строка")
    if low.startswith("vless://"):
        u = _split(link)
        host, port = hostport(u)
        uid = unquote(u.username or "")
        if not uid:
            raise Skip("VLESS: нет id")
        q = qflat(u)
        user = {"id": uid, "encryption": q.get("encryption") or "none", "level": 0}
        if q.get("flow"):
            user["flow"] = q["flow"]
        return {"protocol": "vless", "tag": "proxy",
                "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
                "streamSettings": build_stream(q, "none")}
    if low.startswith("vmess://"):
        try:
            data = json.loads(b64_any(link[8:]))
        except Skip:
            raise
        except Exception:
            raise Skip("VMess: не JSON")
        if not isinstance(data, dict):
            raise Skip("VMess: не объект")
        host = clean_host(data.get("add"))
        try:
            port = int(str(data.get("port") or 0))
        except ValueError:
            raise Skip("VMess: неверный порт")
        uid = str(data.get("id") or "")
        if not host or not 1 <= port <= 65535 or not uid:
            raise Skip("VMess: нет add/port/id")
        net = str(data.get("net") or "tcp").lower()
        q = {"type": net,
             "security": "tls" if str(data.get("tls", "")).lower() == "tls" else "none",
             "sni": str(data.get("sni") or ""), "host": str(data.get("host") or ""),
             "path": str(data.get("path") or ""), "headerType": str(data.get("type") or ""),
             "fp": str(data.get("fp") or ""), "alpn": str(data.get("alpn") or "")}
        if net == "grpc":
            q["serviceName"] = q["path"]
            q["authority"] = q["host"]
        return {"protocol": "vmess", "tag": "proxy",
                "settings": {"vnext": [{"address": host, "port": port, "users": [{"id": uid,
                    "security": str(data.get("scy") or "auto").lower(), "level": 0}]}]},
                "streamSettings": build_stream(q, "none")}
    if low.startswith("trojan://"):
        u = _split(link)
        host, port = hostport(u)
        pw = unquote(u.username or "")
        if not pw:
            raise Skip("Trojan: нет пароля")
        q = qflat(u)
        s = {"address": host, "port": port, "password": pw, "level": 0}
        if q.get("flow"):
            s["flow"] = q["flow"]
        return {"protocol": "trojan", "tag": "proxy", "settings": s,
                "streamSettings": build_stream(q, "tls")}
    if low.startswith("ss://"):
        body = link[5:].split("#", 1)[0]
        body, _, query = body.partition("?")
        qq = {k: v[0] for k, v in parse_qs(query, keep_blank_values=True).items()}
        if qq.get("plugin"):
            raise Skip("SS-плагины Xray не поддерживает")
        try:
            if "@" in body:
                ui, _, hp = body.rpartition("@")
                d = unquote(ui)
                if ":" not in d:
                    d = b64_any(ui)
                if ":" not in d:
                    raise Skip("SS: нет method:password")
                method, password = d.split(":", 1)
                m = re.match(r"^(.+):(\d+)$", hp.rstrip("/"))
                if not m:
                    raise Skip("SS: нет host:port")
                host, port = m.group(1), int(m.group(2))
            else:
                m = re.match(r"^(.+?):(.+)@(.+):(\d+)$", b64_any(body))
                if not m:
                    raise Skip("SS: неверный legacy-формат")
                method, password, host, port = m.group(1), m.group(2), m.group(3), int(m.group(4))
        except Skip:
            raise
        except ValueError:
            raise Skip("SS: некорректный порт")
        method = method.lower()
        if method in ("none", "plain"):
            raise Skip("SS: метод none/plain удалён")
        if not password:
            raise Skip("SS: пустой пароль")
        host = clean_host(host)
        if not host or not 1 <= port <= 65535:
            raise Skip("SS: некорректный host/port")
        return {"protocol": "shadowsocks", "tag": "proxy",
                "settings": {"address": host, "port": port, "method": method,
                             "password": password, "level": 0},
                "streamSettings": {"method": "raw", "security": "none"}}
    if low.startswith("ssr://"):
        try:
            body = link[6:].split("#", 1)[0].partition("?")[0]
            m = re.match(r"^([^:]+):(\d+):([^:]*):([^:]+):([^:]*):([^/?]+)", b64_any(body))
            if not m:
                raise Skip("SSR: неверный формат")
            host, port, method = m.group(1), int(m.group(2)), m.group(4).lower()
            try:
                password = b64_any(m.group(6))
            except Skip:
                password = unquote(m.group(6))
        except Skip:
            raise
        except Exception:
            raise Skip("SSR: неверный формат")
        host = clean_host(host)
        if not host or not 1 <= port <= 65535 or not password:
            raise Skip("SSR: host/port/пароль")
        return {"protocol": "shadowsocks", "tag": "proxy",
                "settings": {"address": host, "port": port, "method": method,
                             "password": password, "level": 0},
                "streamSettings": {"method": "raw", "security": "none"}}
    if low.startswith(("hysteria2://", "hy2://")):
        u = _split(link)
        host, port = hostport(u)
        auth = unquote(u.username or "")
        if not auth:
            raise Skip("Hysteria2: нет auth")
        q = qflat(u)
        if q.get("obfs"):
            raise Skip("Hysteria2 obfs Xray не поддерживает")
        if q.get("mport") or q.get("ports"):
            raise Skip("Hysteria2 port-hopping не поддерживается")
        tls = {"serverName": q.get("sni") or host,
               "alpn": [a for a in (q.get("alpn") or "h3").split(",") if a],
               "fingerprint": q.get("fp") or "chrome"}
        if q.get("pcs"):
            tls["pinnedPeerCertSha256"] = q["pcs"]
        return {"protocol": "hysteria", "tag": "proxy",
                "settings": {"version": 2, "address": host, "port": port},
                "streamSettings": {"method": "hysteria", "security": "tls", "tlsSettings": tls,
                                   "hysteriaSettings": {"version": 2, "auth": auth}}}
    if low.startswith("hysteria://"):
        u = _split(link)
        host, port = hostport(u)
        q = qflat(u)
        auth = unquote(u.username or "") or q.get("auth") or q.get("password") or ""
        if not auth:
            raise Skip("Hysteria v1: нет auth")
        tls = {"serverName": q.get("peer") or q.get("sni") or host,
               "alpn": [a for a in (q.get("alpn") or "h3").split(",") if a]}
        if q.get("insecure") in ("1", "true"):
            tls["allowInsecure"] = True
        hs = {"version": 1, "auth": auth}
        for s, d in (("protocol", "protocol"), ("obfs", "obfs"), ("obfsParam", "obfsParam")):
            if q.get(s):
                hs[d] = q[s]
        for s, d in (("upmbps", "upMbps"), ("downmbps", "downMbps")):
            if q.get(s):
                try:
                    hs[d] = int(q[s])
                except Exception:
                    pass
        return {"protocol": "hysteria", "tag": "proxy",
                "settings": {"version": 1, "address": host, "port": port},
                "streamSettings": {"method": "hysteria", "security": "tls", "tlsSettings": tls,
                                   "hysteriaSettings": hs}}
    for p in DROPPED:
        if low.startswith(p):
            raise Skip("%s: протокол отключён" % p[:-3])
    if low.startswith(HAPP):
        raise Skip("happ:// это подписка, не прокси")
    raise Skip("неподдерживаемая схема")


def server_addr(ob):
    s = ob.get("settings") or {}
    if s.get("vnext"):
        return s["vnext"][0].get("address"), s["vnext"][0].get("port")
    if s.get("servers"):
        return s["servers"][0].get("address"), s["servers"][0].get("port")
    return s.get("address"), s.get("port")


def canonical(ob):
    return json.dumps({k: v for k, v in ob.items() if k != "tag"},
                      sort_keys=True, ensure_ascii=False)


def to_legacy(ob):
    import copy
    o = copy.deepcopy(ob)
    st = o.get("streamSettings") or {}
    net = st.pop("method", None) or st.get("network") or "tcp"
    st["network"] = {"raw": "tcp", "websocket": "ws", "mkcp": "kcp"}.get(net, net)
    if "rawSettings" in st:
        st["tcpSettings"] = st.pop("rawSettings")
    r = st.get("realitySettings")
    if isinstance(r, dict) and "password" in r:
        r["publicKey"] = r.pop("password")
    return o


def hysteria_variants(ob):
    hs0 = (ob.get("streamSettings") or {}).get("hysteriaSettings") or {}
    auth = hs0.get("auth") or hs0.get("password") or ""
    for field in ("auth", "password"):
        for wv in (True, False):
            hs = {field: auth}
            if wv:
                hs["version"] = hs0.get("version", 2)
            for k in ("protocol", "upMbps", "downMbps", "obfs", "obfsParam"):
                if hs0.get(k):
                    hs[k] = hs0[k]
            yield hs


def set_remark(link, name):
    try:
        if link.lower().startswith("vmess://"):
            d = json.loads(b64_any(link[8:]))
            d["ps"] = name
            return "vmess://" + base64.b64encode(
                json.dumps(d, ensure_ascii=False).encode()).decode()
        return link.split("#", 1)[0] + "#" + quote(name, safe="")
    except Exception:
        return link


def endpoint_of(ob):
    from kuertov import geo
    h, p = server_addr(ob)
    if not h:
        return ""
    return "%s:%s" % (geo.resolve_ip_cached(h) or h, p)


def content_hint(text, unsup=0):
    t = (text or "").strip()
    low = t[:400].lower()
    if not t:
        return "пустой ответ"
    if low.startswith(("<!doctype html", "<html", "<head")) or "<html" in low:
        return "HTML"
    if "proxies:" in low or low.startswith(("port:", "mixed-port:", "allow-lan:")):
        return "Clash YAML (не поддерживается)"
    if t.startswith(("{", "[")):
        return "JSON без ссылок"
    if unsup:
        return "только отброшенные схемы: %d" % unsup
    return "нераспознанный формат"


def extract_links(text, _d=0):
    text = (text or "").replace("\ufeff", "").strip()
    if _d > 3 or not text:
        return [], 0
    low = text.lower()
    if low.startswith("data:") and ";base64," in low:
        text = text[low.index(";base64,") + 8:].strip()
    if low.startswith(HAPP):
        try:
            u = urlsplit(text)
            dec = decode_happ(u.path.lstrip("/") or u.netloc)
            if dec:
                return extract_links(dec, _d + 1)
        except Exception:
            pass
    if text[:1] in ("{", "["):
        try:
            obj = json.loads(text)
        except Exception:
            obj = None
        if obj is not None:
            try:
                from kuertov import xray_json
            except Exception:
                xray_json = None
            if xray_json is not None:
                try:
                    got = xray_json.configs_to_links(obj)
                except Exception:
                    got = []
                if got:
                    seen, res = set(), []
                    for l in got:
                        if l not in seen:
                            seen.add(l)
                            res.append(l)
                    return res, 0
    out, unsup = [], 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if len(line) > MAX_LINE:
            continue
        ll = line.lower()
        if ll.startswith(SUPPORTED):
            out.append(line)
            continue
        if ll.startswith(DROPPED):
            unsup += 1
            continue
        if ll.startswith(HAPP):
            try:
                dec = decode_happ(urlsplit(line).path.lstrip("/"))
                if dec:
                    g, u = extract_links(dec, _d + 1)
                    out += g
                    unsup += u
            except Exception:
                pass
            continue
        if "://" not in line and looks_b64(line):
            dec = try_b64(line)
            if dec and ("://" in dec or _B64B.fullmatch(dec.strip())):
                g, u = extract_links(dec, _d + 1)
                out += g
                unsup += u
                continue
        if re.match(r"^[a-z][a-z0-9+.\-]*://", line, re.I):
            unsup += 1
    if out:
        return out, unsup
    if "://" not in text and len(text) >= 16 and _B64B.fullmatch(text):
        dec = try_b64(text)
        if dec and dec.strip() != text:
            g, u = extract_links(dec, _d + 1)
            if g:
                return g, u
    return out, unsup