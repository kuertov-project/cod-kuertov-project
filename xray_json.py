"""Парсер Happ/Xray JSON подписок → список ссылок vless/vmess/trojan/ss/hysteria."""
import base64, json
from urllib.parse import quote, urlencode


def _b64(s):
    return base64.b64encode(str(s).encode("utf-8")).decode()


def _stream_q(st):
    """Из streamSettings/outbound строит query-параметры ссылки."""
    if not isinstance(st, dict):
        return {}
    q = {}
    net = st.get("network") or st.get("method") or "tcp"
    q["type"] = {
        "tcp": "tcp", "raw": "tcp",
        "websocket": "ws", "ws": "ws",
        "grpc": "grpc",
        "httpupgrade": "httpupgrade",
        "xhttp": "xhttp", "splithttp": "xhttp",
        "kcp": "kcp", "mkcp": "kcp",
        "hysteria": "tcp",
    }.get(net, net)

    sec = st.get("security") or "none"
    q["security"] = sec if sec in ("tls", "reality") else "none"

    if net in ("ws", "websocket"):
        ws = st.get("wsSettings") or st.get("websocketSettings") or {}
        if ws.get("path"):
            q["path"] = ws["path"]
        if ws.get("host"):
            q["host"] = ws["host"]
    elif net == "httpupgrade":
        hu = st.get("httpupgradeSettings") or {}
        if hu.get("path"):
            q["path"] = hu["path"]
        if hu.get("host"):
            q["host"] = hu["host"]
    elif net == "grpc":
        g = st.get("grpcSettings") or {}
        if g.get("serviceName"):
            q["serviceName"] = g["serviceName"]
        if g.get("authority"):
            q["authority"] = g["authority"]
        if g.get("multiMode"):
            q["mode"] = "multi"
    elif net in ("xhttp", "splithttp"):
        x = st.get("xhttpSettings") or st.get("splithttpSettings") or {}
        if x.get("path"):
            q["path"] = x["path"]
        if x.get("host"):
            q["host"] = x["host"]
        if x.get("mode"):
            q["mode"] = x["mode"]
        if x.get("extra"):
            q["extra"] = json.dumps(x["extra"], ensure_ascii=False)
    elif net in ("kcp", "mkcp"):
        k = st.get("kcpSettings") or {}
        h = k.get("header") or {}
        if h.get("type"):
            q["headerType"] = h["type"]
        if k.get("seed"):
            q["seed"] = k["seed"]
    elif net in ("tcp", "raw"):
        r = st.get("tcpSettings") or st.get("rawSettings") or {}
        h = r.get("header") or {}
        if h.get("type") and h["type"] != "none":
            q["headerType"] = h["type"]
            req = h.get("request") or {}
            hdr = req.get("headers") or {}
            hosts = hdr.get("Host") or []
            if hosts:
                q["host"] = hosts[0]
            paths = req.get("path") or []
            if paths:
                q["path"] = ",".join(paths)
    elif net == "hysteria":
        pass

    if sec == "tls":
        t = st.get("tlsSettings") or {}
        if t.get("serverName"):
            q["sni"] = t["serverName"]
        if t.get("fingerprint"):
            q["fp"] = t["fingerprint"]
        alpn = t.get("alpn")
        if alpn:
            q["alpn"] = ",".join(alpn) if isinstance(alpn, list) else alpn
    elif sec == "reality":
        r = st.get("realitySettings") or {}
        if r.get("serverName"):
            q["sni"] = r["serverName"]
        if r.get("fingerprint"):
            q["fp"] = r["fingerprint"]
        if r.get("publicKey"):
            q["pbk"] = r["publicKey"]
        elif r.get("password"):
            q["pbk"] = r["password"]
        if r.get("shortId"):
            q["sid"] = r["shortId"]
        if r.get("spiderX"):
            q["spx"] = r["spiderX"]
    return q


def _vless(ob):
    s = ob.get("settings") or {}
    vnext = s.get("vnext") or []
    if not vnext:
        return None
    v = vnext[0]
    host = v.get("address")
    port = v.get("port")
    users = v.get("users") or []
    if not host or not port or not users:
        return None
    u = users[0]
    uid = u.get("id")
    if not uid:
        return None
    q = {"encryption": u.get("encryption") or "none"}
    if u.get("flow"):
        q["flow"] = u["flow"]
    q.update(_stream_q(ob.get("streamSettings") or {}))
    qs = urlencode(q, doseq=True)
    return "vless://%s@%s:%d?%s" % (quote(uid, safe=""), host, int(port), qs)


def _vmess(ob):
    s = ob.get("settings") or {}
    vnext = s.get("vnext") or []
    if not vnext:
        return None
    v = vnext[0]
    host = v.get("address")
    port = v.get("port")
    users = v.get("users") or []
    if not host or not port or not users:
        return None
    u = users[0]
    uid = u.get("id")
    if not uid:
        return None
    st = ob.get("streamSettings") or {}
    net = st.get("network") or st.get("method") or "tcp"
    net = {"raw": "tcp", "websocket": "ws", "mkcp": "kcp"}.get(net, net)
    tls = "tls" if (st.get("security") == "tls") else ""
    tls_st = st.get("tlsSettings") or {}
    sni = tls_st.get("serverName") or ""
    fp = tls_st.get("fingerprint") or ""
    alpn = ",".join(tls_st.get("alpn") or []) if tls_st.get("alpn") else ""
    host_hdr = path = ""
    if net in ("ws", "websocket"):
        ws = st.get("wsSettings") or {}
        host_hdr = ws.get("host") or ""
        path = ws.get("path") or ""
    elif net == "httpupgrade":
        hu = st.get("httpupgradeSettings") or {}
        host_hdr = hu.get("host") or ""
        path = hu.get("path") or ""
    elif net == "grpc":
        g = st.get("grpcSettings") or {}
        host_hdr = g.get("authority") or ""
        path = g.get("serviceName") or ""
    elif net == "xhttp":
        x = st.get("xhttpSettings") or {}
        host_hdr = x.get("host") or ""
        path = x.get("path") or ""
    elif net in ("tcp", "raw"):
        r = st.get("tcpSettings") or st.get("rawSettings") or {}
        hdr = (r.get("header") or {})
        if hdr.get("type") == "http":
            req = hdr.get("request") or {}
            hosts = (req.get("headers") or {}).get("Host") or []
            host_hdr = hosts[0] if hosts else ""
            paths = req.get("path") or []
            path = paths[0] if paths else ""
    obj = {"v": "2", "ps": ob.get("tag") or "", "add": host, "port": str(port),
           "id": uid, "scy": (u.get("security") or "auto").lower(), "net": net,
           "type": "", "host": host_hdr, "path": path, "tls": tls, "sni": sni,
           "alpn": alpn, "fp": fp}
    return "vmess://" + _b64(json.dumps(obj, ensure_ascii=False))


def _trojan(ob):
    s = ob.get("settings") or {}
    servers = s.get("servers") or []
    if not servers:
        return None
    sv = servers[0]
    host = sv.get("address")
    port = sv.get("port")
    pw = sv.get("password")
    if not host or not port or not pw:
        return None
    q = _stream_q(ob.get("streamSettings") or {})
    if sv.get("flow"):
        q["flow"] = sv["flow"]
    qs = urlencode(q, doseq=True)
    return "trojan://%s@%s:%d?%s" % (quote(pw, safe=""), host, int(port), qs)


def _shadowsocks(ob):
    s = ob.get("settings") or {}
    host = s.get("address")
    port = s.get("port")
    method = s.get("method")
    pw = s.get("password")
    if not host or not port or not method or not pw:
        return None
    body = _b64("%s:%s" % (method, pw))
    return "ss://%s@%s:%d" % (body, host, int(port))


def _hysteria(ob):
    s = ob.get("settings") or {}
    host = s.get("address")
    port = s.get("port")
    hs = (ob.get("streamSettings") or {}).get("hysteriaSettings") or {}
    auth = hs.get("auth") or hs.get("password") or ""
    if not host or not port or not auth:
        return None
    ver = int(hs.get("version", 2))
    tls = (ob.get("streamSettings") or {}).get("tlsSettings") or {}
    q = {}
    if tls.get("serverName"):
        q["sni"] = tls["serverName"]
    if tls.get("alpn"):
        alpn = tls["alpn"]
        q["alpn"] = ",".join(alpn) if isinstance(alpn, list) else alpn
    if tls.get("fingerprint"):
        q["fp"] = tls["fingerprint"]
    if tls.get("allowInsecure"):
        q["insecure"] = "1"
    if hs.get("protocol"):
        q["protocol"] = hs["protocol"]
    if hs.get("obfs"):
        q["obfs"] = hs["obfs"]
    if hs.get("obfsParam"):
        q["obfsParam"] = hs["obfsParam"]
    if hs.get("upMbps"):
        q["upmbps"] = str(hs["upMbps"])
    if hs.get("downMbps"):
        q["downmbps"] = str(hs["downMbps"])
    if hs.get("pcs"):
        q["pcs"] = hs["pcs"]
    qs = urlencode(q, doseq=True)
    scheme = "hysteria2" if ver == 2 else "hysteria"
    return "%s://%s@%s:%d?%s" % (scheme, quote(auth, safe=""), host, int(port), qs)


_BUILDERS = {
    "vless": _vless,
    "vmess": _vmess,
    "trojan": _trojan,
    "shadowsocks": _shadowsocks,
    "hysteria": _hysteria,
}
SKIP_PROTOCOLS = {"freedom", "blackhole", "dns", "loopback", "http"}


def outbound_to_link(ob):
    if not isinstance(ob, dict):
        return None
    proto = (ob.get("protocol") or "").lower()
    if proto in SKIP_PROTOCOLS:
        return None
    tag = ob.get("tag") or ""
    if tag in ("direct", "block", "proxy") or tag.startswith(("direct", "block", "dns")):
        return None
    builder = _BUILDERS.get(proto)
    if builder is None:
        return None
    try:
        link = builder(ob)
    except Exception:
        return None
    if link is None:
        return None
    if tag:
        link += "#" + quote(tag, safe="")
    return link


def configs_to_links(obj):
    """Принимает Happ/Xray JSON (объект с полем outbounds или массив outbound) — возвращает список ссылок."""
    outbounds = []
    if isinstance(obj, list):
        outbounds = obj
    elif isinstance(obj, dict):
        if isinstance(obj.get("outbounds"), list):
            outbounds = obj["outbounds"]
        elif isinstance(obj.get("outbound"), list):
            outbounds = obj["outbound"]
        elif isinstance(obj.get("outboundDetour"), list):
            outbounds = [obj.get("outbound")] if obj.get("outbound") else []
            outbounds += obj["outboundDetour"]
    out = []
    for ob in outbounds:
        ln = outbound_to_link(ob)
        if ln:
            out.append(ln)
    return out