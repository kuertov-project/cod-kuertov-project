#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""install_all.py — создаёт все файлы проекта kuertov-parser.
Запуск: python install_all.py
Существующие файлы перезаписываются. Бэкап сделай заранее:
  xcopy /E /I /H /Y . D:\kuertov-backup
"""
import os

F = {}

# ========================= ПАКЕТ KUERTOV =========================

F["kuertov/__init__.py"] = ""

F["kuertov/config.py"] = r'''
import os, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES="sources.txt"; TG_SOURCES="tg_sources.txt"; TG_URLS="tg_urls.txt"
CACHE="dead_cache.db"; OUT="kuertov_sub"; METRICS="parser_metrics.jsonl"
LTE_DEBUG="lte_debug.txt"; REPO="alexprokopev2007/kuertov_sub"; BRANCH="main"
LOG_FILE="log.txt"
MIN_XRAY=(26,10,31)
TRACE="https://cp.cloudflare.com/cdn-cgi/trace"
GEN_PROBES=("https://cp.cloudflare.com/generate_204","https://www.gstatic.com/generate_204")
TG_WEB=("https://t.me/","https://web.telegram.org/")
TG_DC=("149.154.167.50","149.154.175.50","91.108.56.130","91.108.4.200","91.108.8.100")
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36"
DOH_URL="https://1.1.1.1/dns-query"
CDN_EXCLUDE_FILE="cdn_exclude.txt"
RU_ASN_FILE="ru_hosting_asn.txt"
DEFAULT_WORKERS=12; DEFAULT_SRC_WORKERS=4; DEFAULT_RPS=150.0
SOURCE_TTL=7*86400; SOFT_SOURCE_TTL=86400; NET_SOURCE_TTL=6*3600; GEO_TTL=30*86400
TCP_CACHE_TTL=300.0; MIN_HOST_INTERVAL=2.0; HOST_COOLDOWN_SEC=30.0
_STAGES={}; _STAGES_LOCK=threading.Lock(); _LOG_LOCK=threading.Lock()
def stage_inc(name,n=1):
    with _STAGES_LOCK: _STAGES[name]=_STAGES.get(name,0)+n
def stages():
    with _STAGES_LOCK: return dict(_STAGES)
def reset_stages():
    with _STAGES_LOCK: _STAGES.clear()
def log(m):
    s="%s  %s"%(time.strftime("%H:%M:%S"),m)
    with _LOG_LOCK:
        print(s,flush=True)
        try:
            with open(LOG_FILE,"a",encoding="utf-8") as f: f.write(s+"\n")
        except Exception: pass
'''

F["kuertov/ratelimit.py"] = r'''
import threading, time
class Bucket:
    def __init__(self,rate=150.0,burst=60):
        self.rate=rate; self.burst=burst; self.tokens=float(burst)
        self.last=time.monotonic(); self.lock=threading.Lock()
    def acquire(self,n=1):
        while True:
            with self.lock:
                now=time.monotonic(); dt=now-self.last
                self.tokens=min(self.burst,self.tokens+dt*self.rate); self.last=now
                if self.tokens>=n: self.tokens-=n; return
            time.sleep(1.0/self.rate)
BUCKET=Bucket()
def wait(n=1): BUCKET.acquire(n)
'''

F["kuertov/dns.py"] = r'''
import ipaddress, socket, threading, time
import requests
from kuertov.config import DOH_URL, log
from kuertov import ratelimit
_IPS={}; _LOCK=threading.Lock()
_DOH_CACHE={}; _DOH_LOCK=threading.Lock()
def is_ip(h):
    try: ipaddress.ip_address(h); return True
    except Exception: return False
def resolve_all(host):
    if not host: return []
    if is_ip(host): return [host]
    try:
        ratelimit.wait()
        infos=socket.getaddrinfo(host,None,proto=socket.IPPROTO_TCP)
    except Exception: return []
    out=[]
    for i in infos:
        ip=i[4][0]
        if ip not in out: out.append(ip)
    return out
def resolve(host):
    if not host: return None
    if is_ip(host): return host
    with _LOCK:
        if host in _IPS: return _IPS[host]
    ips=resolve_all(host); ip=None
    for c in ips:
        try:
            if not ipaddress.ip_address(c).is_private: ip=c; break
        except Exception: pass
    ip=ip or (ips[0] if ips else None)
    with _LOCK: _IPS[host]=ip
    return ip
def doh(host):
    with _DOH_LOCK:
        if host in _DOH_CACHE:
            rec=_DOH_CACHE[host]
            if time.time()-rec[0]<300: return rec[1]
    try:
        ratelimit.wait()
        r=requests.get(DOH_URL,params={"name":host,"type":"A"},
                       headers={"Accept":"application/dns-json"},timeout=5)
        if r.status_code!=200: return None
        data=r.json()
        if data.get("Status") not in (0,3): return None
        ips=[]
        for ans in data.get("Answer",[]):
            if ans.get("type") in (1,28):
                v=ans.get("data","")
                try: ipaddress.ip_address(v); ips.append(v)
                except Exception: pass
        with _DOH_LOCK: _DOH_CACHE[host]=(time.time(),ips)
        return ips
    except Exception: return None
def check(host):
    sys_ips=resolve_all(host)
    if not sys_ips: return "unresolvable",[],[],"системный DNS не вернул IP"
    priv=[ip for ip in sys_ips if ipaddress.ip_address(ip).is_private]
    if len(priv)==len(sys_ips): return "private",sys_ips,[],"только приватные IP"
    doh_ips=doh(host)
    if doh_ips is None: return "ok",sys_ips,[],"DoH недоступен"
    if not doh_ips: return "nxdomain",sys_ips,doh_ips,"домен не существует по DoH"
    if set(sys_ips)!=set(doh_ips): return "spoof",sys_ips,doh_ips,"расхождение DNS"
    return "ok",sys_ips,doh_ips,""
def precheck(links,parse_fn,server_fn):
    out=[]; cache={}
    for link in links:
        try: ob=parse_fn(link)
        except Exception as e:
            out.append((link,None,"parse","%s"%type(e).__name__)); continue
        h,_=server_fn(ob)
        if not h or is_ip(h):
            out.append((link,ob,"ok","")); continue
        if h in cache:
            st,note=cache[h]; out.append((link,ob,st,note)); continue
        st,sys_ips,doh_ips,note=check(h)
        cache[h]=(st,note)
        out.append((link,ob,st,note))
    return out
'''

F["kuertov/cdn.py"] = r'''
import os, re, time, threading
import requests
from kuertov.config import CDN_EXCLUDE_FILE, log
from kuertov import ratelimit
_ASN_CACHE={}; _LOCK=threading.Lock(); _EXCLUDE=None
def _load_exclude():
    global _EXCLUDE
    if _EXCLUDE is not None: return _EXCLUDE
    _EXCLUDE=set()
    if not os.path.isfile(CDN_EXCLUDE_FILE): _write_default()
    try:
        with open(CDN_EXCLUDE_FILE,"r",encoding="utf-8-sig") as f:
            for ln in f:
                s=ln.split("#",1)[0].strip()
                if s.isdigit(): _EXCLUDE.add(int(s))
    except Exception: pass
    log("[i] CDN-исключения: %d ASN"%len(_EXCLUDE))
    return _EXCLUDE
def _write_default():
    default=[("13335","Cloudflare"),("15169","Google"),("8075","Microsoft"),
        ("16509","Amazon"),("20940","Akamai"),("54113","Fastly"),
        ("14061","DigitalOcean"),("16276","OVH"),("20473","Vultr"),
        ("63949","Linode/Akamai"),("36351","SoftLayer"),("24940","Hetzner"),("12876","Scaleway")]
    with open(CDN_EXCLUDE_FILE,"w",encoding="utf-8",newline="\n") as f:
        f.write("# ASN, которые исключаем (CDN/облака)\n# Формат: ASN # имя\n")
        for asn,name in default: f.write("%s # %s\n"%(asn,name))
def asn_of(ip):
    if not ip: return None,None
    with _LOCK:
        if ip in _ASN_CACHE:
            rec=_ASN_CACHE[ip]
            if rec[2] is None or time.time()-rec[2]<86400: return rec[0],rec[1]
    try:
        ratelimit.wait()
        r=requests.get("https://stat.ripe.net/data/whois/data.json?resource=%s"%ip,timeout=8)
        if r.status_code!=200: return None,None
        data=r.json()
        for rec in data.get("data",{}).get("records",[]):
            for field in rec:
                if field.get("key")=="origin":
                    v=field.get("value","")
                    m=re.match(r"AS(\d+)",v)
                    if m:
                        asn=int(m.group(1)); org=""
                        for f2 in rec:
                            if f2.get("key") in ("descr","org-name","orgname"): org=f2.get("value",""); break
                        with _LOCK: _ASN_CACHE[ip]=(asn,org,time.time())
                        return asn,org
    except Exception: pass
    with _LOCK: _ASN_CACHE[ip]=(None,None,time.time())
    return None,None
def is_excluded(ip):
    asn,_=asn_of(ip)
    if asn is None: return False
    return asn in _load_exclude()
'''

F["kuertov/links.py"] = r'''
import base64, ipaddress, json, re
from urllib.parse import urlsplit, parse_qs, unquote, quote, urlencode
SUPPORTED=("vless://","vmess://","trojan://","ss://","ssr://","hysteria://","hysteria2://","hy2://")
DROPPED=("tuic://","anytls://","wireguard://","wg://","socks://","socks5://","snell://",
         "naive+https://","naive+http://","ssr+udp://")
HAPP=("happ://",)
NET_MAP={"tcp":"raw","raw":"raw","ws":"websocket","websocket":"websocket","grpc":"grpc",
         "httpupgrade":"httpupgrade","xhttp":"xhttp","splithttp":"xhttp","kcp":"mkcp","mkcp":"mkcp"}
REMOVED_NET={"h2","h3","http","quic"}; UNSUPPORTED_NET={"xdrive","masque"}
_HOST=re.compile(r"[A-Za-z0-9_\-\u0080-\uffff]+")
_B64L=re.compile(r"[A-Za-z0-9+/=_\-]+"); _B64B=re.compile(r"[A-Za-z0-9+/=_\-\s]+")
class Skip(Exception): pass
def clean_host(h):
    if h is None: return None
    h=str(h).strip()
    if h.startswith("[") and h.endswith("]"): h=h[1:-1].strip()
    if not h: return None
    try: ipaddress.ip_address(h); return h
    except ValueError: pass
    if any(c.isspace() for c in h): return None
    h=h.rstrip(".")
    if not h or h.startswith(".") or ".." in h or len(h)>253: return None
    for lab in h.split("."):
        if not lab or len(lab)>63 or lab.startswith("-") or lab.endswith("-"): return None
        if not _HOST.fullmatch(lab): return None
    try: return h.encode("idna").decode("ascii")
    except Exception: return None
def b64_any(s):
    s=re.sub(r"\s+","",s); s+="="*(-len(s)%4)
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try: return dec(s).decode("utf-8","strict")
        except Exception: continue
    raise Skip("не удалось декодировать base64")
def decode_happ(p):
    if not p: return None
    try:
        p=p.replace("-","+").replace("_","/"); p+="="*(-len(p)%4)
        return base64.b64decode(p).decode("utf-8","replace")
    except Exception: return None
def looks_b64(s):
    s=s.strip(); return len(s)>=16 and bool(_B64L.fullmatch(s))
def try_b64(s):
    try: return b64_any(s)
    except Skip: return None
def qflat(u): return {k:v[0] for k,v in parse_qs(u.query,keep_blank_values=True).items()}
def _split(link):
    try: return urlsplit(link)
    except ValueError: raise Skip("некорректный URL")
def hostport(u):
    try: port=u.port
    except ValueError: raise Skip("некорректный порт")
    host=clean_host(u.hostname)
    if not host: raise Skip("нет/некорректный host")
    if not port or not 1<=port<=65535: raise Skip("нет/некорректный порт")
    return host,port
def build_stream(q,default_security="none"):
    net=(q.get("type") or q.get("network") or "tcp").lower()
    if net in REMOVED_NET: raise Skip("транспорт %s удалён в Xray 26.x"%net)
    if net in UNSUPPORTED_NET: raise Skip("транспорт %s: нет стандарта ссылки"%net)
    if net not in NET_MAP: raise Skip("неизвестный транспорт: %s"%net)
    net=NET_MAP[net]
    sec=(q.get("security") or default_security).lower()
    if sec not in ("tls","reality"): sec="none"
    st={"method":net,"security":sec}; host=q.get("host",""); path=q.get("path","") or "/"
    if net=="raw":
        if (q.get("headerType") or "none").lower()=="http":
            req={"path":[p.strip() for p in path.split(",") if p.strip()] or ["/"]}
            if host: req["headers"]={"Host":[h.strip() for h in host.split(",") if h.strip()]}
            st["rawSettings"]={"header":{"type":"http","request":req}}
        else: st["rawSettings"]={"header":{"type":"none"}}
    elif net=="websocket":
        ed=q.get("ed")
        if ed and "ed=" not in path: path+=("&" if "?" in path else "?")+"ed="+ed
        ws={"path":path}
        if host: ws["host"]=host
        st["wsSettings"]=ws
    elif net=="httpupgrade":
        hu={"path":path}
        if host: hu["host"]=host
        st["httpupgradeSettings"]=hu
    elif net=="grpc":
        st["grpcSettings"]={"serviceName":q.get("serviceName") or q.get("path") or "",
                            "authority":q.get("authority") or host,
                            "multiMode":(q.get("mode") or "").lower()=="multi"}
    elif net=="xhttp":
        x={"path":path,"mode":q.get("mode") or "auto"}
        if host: x["host"]=host
        if q.get("extra"):
            try: x["extra"]=json.loads(q["extra"])
            except Exception: pass
        st["xhttpSettings"]=x
    elif net=="mkcp":
        k={"header":{"type":(q.get("headerType") or "none").lower()}}
        if q.get("seed"): k["seed"]=q["seed"]
        st["kcpSettings"]=k
    if sec=="tls":
        t={}
        sni=q.get("sni") or q.get("peer") or (host.split(",")[0].strip() if host else "")
        if sni: t["serverName"]=sni
        if q.get("alpn"): t["alpn"]=[a.strip() for a in q["alpn"].split(",") if a.strip()]
        for s,d in (("fp","fingerprint"),("pcs","pinnedPeerCertSha256"),("vcn","verifyPeerCertByName"),
                    ("ech","echConfigList"),("cs","cipherSuites")):
            if q.get(s): t[d]=q[s]
        st["tlsSettings"]=t
    elif sec=="reality":
        if not q.get("pbk"): raise Skip("REALITY: нет publicKey (pbk)")
        r={"serverName":q.get("sni") or host,"fingerprint":q.get("fp") or "chrome",
           "password":q["pbk"],"shortId":q.get("sid",""),"spiderX":q.get("spx","")}
        if q.get("pqv"): r["mldsa65Verify"]=q["pqv"]
        st["realitySettings"]=r
    return st
def parse_link(link):
    link=link.strip(); low=link.lower()
    if low.startswith("vless://"):
        u=_split(link); host,port=hostport(u); uid=unquote(u.username or "")
        if not uid: raise Skip("VLESS: нет id")
        q=qflat(u); user={"id":uid,"encryption":q.get("encryption") or "none","level":0}
        if q.get("flow"): user["flow"]=q["flow"]
        return {"protocol":"vless","tag":"proxy",
                "settings":{"vnext":[{"address":host,"port":port,"users":[user]}]},
                "streamSettings":build_stream(q,"none")}
    if low.startswith("vmess://"):
        try: data=json.loads(b64_any(link[8:]))
        except Skip: raise
        except Exception: raise Skip("VMess: не JSON")
        if not isinstance(data,dict): raise Skip("VMess: не объект")
        host=clean_host(data.get("add"))
        try: port=int(str(data.get("port") or 0))
        except ValueError: raise Skip("VMess: неверный порт")
        uid=str(data.get("id") or "")
        if not host or not 1<=port<=65535 or not uid: raise Skip("VMess: нет add/port/id")
        net=str(data.get("net") or "tcp").lower()
        q={"type":net,"security":"tls" if str(data.get("tls","")).lower()=="tls" else "none",
           "sni":str(data.get("sni") or ""),"host":str(data.get("host") or ""),
           "path":str(data.get("path") or ""),"headerType":str(data.get("type") or ""),
           "fp":str(data.get("fp") or ""),"alpn":str(data.get("alpn") or "")}
        if net=="grpc": q["serviceName"]=q["path"]; q["authority"]=q["host"]
        return {"protocol":"vmess","tag":"proxy",
                "settings":{"vnext":[{"address":host,"port":port,"users":[{"id":uid,
                    "security":str(data.get("scy") or "auto").lower(),"level":0}]}]},
                "streamSettings":build_stream(q,"none")}
    if low.startswith("trojan://"):
        u=_split(link); host,port=hostport(u); pw=unquote(u.username or "")
        if not pw: raise Skip("Trojan: нет пароля")
        q=qflat(u); s={"address":host,"port":port,"password":pw,"level":0}
        if q.get("flow"): s["flow"]=q["flow"]
        return {"protocol":"trojan","tag":"proxy","settings":s,"streamSettings":build_stream(q,"tls")}
    if low.startswith("ss://"):
        body=link[5:].split("#",1)[0]; body,_,query=body.partition("?")
        qq={k:v[0] for k,v in parse_qs(query,keep_blank_values=True).items()}
        if qq.get("plugin"): raise Skip("SS-плагины Xray не поддерживает")
        try:
            if "@" in body:
                ui,_,hp=body.rpartition("@"); d=unquote(ui)
                if ":" not in d: d=b64_any(ui)
                if ":" not in d: raise Skip("SS: нет method:password")
                method,password=d.split(":",1)
                m=re.match(r"^(.+):(\d+)$",hp.rstrip("/"))
                if not m: raise Skip("SS: нет host:port")
                host,port=m.group(1),int(m.group(2))
            else:
                m=re.match(r"^(.+?):(.+)@(.+):(\d+)$",b64_any(body))
                if not m: raise Skip("SS: неверный legacy-формат")
                method,password,host,port=m.group(1),m.group(2),m.group(3),int(m.group(4))
        except Skip: raise
        except ValueError: raise Skip("SS: некорректный порт")
        method=method.lower()
        if method in ("none","plain"): raise Skip("SS: метод none/plain удалён")
        if not password: raise Skip("SS: пустой пароль")
        host=clean_host(host)
        if not host or not 1<=port<=65535: raise Skip("SS: некорректный host/port")
        return {"protocol":"shadowsocks","tag":"proxy",
                "settings":{"address":host,"port":port,"method":method,"password":password,"level":0},
                "streamSettings":{"method":"raw","security":"none"}}
    if low.startswith("ssr://"):
        try:
            body=link[6:].split("#",1)[0].partition("?")[0]
            m=re.match(r"^([^:]+):(\d+):([^:]*):([^:]+):([^:]*):([^/?]+)",b64_any(body))
            if not m: raise Skip("SSR: неверный формат")
            host,port,method=m.group(1),int(m.group(2)),m.group(4).lower()
            try: password=b64_any(m.group(6))
            except Skip: password=unquote(m.group(6))
        except Skip: raise
        except Exception: raise Skip("SSR: неверный формат")
        host=clean_host(host)
        if not host or not 1<=port<=65535 or not password: raise Skip("SSR: host/port/пароль")
        return {"protocol":"shadowsocks","tag":"proxy",
                "settings":{"address":host,"port":port,"method":method,"password":password,"level":0},
                "streamSettings":{"method":"raw","security":"none"}}
    if low.startswith(("hysteria2://","hy2://")):
        u=_split(link); host,port=hostport(u); auth=unquote(u.username or "")
        if not auth: raise Skip("Hysteria2: нет auth")
        q=qflat(u)
        if q.get("obfs"): raise Skip("Hysteria2 obfs Xray не поддерживает")
        if q.get("mport") or q.get("ports"): raise Skip("Hysteria2 port-hopping не поддерживается")
        tls={"serverName":q.get("sni") or host,
             "alpn":[a for a in (q.get("alpn") or "h3").split(",") if a],
             "fingerprint":q.get("fp") or "chrome"}
        if q.get("pcs"): tls["pinnedPeerCertSha256"]=q["pcs"]
        return {"protocol":"hysteria","tag":"proxy",
                "settings":{"version":2,"address":host,"port":port},
                "streamSettings":{"method":"hysteria","security":"tls","tlsSettings":tls,
                                  "hysteriaSettings":{"version":2,"auth":auth}}}
    if low.startswith("hysteria://"):
        u=_split(link); host,port=hostport(u); q=qflat(u)
        auth=unquote(u.username or "") or q.get("auth") or q.get("password") or ""
        if not auth: raise Skip("Hysteria v1: нет auth")
        tls={"serverName":q.get("peer") or q.get("sni") or host,
             "alpn":[a for a in (q.get("alpn") or "h3").split(",") if a]}
        if q.get("insecure") in ("1","true"): tls["allowInsecure"]=True
        hs={"version":1,"auth":auth}
        for s,d in (("protocol","protocol"),("obfs","obfs"),("obfsParam","obfsParam")):
            if q.get(s): hs[d]=q[s]
        for s,d in (("upmbps","upMbps"),("downmbps","downMbps")):
            if q.get(s):
                try: hs[d]=int(q[s])
                except Exception: pass
        return {"protocol":"hysteria","tag":"proxy",
                "settings":{"version":1,"address":host,"port":port},
                "streamSettings":{"method":"hysteria","security":"tls","tlsSettings":tls,
                                  "hysteriaSettings":hs}}
    for p in DROPPED:
        if low.startswith(p): raise Skip("%s: протокол отключён"%p[:-3])
    if low.startswith(HAPP): raise Skip("happ:// это подписка, не прокси")
    raise Skip("неподдерживаемая схема")
def server_addr(ob):
    s=ob.get("settings") or {}
    if s.get("vnext"): return s["vnext"][0].get("address"), s["vnext"][0].get("port")
    if s.get("servers"): return s["servers"][0].get("address"), s["servers"][0].get("port")
    return s.get("address"), s.get("port")
def canonical(ob):
    return json.dumps({k:v for k,v in ob.items() if k!="tag"}, sort_keys=True, ensure_ascii=False)
def to_legacy(ob):
    import copy
    o=copy.deepcopy(ob); st=o.get("streamSettings") or {}
    net=st.pop("method",None) or st.get("network") or "tcp"
    st["network"]={"raw":"tcp","websocket":"ws","mkcp":"kcp"}.get(net,net)
    if "rawSettings" in st: st["tcpSettings"]=st.pop("rawSettings")
    r=st.get("realitySettings")
    if isinstance(r,dict) and "password" in r: r["publicKey"]=r.pop("password")
    return o
def hysteria_variants(ob):
    hs0=(ob.get("streamSettings") or {}).get("hysteriaSettings") or {}
    auth=hs0.get("auth") or hs0.get("password") or ""
    for field in ("auth","password"):
        for wv in (True,False):
            hs={field:auth}
            if wv: hs["version"]=hs0.get("version",2)
            for k in ("protocol","upMbps","downMbps","obfs","obfsParam"):
                if hs0.get(k): hs[k]=hs0[k]
            yield hs
def set_remark(link,name):
    try:
        if link.lower().startswith("vmess://"):
            d=json.loads(b64_any(link[8:])); d["ps"]=name
            return "vmess://"+base64.b64encode(json.dumps(d,ensure_ascii=False).encode()).decode()
        return link.split("#",1)[0]+"#"+quote(name,safe="")
    except Exception: return link
def endpoint_of(ob):
    from kuertov import geo
    h,p=server_addr(ob)
    if not h: return ""
    return "%s:%s"%(geo.resolve_ip_cached(h) or h,p)
def content_hint(text,unsup=0):
    t=(text or "").strip(); low=t[:400].lower()
    if not t: return "пустой ответ"
    if low.startswith(("<!doctype html","<html","<head")) or "<html" in low: return "HTML"
    if "proxies:" in low or low.startswith(("port:","mixed-port:","allow-lan:")): return "Clash YAML"
    if t.startswith(("{","[")): return "JSON без ссылок"
    if unsup: return "только отброшенные схемы: %d"%unsup
    return "нераспознанный формат"
def extract_links(text,_d=0):
    text=(text or "").replace("\ufeff","").strip()
    if _d>3 or not text: return [],0
    low=text.lower()
    if low.startswith("data:") and ";base64," in low: text=text[low.index(";base64,")+8:].strip()
    if low.startswith(HAPP):
        try:
            u=urlsplit(text); dec=decode_happ(u.path.lstrip("/") or u.netloc)
            if dec: return extract_links(dec,_d+1)
        except Exception: pass
    if text[:1] in ("{","["):
        try: obj=json.loads(text)
        except Exception: obj=None
        if obj is not None:
            from kuertov import xray_json
            if xray_json is not None:
                try: got=xray_json.configs_to_links(obj)
                except Exception: got=[]
                if got:
                    seen,res=set(),[]
                    for l in got:
                        if l not in seen: seen.add(l); res.append(l)
                    return res,0
    out,unsup=[],0
    for line in text.splitlines():
        line=line.strip()
        if not line or line.startswith("#"): continue
        ll=line.lower()
        if ll.startswith(SUPPORTED): out.append(line); continue
        if ll.startswith(DROPPED): unsup+=1; continue
        if ll.startswith(HAPP):
            try:
                dec=decode_happ(urlsplit(line).path.lstrip("/"))
                if dec:
                    g,u=extract_links(dec,_d+1); out+=g; unsup+=u
            except Exception: pass
            continue
        if "://" not in line and looks_b64(line):
            dec=try_b64(line)
            if dec and ("://" in dec or _B64B.fullmatch(dec.strip())):
                g,u=extract_links(dec,_d+1); out+=g; unsup+=u
                continue
        if re.match(r"^[a-z][a-z0-9+.\-]*://",line,re.I): unsup+=1
    if out: return out,unsup
    if "://" not in text and len(text)>=16 and _B64B.fullmatch(text):
        dec=try_b64(text)
        if dec and dec.strip()!=text:
            g,u=extract_links(dec,_d+1)
            if g: return g,u
    return out,unsup
'''

F["kuertov/xray.py"] = r'''
import json, os, platform, re, shutil, socket, subprocess, tempfile, time, zipfile
import requests
from kuertov.config import MIN_XRAY, UA, log
def version(x):
    try:
        r=subprocess.run([x,"version"],capture_output=True,text=True,timeout=20)
        m=re.search(r"Xray\s+(\d+)\.(\d+)\.(\d+)",r.stdout+r.stderr)
        if m: return tuple(int(v) for v in m.groups())
    except Exception: pass
    return None
def download():
    log("[i] Xray не найден — скачиваю релиз...")
    h={"User-Agent":UA}
    rel=requests.get("https://api.github.com/repos/XTLS/Xray-core/releases/latest",headers=h,timeout=30).json()
    sysname=platform.system().lower(); mach=platform.machine().lower()
    arch="64" if mach in ("x86_64","amd64") else ("arm64-v8a" if mach in ("aarch64","arm64") else None)
    if not arch: raise SystemExit("[!] архитектура: %s"%mach)
    name="Xray-%s-%s.zip"%({"windows":"windows","darwin":"macos"}.get(sysname,"linux"),arch)
    a=next((a for a in rel.get("assets",[]) if a["name"]==name),None)
    if not a: raise SystemExit("[!] нет ассета %s"%name)
    r=requests.get(a["url"],headers={**h,"Accept":"application/octet-stream"},timeout=180,allow_redirects=True)
    r.raise_for_status()
    dest=os.path.abspath("xray-bin"); os.makedirs(dest,exist_ok=True)
    zp=os.path.join(dest,"xray.zip")
    with open(zp,"wb") as f: f.write(r.content)
    bn="xray.exe" if sysname=="windows" else "xray"
    with zipfile.ZipFile(zp) as z: z.extract(bn,dest)
    os.remove(zp); path=os.path.join(dest,bn); os.chmod(path,0o755)
    log("[+] Xray: %s"%path); return path
def ensure_xray(explicit=None):
    if explicit:
        if os.path.isfile(explicit): return explicit
        raise SystemExit("[!] xray не найден: %s"%explicit)
    f=shutil.which("xray")
    if f: return f
    local=os.path.join("xray-bin","xray.exe" if os.name=="nt" else "xray")
    return local if os.path.isfile(local) else download()
def check_version(x, skip=False):
    v=version(x)
    if v:
        log("[i] Xray %s: %s"%(".".join(map(str,v)),x))
        if v<MIN_XRAY and not skip:
            raise SystemExit("[!] нужен Xray >= %s или --skip-version-check"%".".join(map(str,MIN_XRAY)))
    else: log("[!] версия Xray не определена (продолжаю)")
def selfcheck_hysteria2(x):
    ob={"protocol":"hysteria","tag":"selftest",
        "settings":{"version":2,"address":"127.0.0.1","port":1},
        "streamSettings":{"method":"hysteria","security":"tls",
                          "tlsSettings":{"serverName":"x"},
                          "hysteriaSettings":{"version":2,"auth":"x"}}}
    d=tempfile.mkdtemp(prefix="krt_"); p=os.path.join(d,"config.json")
    cfg={"log":{"loglevel":"warning"},
         "inbounds":[{"tag":"s","listen":"127.0.0.1","port":10808,
                      "protocol":"socks","settings":{"auth":"noauth","udp":True}}],
         "outbounds":[ob]}
    with open(p,"w",encoding="utf-8") as f: json.dump(cfg,f)
    try:
        r=subprocess.run([x,"run","-c",p,"-test"],capture_output=True,text=True,timeout=15)
        if r.returncode==0:
            log("[i] hysteria2: ПОДДЕРЖИВАЕТСЯ (проверено через xray -test)"); return True,"ok"
        err=(r.stdout+r.stderr).lower()
        if "unknown" in err or "not supported" in err or "unrecognized" in err:
            log("[!] hysteria2: НЕ поддерживается этим ядром"); return False,"unsupported"
        log("[i] hysteria2: неясный результат, предполагаем поддержку"); return True,"unclear"
    except Exception as e:
        log("[!] hysteria2 selfcheck: %s"%type(e).__name__); return False,type(e).__name__
    finally: shutil.rmtree(d,ignore_errors=True)
def make_config(ob,port):
    return {"log":{"loglevel":"warning"},
            "inbounds":[{"tag":"socks-in","listen":"127.0.0.1","port":port,"protocol":"socks",
                         "settings":{"auth":"noauth","udp":True}}],
            "outbounds":[ob]}
def write_cfg(cfg):
    d=tempfile.mkdtemp(prefix="krt_"); p=os.path.join(d,"config.json")
    with open(p,"w",encoding="utf-8") as f: json.dump(cfg,f,ensure_ascii=False)
    return d,p
def free_port():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
def stop_proc(proc):
    if proc is None: return
    try:
        proc.terminate()
        try: proc.wait(timeout=3)
        except subprocess.TimeoutExpired: proc.kill(); proc.wait(timeout=5)
    except Exception: pass
def tail(path,n=1200):
    try:
        with open(path,"rb") as f: return f.read()[-n:].decode("utf-8","replace").strip()
    except Exception: return ""
def syntax_test(x,ob):
    d,p=write_cfg(make_config(ob,10808))
    try:
        r=subprocess.run([x,"run","-c",p,"-test"],capture_output=True,text=True,timeout=30)
        if r.returncode==0: return True,""
        raw=[l.strip() for l in (r.stdout+"\n"+r.stderr).splitlines() if l.strip()]
        errs=[l for l in raw if "warning" not in l.lower() and "deprecated" not in l.lower()]
        return False,(" | ".join((errs or raw)[-3:]))[:220] or "config test failed"
    except subprocess.TimeoutExpired: return False,"timeout: xray -test"
    except Exception as e: return False,"%s: %s"%(type(e).__name__,e)
    finally: shutil.rmtree(d,ignore_errors=True)
def start(x,ob,wait=6.0):
    port=free_port(); d,p=write_cfg(make_config(ob,port))
    lf=open(os.path.join(d,"xray.log"),"wb")
    proc=subprocess.Popen([x,"run","-c",p],stdout=lf,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL)
    end=time.time()+wait
    while time.time()<end:
        if proc.poll() is not None: break
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=0.3): return proc,port,d,lf
        except OSError: time.sleep(0.1)
    return None,None,d,lf
def proxies(port):
    return {"http":"socks5h://127.0.0.1:%d"%port,"https":"socks5h://127.0.0.1:%d"%port}
'''

F["kuertov/storage.py"] = r'''
import hashlib, sqlite3, threading, time
from kuertov.config import SOURCE_TTL, GEO_TTL
class DeadCache:
    def __init__(self,path,ttl_days,dead_after=1):
        self.conn=sqlite3.connect(path,check_same_thread=False,timeout=30)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.lock=threading.Lock(); self.dead_after=max(1,int(dead_after)); c=self.conn
        c.execute("CREATE TABLE IF NOT EXISTS dead(key TEXT PRIMARY KEY, ts REAL, reason TEXT, "
                  "fails INTEGER DEFAULT 1, fatal INTEGER DEFAULT 0)")
        cols={r[1] for r in c.execute("PRAGMA table_info(dead)")}
        if "fails" not in cols: c.execute("ALTER TABLE dead ADD COLUMN fails INTEGER DEFAULT 1")
        if "fatal" not in cols: c.execute("ALTER TABLE dead ADD COLUMN fatal INTEGER DEFAULT 0")
        c.execute("CREATE TABLE IF NOT EXISTS sources(url TEXT PRIMARY KEY, ts REAL, status TEXT, ttl REAL)")
        sc={r[1] for r in c.execute("PRAGMA table_info(sources)")}
        if "ttl" not in sc: c.execute("ALTER TABLE sources ADD COLUMN ttl REAL")
        c.execute("CREATE TABLE IF NOT EXISTS geo(ip TEXT PRIMARY KEY, cc TEXT, city TEXT, ts REAL)")
        gc={r[1] for r in c.execute("PRAGMA table_info(geo)")}
        if "city" not in gc: c.execute("ALTER TABLE geo ADD COLUMN city TEXT")
        c.execute("CREATE TABLE IF NOT EXISTS stats(key TEXT PRIMARY KEY, checks INTEGER, oks INTEGER, "
                  "last_ok REAL, ewma REAL, streak INTEGER, endpoint TEXT, tg_web INTEGER, tg_dc INTEGER)")
        self.ttl=ttl_days*86400 if ttl_days and ttl_days>0 else 0
        self._purge()
        self.dead={r[0]:(r[1] or 1, r[2] or 0) for r in c.execute("SELECT key,fails,fatal FROM dead")}
        self.dead_sources={r[0]:r[1] for r in c.execute("SELECT url,ts FROM sources")}
        self.marked=0
    def _purge(self):
        now=time.time()
        if self.ttl>0: self.conn.execute("DELETE FROM dead WHERE ts<?",(now-self.ttl,))
        self.conn.execute("DELETE FROM sources WHERE ts + COALESCE(ttl,?) < ?",(SOURCE_TTL,now))
        self.conn.execute("DELETE FROM geo WHERE ts<?",(now-GEO_TTL,)); self.conn.commit()
    @staticmethod
    def key(s): return hashlib.sha256(s.encode("utf-8")).hexdigest()
    def is_dead(self,k):
        e=self.dead.get(k)
        if not e: return False
        f,fatal=e; return bool(fatal) or f>=self.dead_after
    def mark_dead(self,k,reason,fatal=False):
        with self.lock:
            r=self.conn.execute("SELECT fails FROM dead WHERE key=?",(k,)).fetchone()
            f=(r[0] if r and r[0] else 0)+1
            self.conn.execute("INSERT OR REPLACE INTO dead VALUES (?,?,?,?,?)",
                              (k,time.time(),(reason or "")[:200],f,1 if fatal else 0))
            self.conn.commit(); self.dead[k]=(f,1 if fatal else 0); self.marked+=1
    def mark_alive(self,k):
        with self.lock:
            if k in self.dead:
                self.conn.execute("DELETE FROM dead WHERE key=?",(k,)); self.conn.commit()
                self.dead.pop(k,None)
    def is_source_dead(self,u): return u in self.dead_sources
    def mark_source_dead(self,u,status,ttl=SOURCE_TTL):
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO sources VALUES (?,?,?,?)",
                              (u,time.time(),status,float(ttl)))
            self.conn.commit(); self.dead_sources[u]=time.time()
    def geo_get(self,ip):
        with self.lock:
            r=self.conn.execute("SELECT cc,city FROM geo WHERE ip=?",(ip,)).fetchone()
        return (r[0],r[1]) if r else (None,None)
    def geo_set(self,ip,cc,city):
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO geo VALUES (?,?,?,?)",(ip,cc,city,time.time()))
            self.conn.commit()
    def stats_get(self,k):
        with self.lock:
            r=self.conn.execute("SELECT checks,oks,last_ok,ewma,streak,endpoint,tg_web,tg_dc "
                                "FROM stats WHERE key=?",(k,)).fetchone()
        if not r: return None
        return {"checks":r[0],"oks":r[1],"last_ok":r[2],"ewma":r[3],"streak":r[4],
                "endpoint":r[5],"tg_web":r[6],"tg_dc":r[7]}
    def stats_update(self,k,ok,ms,ep,tw=False,td=False):
        with self.lock:
            r=self.conn.execute("SELECT checks,oks,last_ok,ewma,streak FROM stats WHERE key=?",(k,)).fetchone()
            checks=(r[0] if r else 0)+1; oks=(r[1] if r else 0)+(1 if ok else 0)
            last_ok=(r[2] if r else 0) or 0; ewma=r[3] if r else None; streak=(r[4] if r else 0) or 0
            if ok:
                last_ok=time.time()
                if ms: ewma=float(ms) if ewma is None else 0.3*float(ms)+0.7*float(ewma)
                streak=streak+1 if streak>=0 else 1
            else: streak=-1 if streak>=0 else streak-1
            self.conn.execute("INSERT OR REPLACE INTO stats VALUES (?,?,?,?,?,?,?,?,?)",
                              (k,checks,oks,last_ok,ewma,streak,ep,1 if tw else 0,1 if td else 0))
            self.conn.commit()
    def close(self):
        with self.lock:
            try: self.conn.commit(); self.conn.close()
            except Exception: pass
'''

F["kuertov/geo.py"] = r'''
import ipaddress, re, socket, threading, time
from collections import Counter
from urllib.parse import unquote
import requests
from kuertov.config import log
COUNTRY_RU={"RU":"Россия","DE":"Германия","NL":"Нидерланды","FR":"Франция","GB":"Великобритания",
"US":"США","FI":"Финляндия","EE":"Эстония","LV":"Латвия","LT":"Литва","PL":"Польша","CZ":"Чехия",
"SK":"Словакия","AT":"Австрия","CH":"Швейцария","SE":"Швеция","NO":"Норвегия","DK":"Дания",
"IS":"Исландия","IE":"Ирландия","ES":"Испания","PT":"Португалия","IT":"Италия","GR":"Греция",
"TR":"Турция","UA":"Украина","BY":"Беларусь","KZ":"Казахстан","MD":"Молдова","GE":"Грузия",
"AM":"Армения","AZ":"Азербайджан","RS":"Сербия","BG":"Болгария","RO":"Румыния","HU":"Венгрия",
"HR":"Хорватия","SI":"Словения","BA":"Босния","MK":"Македония","AL":"Албания","ME":"Черногория",
"LU":"Люксембург","BE":"Бельгия","CA":"Канада","MX":"Мексика","BR":"Бразилия","AR":"Аргентина",
"CL":"Чили","CO":"Колумбия","PE":"Перу","AU":"Австралия","NZ":"Новая Зеландия","JP":"Япония",
"KR":"Южная Корея","CN":"Китай","HK":"Гонконг","TW":"Тайвань","SG":"Сингапур","IN":"Индия",
"ID":"Индонезия","TH":"Таиланд","VN":"Вьетнам","MY":"Малайзия","PH":"Филиппины","AE":"ОАЭ",
"IL":"Израиль","SA":"Саудовская Аравия","QA":"Катар","EG":"Египет","ZA":"ЮАР","NG":"Нигерия",
"KE":"Кения","MA":"Марокко","IR":"Иран","IQ":"Ирак","PK":"Пакистан","BD":"Бангладеш",
"UZ":"Узбекистан","KG":"Кыргызстан","TJ":"Таджикистан","TM":"Туркменистан","MN":"Монголия",
"CY":"Кипр","MT":"Мальта","LI":"Лихтенштейн","MC":"Монако","AD":"Андорра","GI":"Гибралтар",
"FO":"Фареры","GL":"Гренландия","IM":"Остров Мэн","JE":"Джерси","GG":"Гернси","AX":"Аланды",
"SC":"Сейшелы","PA":"Панама","XK":"Косово"}
ALIAS={"usa":"US","сша":"US","америка":"US","germany":"DE","германия":"DE","netherlands":"NL",
"нидерланды":"NL","голландия":"NL","france":"FR","франция":"FR","uk":"GB","britain":"GB",
"великобритания":"GB","finland":"FI","финляндия":"FI","estonia":"EE","эстония":"EE","latvia":"LV",
"латвия":"LV","lithuania":"LT","литва":"LT","poland":"PL","польша":"PL","sweden":"SE","швеция":"SE",
"norway":"NO","норвегия":"NO","spain":"ES","испания":"ES","italy":"IT","италия":"IT","turkey":"TR",
"турция":"TR","russia":"RU","россия":"RU","ukraine":"UA","украина":"UA","kazakhstan":"KZ",
"казахстан":"KZ","moldova":"MD","молдова":"MD","georgia":"GE","грузия":"GE","serbia":"RS",
"сербия":"RS","bulgaria":"BG","болгария":"BG","romania":"RO","румыния":"RO","hungary":"HU",
"венгрия":"HU","austria":"AT","австрия":"AT","switzerland":"CH","швейцария":"CH","czech":"CZ",
"чехия":"CZ","ireland":"IE","ирландия":"IE","canada":"CA","канада":"CA","japan":"JP","япония":"JP",
"korea":"KR","корея":"KR","singapore":"SG","сингапур":"SG","hong kong":"HK","гонконг":"HK",
"china":"CN","китай":"CN","india":"IN","индия":"IN","australia":"AU","австралия":"AU",
"emirates":"AE","оаэ":"AE","israel":"IL","израиль":"IL","cyprus":"CY","кипр":"CY","greece":"GR",
"греция":"GR","portugal":"PT","португалия":"PT","belgium":"BE","бельгия":"BE","luxembourg":"LU",
"люксембург":"LU","iceland":"IS","исландия":"IS","croatia":"HR","хорватия":"HR","slovakia":"SK",
"словакия":"SK","albania":"AL","албания":"AL"}
_IPS={}; _LOCK=threading.Lock()
def is_ip(h):
    try: ipaddress.ip_address(h); return True
    except Exception: return False
def resolve_all_ips(host):
    if not host: return []
    if is_ip(host): return [host]
    try: infos=socket.getaddrinfo(host,None,proto=socket.IPPROTO_TCP)
    except Exception: return []
    out=[]
    for i in infos:
        ip=i[4][0]
        if ip not in out: out.append(ip)
    return out
def resolve_ip_cached(host):
    if not host: return None
    if is_ip(host): return host
    with _LOCK:
        if host in _IPS: return _IPS[host]
    ips=resolve_all_ips(host); ip=None
    for c in ips:
        try:
            if not ipaddress.ip_address(c).is_private: ip=c; break
        except Exception: pass
    ip=ip or (ips[0] if ips else None)
    with _LOCK: _IPS[host]=ip
    return ip
def flag_of(cc):
    if not cc or len(cc)!=2 or not cc.isalpha(): return "🌐"
    cc=cc.upper()
    return chr(0x1F1E6+ord(cc[0])-65)+chr(0x1F1E6+ord(cc[1])-65)
def cc_from_text(text):
    if not text: return None
    for i in range(len(text)-1):
        a,b=ord(text[i]),ord(text[i+1])
        if 0x1F1E6<=a<=0x1F1FF and 0x1F1E6<=b<=0x1F1FF:
            cc=chr(65+a-0x1F1E6)+chr(65+b-0x1F1E6)
            if cc in COUNTRY_RU: return cc
    m=re.search(r"[\[\(\|_\-]([A-Za-z]{2})[\]\)\|_\-]",text)
    if m and m.group(1).upper() in COUNTRY_RU: return m.group(1).upper()
    low=text.lower()
    for a in sorted(ALIAS,key=len,reverse=True):
        if a in low: return ALIAS[a]
    return None
def _geo_batch(ips):
    res={}
    for i in range(0,len(ips),100):
        chunk=ips[i:i+100]
        try:
            r=requests.post("http://ip-api.com/batch",
                json=[{"query":ip,"fields":"query,status,countryCode,city"} for ip in chunk],timeout=30)
            if r.status_code==200:
                for it in r.json():
                    if it.get("status")=="success":
                        res[it["query"]]=(str(it.get("countryCode") or "").upper() or None,
                                          str(it.get("city") or "").strip() or None)
        except Exception as e:
            log("[i] геолокация недоступна (%s)"%type(e).__name__)
        if i+100<len(ips): time.sleep(4)
    return res
def make_names(items,store,online=True,info=None):
    info=info or {}; rows=[]; need={}
    from kuertov import links
    for ms,link,ob,key in items:
        remark=unquote(link.split("#",1)[1]) if "#" in link else ""
        ccr=cc_from_text(remark); host,_=links.server_addr(ob)
        ip=resolve_ip_cached(host) if host else None; cc=city=None
        if ip and store: cc,city=store.geo_get(ip)
        rows.append({"cc":cc or ccr,"city":city,"ip":ip,"link":link})
        if ip and city is None and online: need[ip]=True
    if need and online:
        got=_geo_batch(sorted(need))
        if store:
            for ip,(cc,city) in got.items(): store.geo_set(ip,cc,city)
        for r in rows:
            if r["ip"] and r["city"] is None and r["ip"] in got:
                cc,city=got[r["ip"]]; r["city"]=city; r["cc"]=r["cc"] or cc
    bases=[]
    for r in rows:
        cc=(r["cc"] or "").upper(); country=COUNTRY_RU.get(cc,cc or ""); city=r["city"]
        bases.append("%s - %s"%(city,country) if city and country else (city or country or "Мир"))
    cnt=Counter(bases); seen=Counter(); names=[]
    for r,base in zip(rows,bases):
        seen[base]+=1
        cand=base if cnt[base]==1 else "%s %d"%(base,seen[base])
        li=info.get(r["link"],{})
        if not li.get("is_lte") and li.get("tg_checked"):
            if not li.get("tg_web") and not li.get("tg_dc"): cand+=" (нет TG)"
            elif not li.get("tg_dc"): cand+=" (TG только web)"
        names.append(("%s %s"%(flag_of((r["cc"] or "").upper()),cand)).strip())
    return names
'''

F["kuertov/whitelist.py"] = r'''
import base64, ipaddress, json, os, re, time
import requests
from kuertov.config import log
RAW="https://raw.githubusercontent.com/openlibrecommunity/rewl/master/"
API="https://api.github.com/repos/openlibrecommunity/rewl"
FILES=("data/pub/ru.alive.yaml","data/pub/ru.refined.yaml","data/pub/ru.verified.yaml")
REPORT="data/pub/ru.report.yaml"; CACHE="whitelist_cache.json"
UA={"User-Agent":"kuertov/1.0"}
_IP=re.compile(r"^\s*-\s*ip:\s*([0-9a-fA-F:.]+)\s*$")
_PORT=re.compile(r"^\s*port:\s*(\d+)\s*$")
_CIDR=re.compile(r"cidr:\s*([0-9a-fA-F:.]+/\d+)")
def _fetch(path,timeout=180):
    try:
        r=requests.get(RAW+path,timeout=timeout,headers=UA)
        if r.status_code==200 and r.text: return r.text
    except Exception: pass
    try:
        r=requests.get("%s/contents/%s?ref=master"%(API,path),
                       headers={**UA,"Accept":"application/vnd.github.raw"},timeout=timeout)
        if r.status_code==200 and r.text: return r.text
    except Exception: pass
    t=requests.get("%s/git/trees/master?recursive=1"%API,headers=UA,timeout=timeout).json()
    sha=next((x.get("sha") for x in t.get("tree",[]) if x.get("path")==path),None)
    if not sha: raise RuntimeError("не найден "+path)
    b=requests.get("%s/git/blobs/%s"%(API,sha),headers=UA,timeout=timeout).json()
    return base64.b64decode(b.get("content") or "").decode("utf-8","replace")
def parse_pairs(text):
    pairs=set(); cur=None
    for line in (text or "").splitlines():
        m=_IP.match(line)
        if m: cur=m.group(1); continue
        m=_PORT.match(line)
        if m and cur: pairs.add((cur,int(m.group(1))))
    return pairs
def net24(ip):
    try:
        if ipaddress.ip_address(ip).version!=4: return None
    except Exception: return None
    return str(ip).rsplit(".",1)[0]
def load_ru_asn():
    if not os.path.isfile("ru_hosting_asn.txt"): return set()
    out=set()
    try:
        with open("ru_hosting_asn.txt","r",encoding="utf-8-sig") as f:
            for ln in f:
                s=ln.split("#",1)[0].strip()
                if s.isdigit(): out.add(int(s))
    except Exception: pass
    if out: log("[i] RU-хостинги: %d ASN из ru_hosting_asn.txt"%len(out))
    return out
class Whitelist:
    def __init__(self,pairs,cidrs,nets,ru_asn=None):
        self.pairs=set(pairs); self.ips={ip for ip,_ in self.pairs}; self.nets24=set(nets)
        self.ru_asn=ru_asn or set(); self.nets=[]
        for c in cidrs:
            try:
                n=ipaddress.ip_network(c,strict=False)
                self.nets.append((int(n.network_address),int(n.broadcast_address),n.version))
            except Exception: pass
        self.nets.sort()
    def match(self,ip,port,country=None,asn=None):
        if not ip: return None
        try: p=int(port)
        except Exception: p=None
        if p is not None and (ip,p) in self.pairs: return "port"
        if ip in self.ips: return "ip"
        try: a=ipaddress.ip_address(ip); v=int(a)
        except Exception: return None
        for lo,hi,ver in self.nets:
            if ver==a.version and lo<=v<=hi: return "cidr"
        n=net24(ip)
        if n and n in self.nets24: return "subnet"
        if asn and asn in self.ru_asn: return "ru_asn"
        if country and str(country).upper()=="RU": return "ru_cc"
        return None
def load(ttl_hours=24,extra="whitelist_ips.txt",logger=None):
    def say(m):
        if logger: logger(m)
        else: print(m,flush=True)
    now=time.time(); data=None
    if os.path.isfile(CACHE):
        try:
            with open(CACHE,"r",encoding="utf-8") as f: d=json.load(f)
            if now-float(d.get("ts") or 0)<ttl_hours*3600: data=d
        except Exception: pass
    if data is None:
        pairs=set()
        for path in FILES:
            try:
                got=parse_pairs(_fetch(path)); pairs|=got
                say("[i] БС %s: +%d (всего %d)"%(path.rsplit("/",1)[-1],len(got),len(pairs)))
            except Exception as e: say("[!] БС %s: %s"%(path,type(e).__name__))
        try: cidrs=_CIDR.findall(_fetch(REPORT))
        except Exception: cidrs=[]
        n24={n for n in (net24(ip) for ip,_ in pairs) if n}
        data={"ts":now,"pairs":["%s:%d"%(ip,p) for ip,p in sorted(pairs)],
              "cidrs":cidrs,"nets24":sorted(n24)}
        try:
            with open(CACHE,"w",encoding="utf-8") as f: json.dump(data,f)
        except Exception: pass
    pairs=set()
    for s in data.get("pairs") or []:
        ip,_,p=str(s).rpartition(":")
        if ip and p.isdigit(): pairs.add((ip,int(p)))
    cidrs=list(data.get("cidrs") or []); n24=set(data.get("nets24") or [])
    if extra and os.path.isfile(extra):
        with open(extra,"r",encoding="utf-8-sig") as f:
            for ln in f:
                s=ln.split("#",1)[0].strip()
                if not s: continue
                if "/" in s: cidrs.append(s)
                else:
                    pairs.add((s,443)); pairs.add((s,80))
                    n=net24(s)
                    if n: n24.add(n)
    ru_asn=load_ru_asn()
    return Whitelist(pairs,cidrs,n24,ru_asn)
'''

F["kuertov/telegram.py"] = r'''
import json, os, re, time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from kuertov.config import TG_URLS, log
from kuertov import links
CFG="tg_config.json"
SCHEME=re.compile(r"\b(?:vless|vmess|trojan|ss|ssr|hysteria2?|hy2|happ)://[^\s\"'<>\)\]]+",re.I)
URL=re.compile(r"https?://[^\s\"'<>\)\]]+",re.I)
NOISE=("t.me","youtu","vk.com","instagram","twitter","x.com","tiktok","boosty","patreon",
       "google.","apps.apple","play.google")
HINTS=("sub","config","key","token","subscribe","raw","gist",".txt",".json",".b64")
def _cfg():
    try:
        with open(CFG,"r",encoding="utf-8-sig") as f: return json.load(f)
    except Exception: return {}
def is_tg_target(s):
    s=(s or "").strip().lower()
    return s.startswith("tg:") or s.startswith(("https://t.me/","http://t.me/"))
def _subs(text):
    out=[]
    for u in URL.findall(text or ""):
        u=u.rstrip(".,;:)]}\"'")
        try: h=(urlsplit(u).hostname or "").lower()
        except Exception: continue
        if not h or any(n in h for n in NOISE): continue
        low=u.lower()
        if "github.com" in h and "/raw/" not in low and "/releases/" not in low: continue
        if any(x in low for x in HINTS): out.append(u)
    return out
def _resolve(client,s):
    from telethon.tl.types import PeerChannel
    m=re.match(r"https?://t\.me/c/(\d+)",s,re.I)
    if m: return client.get_entity(PeerChannel(int(m.group(1)))),None
    m=re.match(r"https?://t\.me/([A-Za-z0-9_]+)",s,re.I)
    if m: return client.get_entity(m.group(1)),None
    if "/" in s:
        name,_,tid=s.partition("/")
        try: return client.get_entity(name.lstrip("@")),int(tid)
        except ValueError: return client.get_entity(name.lstrip("@")),None
    return client.get_entity(s.lstrip("@")),None
def _read(client,ent,topic,cutoff,limit,m):
    from telethon.errors import FloodWaitError
    texts=[]; offset=0; n=0; stop=False; retry=0
    while not stop:
        try:
            kw={"limit":None,"offset_id":offset}
            if topic: kw["reply_to"]=topic
            for msg in client.iter_messages(ent,**kw):
                d=msg.date
                if d and d.tzinfo is None: d=d.replace(tzinfo=timezone.utc)
                if d and d<cutoff: stop=True; break
                n+=1; offset=msg.id
                if msg.raw_text: texts.append(msg.raw_text)
                for e in (msg.entities or []):
                    u=getattr(e,"url",None)
                    if u: texts.append(u)
                if n%100==0: time.sleep(0.5)
                if n>=limit: stop=True; break
            break
        except FloodWaitError as e:
            w=min(int(e.seconds)+1,300); retry+=1
            log("[!] Telegram FloodWait %ds"%w)
            if retry>5: m["error"]="flood"; break
            time.sleep(w)
        except (TypeError,AttributeError) as e:
            m["error"]="%s: %s"%(type(e).__name__,e); break
        except Exception as e:
            retry+=1; m["error"]=type(e).__name__
            if retry>3: break
            time.sleep(2*retry)
    m["messages"]=n
    return texts
def fetch_tg(targets,days=7,limit=20000,proxy=None):
    cfg=_cfg(); cutoff=datetime.now(timezone.utc)-timedelta(days=int(days))
    out={}; urls=[]; seen_u=set(); client=None
    api_id,api_hash=cfg.get("api_id"),cfg.get("api_hash")
    if api_id and api_hash:
        try:
            from telethon.sync import TelegramClient
            kw={"connection_retries":2,"retry_delay":1,"timeout":12,"flood_sleep_threshold":60}
            if proxy:
                try:
                    from python_socks import ProxyType
                    kw["proxy"]=(ProxyType.SOCKS5,proxy[0],int(proxy[1]))
                except Exception: kw["proxy"]=("socks5",proxy[0],int(proxy[1]))
            client=TelegramClient(cfg.get("session") or "kuertov",int(api_id),api_hash,**kw)
            client.start(); log("[+] Telegram API подключён")
            try: client.get_dialogs(limit=500)
            except Exception: pass
        except Exception as e:
            log("[!] Telegram API недоступен (%s)"%type(e).__name__); client=None
    else: log("[!] Telegram: нет api_id/api_hash в tg_config.json")
    try:
        for t in targets:
            s=t[3:].strip() if t.lower().startswith("tg:") else t
            t0=time.time(); m={"messages":0,"error":None}; texts=[]
            if client is None: m["error"]="no_api"
            else:
                try:
                    ent,topic=_resolve(client,s); texts=_read(client,ent,topic,cutoff,limit,m)
                except Exception as e:
                    m["error"]="no_access:%s"%type(e).__name__
                    log("[!] Telegram %s: нет доступа — вступи этим аккаунтом"%s[:50])
            joined="\n".join(texts); raw=SCHEME.findall(joined)
            for ln in joined.splitlines():
                ln=ln.strip()
                if "://" not in ln and re.fullmatch(r"[A-Za-z0-9+/=_\-]{40,}",ln):
                    dec=links.try_b64(ln)
                    if dec: raw+=SCHEME.findall(dec); joined+="\n"+dec
            for u in _subs(joined):
                if u not in seen_u and len(urls)<300: seen_u.add(u); urls.append(u)
            uniq=[]; seen=set()
            for l in raw:
                if l not in seen: seen.add(l); uniq.append(l)
            out[t]="\n".join(uniq)
            log("[+] TG %-44s | соо %5d | ссылок %4d | %5.1fs%s"%(
                s[:44],m["messages"],len(uniq),time.time()-t0,
                " (%s)"%m["error"] if m["error"] else ""))
    finally:
        if client is not None:
            try: client.disconnect()
            except Exception: pass
    try:
        with open(TG_URLS,"w",encoding="utf-8",newline="\n") as f:
            f.write("\n".join(urls)+("\n" if urls else ""))
    except Exception: pass
    log("[i] Telegram: URL-подписок найдено %d"%len(urls))
    return out
'''

F["kuertov/net.py"] = r'''
import os, re, shutil, threading, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit
import requests
from kuertov.config import (TG_URLS, SOURCE_TTL, SOFT_SOURCE_TTL, NET_SOURCE_TTL,
                            MIN_HOST_INTERVAL, HOST_COOLDOWN_SEC, log)
from kuertov import links, telegram
SUB_PROFILES=[
 {"user-agent":"Happ/4.8.0/Android/17921395329952009531","x-device-locale":"ru",
  "x-hwid":"318aa84b01aa12a6","x-device-os":"Android","x-ver-os":"17",
  "x-device-model":"Pixel 6","accept-encoding":"gzip"},
 {"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
  "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36","Accept":"*/*"},
 {"User-Agent":"v2rayNG/1.10.0"},{"User-Agent":"v2rayN/6.60"},
 {"User-Agent":"HiddifyNext/2.0.5"},{"User-Agent":"Shadowrocket/2.2.9"},
 {"User-Agent":"sing-box/1.9.0"}]
_LAST={}; _COOL={}; _LOCK=threading.Lock()
def _throttle(host):
    with _LOCK:
        now=time.time(); base=max(_LAST.get(host,0),_COOL.get(host,0))
        wait=min(base+MIN_HOST_INTERVAL-now,20.0); _LAST[host]=now+max(wait,0)
    if wait>0: time.sleep(wait)
def _cooldown(host,sec):
    with _LOCK: _COOL[host]=time.time()+sec
def fetch_url(url,insecure=False):
    host=urlsplit(url).hostname or ""; last=""; verify=True
    for headers in SUB_PROFILES:
        text=None
        for attempt in range(3):
            _throttle(host)
            try: r=requests.get(url,headers=headers,timeout=30,verify=verify)
            except requests.exceptions.SSLError:
                if verify and insecure: verify=False; continue
                if attempt<2: time.sleep(2*(attempt+1)); continue
                raise
            except (requests.exceptions.InvalidSchema,requests.exceptions.MissingSchema,
                    requests.exceptions.TooManyRedirects): raise
            except Exception:
                if attempt<2: time.sleep(2*(attempt+1)); continue
                raise
            if r.status_code==429 or r.status_code>=500:
                if r.status_code==429:
                    with _LOCK: _COOL[host]=time.time()+HOST_COOLDOWN_SEC
                if attempt<2:
                    ra=r.headers.get("Retry-After","")
                    time.sleep(min(max(int(ra) if ra.isdigit() else 3*(attempt+1),1),20)); continue
                r.raise_for_status()
            if 400<=r.status_code<500: r.raise_for_status()
            text=r.content.decode("utf-8","replace"); break
        if text is None: continue
        if links.extract_links(text)[0]: return text
        last=text
    return last
def fetch_source(target,store,recheck,insecure=False):
    if not target.lower().startswith(("http://","https://")):
        if os.path.isfile(target):
            try:
                with open(target,"r",encoding="utf-8-sig",errors="replace") as f: return f.read(),"file"
            except Exception as e: return None,"error:%s"%type(e).__name__
        return target,"inline"
    if store and not recheck and store.is_source_dead(target): return None,"cached"
    try: return fetch_url(target,insecure),"ok"
    except requests.exceptions.HTTPError as e:
        code=e.response.status_code if e.response is not None else 0
        if code in (404,410,451):
            if store: store.mark_source_dead(target,"HTTP %d"%code,SOURCE_TTL)
            return None,"dead:HTTP %d"%code
        if code in (401,402,403):
            if store: store.mark_source_dead(target,"HTTP %d"%code,SOFT_SOURCE_TTL)
            return None,"dead:HTTP %d"%code
        return None,"error:HTTP %d"%code
    except (requests.exceptions.InvalidSchema,requests.exceptions.MissingSchema,
            requests.exceptions.TooManyRedirects) as e:
        if store: store.mark_source_dead(target,type(e).__name__,SOURCE_TTL)
        return None,"dead:%s"%type(e).__name__
    except Exception as e:
        n=type(e).__name__
        if store and n in ("ConnectionError","ConnectTimeout","ReadTimeout","Timeout","SSLError",
                           "ChunkedEncodingError"):
            store.mark_source_dead(target,n,NET_SOURCE_TTL)
        return None,"error:%s"%n
def bootstrap_tg_proxy(xray,sub_file,timeout=8.0,tries=6):
    from kuertov import xray as X, checker
    if not xray or not os.path.isfile(sub_file): return None
    try:
        with open(sub_file,"r",encoding="utf-8") as f:
            cand=[l.strip() for l in f if l.strip()][:tries*4]
    except Exception: return None
    for link in cand:
        try: ob=links.parse_link(link)
        except Exception: continue
        proc,port,d,lf=X.start(xray,ob)
        if proc is not None:
            ok=checker.l7(X.proxies(port),timeout,rounds=1)[0]
            if ok:
                log("[+] Telegram-бутстрап через прокси 127.0.0.1:%d"%port)
                return {"proc":proc,"port":port,"dir":d,"lf":lf}
        X.stop_proc(proc)
        try: lf.close()
        except Exception: pass
        shutil.rmtree(d,ignore_errors=True)
    return None
def load_sources(path,cache=None,recheck=False,workers=6,tg_path="tg_sources.txt",
                 tg_limit=20000,tg_days=7,insecure=False,xray=None,sub_file="kuertov_sub.txt",
                 tg_proxy=None):
    if not os.path.isfile(path): raise SystemExit("[!] нет файла источников: %s"%path)
    with open(path,"r",encoding="utf-8-sig") as f: lines=[l.strip() for l in f]
    targets=[]; seen_t=set(); tg=[]; seen_tg=set(); dup=0; b64n=0
    def add_tg(t):
        nonlocal dup
        t=t[3:].strip() if t.lower().startswith("tg:") else t.strip()
        if not t: return
        if re.match(r"https?://t\.me/\+",t,re.I):
            log("[!] invite-ссылка пропущена (вступи вручную): %s"%t[:60]); return
        if t in seen_tg: dup+=1; return
        seen_tg.add(t); tg.append(t)
    if tg_path and os.path.isfile(tg_path):
        commented=0
        with open(tg_path,"r",encoding="utf-8-sig") as f:
            for ln in f:
                s=ln.strip()
                if not s: continue
                if s.startswith("#"):
                    if "t.me/" in s: commented+=1
                    continue
                add_tg(s)
        log("[i] Telegram-источников: %d"%len(tg))
        if not tg and commented:
            log("[!] в %s %d строк с каналами ЗАКОММЕНТИРОВАНЫ (#) — сними #"%(tg_path,commented))
    for line in lines:
        if not line or line.startswith("#"): continue
        t=line
        if (not t.lower().startswith(("http://","https://")) and not t.lower().startswith(links.SUPPORTED)
                and not t.lower().startswith(links.HAPP) and not os.path.isfile(t) and links.looks_b64(t)):
            dec=links.try_b64(t)
            if dec and "://" in dec: t=dec.strip(); b64n+=1
        if telegram.is_tg_target(t): add_tg(t); continue
        key=t.split("#",1)[0].strip() if t.lower().startswith(("http://","https://")) else t
        if not key: continue
        if key in seen_t: dup+=1; continue
        seen_t.add(key); targets.append(key)
    log("[i] подписок: %d, Telegram: %d (дублей %d, base64-строк %d)"%(len(targets),len(tg),dup,b64n))
    tg_texts={}
    if tg:
        boot=None; proxy=tg_proxy
        try:
            if proxy is None:
                boot=bootstrap_tg_proxy(xray,sub_file)
                if boot: proxy=("127.0.0.1",boot["port"])
            tg_texts=telegram.fetch_tg(tg,days=tg_days,limit=tg_limit,proxy=proxy)
        except Exception as e: log("[!] Telegram: %s: %s"%(type(e).__name__,e))
        finally:
            if boot:
                from kuertov import xray as X
                X.stop_proc(boot["proc"])
                try: boot["lf"].close()
                except Exception: pass
                shutil.rmtree(boot["dir"],ignore_errors=True)
    if tg and os.path.isfile(TG_URLS):
        added=0
        with open(TG_URLS,"r",encoding="utf-8") as f:
            for ln in f:
                u=ln.strip().split("#",1)[0]
                if u and u not in seen_t: seen_t.add(u); targets.append(u); added+=1
        if added: log("[i] из Telegram добавлено URL-подписок: %d"%added)
    fetched={}
    if targets:
        with ThreadPoolExecutor(max_workers=max(1,workers)) as ex:
            futs={ex.submit(fetch_source,t,cache,recheck,insecure):t for t in targets}
            done=0
            for fu in as_completed(futs):
                t=futs[fu]
                try: fetched[t]=fu.result()
                except Exception as e: fetched[t]=(None,"error:%s"%type(e).__name__)
                done+=1
                if done%20==0 or done==len(targets):
                    log("[i] подписок загружено: %d/%d"%(done,len(targets)))
    for t in tg:
        txt=tg_texts.get(t); fetched[t]=(txt,"ok") if txt else (None,"error:Telegram пусто")
    out=[]; seen=set(); unsup=0; ok_n=0; bad_n=0; cached=0
    for t in tg+targets:
        text,status=fetched.get(t,(None,"error:нет результата"))
        if text is None:
            if status=="cached": cached+=1
            elif status.startswith("dead:"):
                bad_n+=1; log("[!] мёртвый источник (%s): %s"%(status[5:],t[:70]))
            else:
                bad_n+=1; log("[!] источник не загружен: %s (%s)"%(t[:70],status[6:]))
            continue
        ok_n+=1; got,u=links.extract_links(text); unsup+=u
        if not got:
            if text.strip(): log("[i] 0 ссылок: %s (%s)"%(t[:60],links.content_hint(text,u)))
            continue
        added=0
        for l in got:
            if l not in seen: seen.add(l); out.append(l); added+=1
        log("[+] %s -> %d ссылок"%(t[:80],added))
    log("[i] источников ок/ошибка: %d/%d (в кеше %d), ссылок %d, отброшенных схем %d"%(
        ok_n,bad_n,cached,len(out),unsup))
    return out
'''

F["kuertov/checker.py"] = r'''
import copy, shutil, socket, struct, threading, time
import requests
from kuertov.config import TRACE, GEN_PROBES, TG_WEB, TG_DC, UA, TCP_CACHE_TTL, stage_inc
from kuertov import links, xray as X, geo, dns, cdn, ratelimit
_TCP={}; _TLOCK=threading.Lock()
def _cached(k):
    with _TLOCK:
        ts=_TCP.get(k); return ts is not None and time.time()-ts<TCP_CACHE_TTL
def _mark(k):
    with _TLOCK: _TCP[k]=time.time()
def _connect(ip,port,timeout):
    fam=socket.AF_INET6 if ":" in ip else socket.AF_INET; s=None
    try:
        ratelimit.wait()
        s=socket.socket(fam,socket.SOCK_STREAM)
        try: s.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack("ii",1,0))
        except OSError: pass
        s.settimeout(timeout); s.connect((ip,port)); return True
    except OSError: return False
    finally:
        if s is not None: s.close()
def tcp_alive(host,port,timeout):
    host=links.clean_host(host)
    if not host: return False
    if _cached((host,port)): return True
    for ip in geo.resolve_all_ips(host):
        if _cached((ip,port)) or _connect(ip,port,timeout):
            _mark((ip,port)); _mark((host,port)); return True
    return False
def _hit(sess,url,code,timeout,need_body=False):
    ratelimit.wait()
    t0=time.perf_counter()
    r=sess.get(url,timeout=(min(5.0,timeout),timeout),headers={"User-Agent":UA},
               allow_redirects=False,stream=True)
    ms=int((time.perf_counter()-t0)*1000)
    try:
        if r.status_code!=code: return False,ms,"HTTP %d"%r.status_code
        buf=b""
        for ch in r.iter_content(4096):
            buf+=ch
            if len(buf)>=4096: break
        if need_body:
            if b"ip=" not in buf: return False,ms,"подменённое тело"
        elif code==204 and buf.strip(): return False,ms,"не пустое тело 204"
        return True,ms,""
    finally: r.close()
def l7(proxies,timeout=8.0,rounds=3,delay=1.5):
    colds=[]; warms=[]; last="нет ответа"
    for i in range(max(1,int(rounds))):
        sess=requests.Session(); sess.proxies=dict(proxies)
        gen=False; gc=gw=None
        try:
            for url in GEN_PROBES:
                ok1,c,err=_hit(sess,url,204,timeout)
                if not ok1: last=err; continue
                ok2,w,_=_hit(sess,url,204,timeout)
                gen=True; gc=c; gw=w if ok2 else c; break
            if not gen: return False,None,None,last
            ok,_,err=_hit(sess,TRACE,200,timeout,need_body=True)
            if not ok: return False,None,None,err or "trace"
        except Exception as e: return False,None,None,type(e).__name__
        finally:
            try: sess.close()
            except Exception: pass
        colds.append(gc); warms.append(gw)
        if i+1<rounds: time.sleep(delay)
    import statistics
    med=lambda v: int(statistics.median(v)) if v else None
    return True,med(warms),med(colds),""
def telegram(proxies,timeout=8.0):
    web=dc=False
    try:
        s=requests.Session(); s.proxies=dict(proxies)
        try:
            for u in TG_WEB:
                if _hit(s,u,200,timeout)[0]: web=True; break
        finally: s.close()
    except Exception: pass
    try:
        import socks
        from urllib.parse import urlsplit
        u=urlsplit(proxies.get("https") or ""); host,port=u.hostname,u.port
        if host and port:
            for ip in TG_DC:
                sk=None
                try:
                    ratelimit.wait()
                    sk=socks.socksocket(); sk.set_proxy(socks.SOCKS5,host,port,rdns=True)
                    sk.settimeout(timeout); sk.connect((ip,443)); dc=True; break
                except Exception: continue
                finally:
                    if sk is not None:
                        try: sk.close()
                        except Exception: pass
    except Exception: pass
    return web,dc
def dns_check(ob):
    h,_=links.server_addr(ob)
    if not h: return "no_host","нет хоста"
    if dns.is_ip(h): return "ok","ip"
    st,sys_ips,doh_ips,note=dns.check(h)
    return st,note
def cdn_check(ob):
    h,_=links.server_addr(ob)
    if not h: return False,None,None
    ip=dns.resolve(h)
    if not ip: return False,None,None
    if cdn.is_excluded(ip):
        asn,org=cdn.asn_of(ip)
        return True,asn,org
    return False,None,None
def check_one(xray,link,ob,key,store,timeout,tcp_timeout,dry,confirm,tg_mode,skip_cdn=False):
    ep=links.endpoint_of(ob)
    res={"link":link,"ok":False,"ms":None,"ms_cold":None,"stage":"dns","reason":"",
         "tg_web":False,"tg_dc":False,"endpoint":ep,"cdn":False,"dns_status":"ok"}
    st,note=dns_check(ob); res["dns_status"]=st
    if st not in ("ok","private"):
        res["reason"]="DNS: %s (%s)"%(st,note); stage_inc("dns_fail")
        if store: store.mark_dead(key,res["reason"],fatal=(st=="nxdomain"))
        return res
    if not skip_cdn:
        is_cdn,asn,org=cdn_check(ob)
        if is_cdn:
            res["cdn"]=True; res["reason"]="CDN: AS%s %s"%(asn,org or "?"); stage_inc("cdn_skip")
            if store: store.mark_dead(key,res["reason"],fatal=True)
            return res
    host,port=links.server_addr(ob)
    udp=(ob.get("protocol")=="hysteria" or
         (ob.get("streamSettings") or {}).get("method") in ("mkcp","kcp","quic"))
    if not udp and host and port and not tcp_alive(host,port,tcp_timeout):
        res["reason"]="L4: tcp нет соединения"; res["stage"]="network"; stage_inc("l4_fail")
        if store: store.mark_dead(key,res["reason"]); store.stats_update(key,False,None,ep)
        return res
    if ob.get("protocol")=="hysteria":
        ok,reason=False,"hysteria: ни один вариант не прошёл -test"
        for hs in links.hysteria_variants(ob):
            trial=copy.deepcopy(ob)
            trial.setdefault("streamSettings",{})["hysteriaSettings"]=hs
            ok,reason=X.syntax_test(xray,trial)
            if ok: ob=trial; break
    else: ok,reason=X.syntax_test(xray,ob)
    if not ok:
        res["reason"]=reason; res["stage"]="config"; stage_inc("cfg_fail")
        if store: store.mark_dead(key,reason,fatal=True); store.stats_update(key,False,None,ep)
        return res
    if dry:
        res.update(ok=True,ms=0,ms_cold=0,stage="config-only"); return res
    proc,port,d,lf=X.start(xray,ob)
    try:
        if proc is None:
            res["reason"]=("XrayStartError: "+X.tail(d+"/xray.log"))[-200:]
            res["stage"]="network"; stage_inc("start_fail")
            if store: store.mark_dead(key,res["reason"],fatal=True); store.stats_update(key,False,None,ep)
            return res
        px=X.proxies(port)
        ok,warm,cold,reason=l7(px,timeout,rounds=confirm)
        tw=td=False
        if ok and tg_mode!="off":
            tw,td=telegram(px,timeout)
            if tg_mode=="web": td=False
            elif tg_mode=="dc": tw=False
            elif tg_mode=="any": tw=td=(tw or td)
        res.update(ok=ok,ms=warm,ms_cold=cold,reason=reason,
                   stage="live" if ok else "network",tg_web=tw,tg_dc=td)
        stage_inc("live_ok" if ok else "live_fail")
        if store:
            store.stats_update(key,ok,warm,ep,tw,td)
            if ok: store.mark_alive(key)
            else: store.mark_dead(key,reason,fatal=str(reason).startswith("XrayStartError"))
        return res
    finally:
        X.stop_proc(proc)
        try: lf.close()
        except Exception: pass
        shutil.rmtree(d,ignore_errors=True)
'''

F["kuertov/publish.py"] = r'''
import base64, os
import requests
from kuertov.config import log
API="https://api.github.com"
def token():
    t=os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if t: return t.strip()
    if os.path.isfile("github_token.txt"):
        with open("github_token.txt","r",encoding="utf-8-sig") as f: return f.readline().strip()
    return None
def push(repo,branch,files,message,moshub_project=None,moshub_host=None,moshub_token=None,moshub_path=None):
    gh_ok=mh_ok=False
    tok=token()
    if tok:
        files_gh=[f for f in files if os.path.isfile(f)]
        if files_gh:
            s=requests.Session()
            s.headers.update({"User-Agent":"kuertov/1.0","Accept":"application/vnd.github+json",
                              "Authorization":"Bearer "+tok,"X-GitHub-Api-Version":"2022-11-28"})
            try:
                r=s.get("%s/repos/%s/git/ref/heads/%s"%(API,repo,branch),timeout=30); r.raise_for_status()
                head=r.json()["object"]["sha"]
                r=s.get("%s/repos/%s/git/commits/%s"%(API,repo,head),timeout=30); r.raise_for_status()
                base_tree=r.json()["tree"]["sha"]; tree=[]
                for path in files_gh:
                    with open(path,"rb") as f: content=base64.b64encode(f.read()).decode()
                    r=s.post("%s/repos/%s/git/blobs"%(API,repo),
                             json={"content":content,"encoding":"base64"},timeout=60); r.raise_for_status()
                    tree.append({"path":path,"mode":"100644","type":"blob","sha":r.json()["sha"]})
                r=s.post("%s/repos/%s/git/trees"%(API,repo),
                         json={"base_tree":base_tree,"tree":tree},timeout=60); r.raise_for_status()
                r=s.post("%s/repos/%s/git/commits"%(API,repo),
                         json={"message":message,"tree":r.json()["sha"],"parents":[head]},timeout=60)
                r.raise_for_status(); sha=r.json()["sha"]
                r=s.patch("%s/repos/%s/git/refs/heads/%s"%(API,repo,branch),
                          json={"sha":sha,"force":False},timeout=60); r.raise_for_status()
                log("[+] GitHub: https://github.com/%s/commit/%s"%(repo,sha)); gh_ok=True
            except Exception as e: log("[!] GitHub не удалась: %s"%e)
        else: log("[!] GitHub: нечего публиковать")
    else: log("[i] GitHub: токен не задан — пропускаю")
    if moshub_project:
        try:
            from kuertov import moshub
            mh_files=[f for f in files if os.path.isfile(f)]
            ok,info=moshub.push(mh_files,moshub_project,host=moshub_host or moshub.DEFAULT_HOST,
                                branch=branch,path_in_repo=moshub_path,commit_message=message,tok=moshub_token)
            if ok: log("[+] MosHub: %s"%info); mh_ok=True
            else: log("[!] MosHub: %s"%info)
        except ImportError: log("[!] MosHub: модуль moshub.py не найден")
        except Exception as e: log("[!] MosHub: %s: %s"%(type(e).__name__,e))
    return gh_ok or mh_ok
'''

F["kuertov/moshub.py"] = r'''
import base64, os, urllib.parse
import requests
from kuertov.config import log
DEFAULT_HOST="https://hub.mos.ru"; DEFAULT_PATH="kuertov_sub_b64.txt"; DEFAULT_BRANCH="main"
def token(explicit=None):
    t=explicit or os.environ.get("MOSHUB_TOKEN")
    if t: return t.strip()
    if os.path.isfile("moshub_token.txt"):
        with open("moshub_token.txt","r",encoding="utf-8-sig") as f: return f.readline().strip()
    return None
def push(files,project_id,host=DEFAULT_HOST,branch=DEFAULT_BRANCH,path_in_repo=None,commit_message=None,tok=None):
    t=tok or token()
    if not t: return False,"нет токена MosHub"
    if not project_id: return False,"не указан --moshub-project"
    if not files: return False,"нечего публиковать"
    files=[f for f in files if os.path.isfile(f)]
    if not files: return False,"файлы не найдены"
    host=host.rstrip("/"); s=requests.Session()
    s.headers.update({"PRIVATE-TOKEN":t,"Content-Type":"application/json"})
    try:
        r=s.get("%s/api/v4/projects/%s/repository/branches/%s"%(host,project_id,urllib.parse.quote(branch,safe="")),timeout=30)
        if r.status_code==404: return False,"ветка %s не найдена (HTTP 404)"%branch
        r.raise_for_status(); head_sha=r.json()["commit"]["id"]
    except Exception as e: return False,"branches: %s: %s"%(type(e).__name__,e)
    for local in files:
        remote=path_in_repo if (path_in_repo and len(files)==1) else os.path.basename(local)
        with open(local,"rb") as f: content_b64=base64.b64encode(f.read()).decode()
        try:
            r=s.post("%s/api/v4/projects/%s/repository/files/%s"%(host,project_id,urllib.parse.quote(remote,safe="")),
                     json={"branch":branch,"content":content_b64,"encoding":"base64",
                           "commit_message":commit_message or "update %s"%remote},timeout=60)
            if r.status_code in (200,201): continue
            if r.status_code==404:
                r=s.post("%s/api/v4/projects/%s/repository/files/%s"%(host,project_id,urllib.parse.quote(remote,safe="")),
                         json={"branch":branch,"content":content_b64,"encoding":"base64",
                               "commit_message":"create %s"%remote},timeout=60)
                r.raise_for_status()
            else: r.raise_for_status()
        except Exception as e: return False,"files %s: %s %s"%(remote,r.status_code,r.text[:200])
    url="%s/projects/%s/-/tree/%s"%(host,project_id,branch)
    log("[+] MosHub: опубликовано %d файл(ов) → %s"%(len(files),url))
    return True,url
'''

F["kuertov/report.py"] = r'''
import base64, json
from collections import Counter
from kuertov.config import METRICS, LTE_DEBUG, log
from kuertov import links, geo
def write(base,items,names,flags,info,store):
    final=[links.set_remark(l,nm) for (_,l,_,_),nm in zip(items,names)]
    text="\n".join(final)+("\n" if final else "")
    with open(base+".txt","w",encoding="utf-8",newline="\n") as f: f.write(text)
    with open(base+"_b64.txt","w",encoding="utf-8",newline="\n") as f:
        f.write(base64.b64encode(text.encode("utf-8")).decode()+"\n")
    obs=[]
    for (_,_,ob,_),nm in zip(items,names):
        o=links.to_legacy(ob); o["tag"]=nm; obs.append(o)
    with open(base+".json","w",encoding="utf-8",newline="\n") as f:
        json.dump({"outbounds":obs},f,ensure_ascii=False,indent=2)
    try:
        rows=["имя\tendpoint\twarm\tcold\tuptime\tпроверок\tTG\tLTE"]
        for (ms,l,ob,key),nm,lf in zip(items,names,flags):
            st=store.stats_get(key) if store else None
            chk=(st.get("checks") or 0) if st else 0
            up=((st.get("oks") or 0)/max(1,chk)) if st else 0.0
            i=info.get(l,{}); cold=i.get("ms_cold")
            tg=("web+" if i.get("tg_web") else "")+("dc" if i.get("tg_dc") else "")
            rows.append("%s\t%s\t%sms\t%s\t%.2f\t%d\t%s\t%s"%(
                nm,links.endpoint_of(ob),ms,("%sms"%cold) if cold is not None else "-",up,chk,
                tg or "-","да" if lf else "нет"))
        with open(base+"_report.txt","w",encoding="utf-8",newline="\n") as f:
            f.write("\n".join(rows)+"\n")
    except Exception: pass
    return final
def metrics(p):
    try:
        with open(METRICS,"a",encoding="utf-8",newline="\n") as f:
            f.write(json.dumps(p,ensure_ascii=False)+"\n")
    except Exception: pass
def lte_debug(items,wl):
    try:
        rows=["host:port\tip\tстатус_в_БС"]
        for ms,l,ob,key in items[:500]:
            h,p=links.server_addr(ob); ips=geo.resolve_all_ips(h) or ["?"]
            rows.append("%s:%s\t%s\t%s"%(h,p,ips[0],wl.match(ips[0],p) or "-"))
        with open(LTE_DEBUG,"w",encoding="utf-8",newline="\n") as f:
            f.write("\n".join(rows)+"\n")
        log("[i] LTE=0: смотри %s"%LTE_DEBUG)
    except Exception: pass
def stats(base):
    try:
        with open(base+".txt","r",encoding="utf-8") as f:
            ls=[l.strip() for l in f if l.strip() and not l.startswith("#")]
    except Exception: ls=[]
    pr=Counter(); tr=Counter(); sec=Counter()
    for l in ls:
        try: ob=links.parse_link(l)
        except Exception: pr["нераспознано"]+=1; continue
        pr[ob.get("protocol")]+=1; st=ob.get("streamSettings") or {}
        tr[st.get("method") or st.get("network") or "?"]+=1
        sec[st.get("security") or "none"]+=1
    log("Подписка: %d серверов"%len(ls))
    for title,c in (("Протоколы",pr),("Транспорты",tr),("Шифрование",sec)):
        log("  "+title+": "+", ".join("%s=%d"%kv for kv in c.most_common(8)))
    try:
        with open(METRICS,"r",encoding="utf-8") as f: runs=[json.loads(x) for x in f if x.strip()]
        for r in runs[-5:]:
            log("  %s  проверено %s → живых %s → опубл. %s за %ss"%(
                str(r.get("at",""))[:16],r.get("checked"),r.get("alive"),
                r.get("published"),r.get("duration_sec")))
    except Exception: pass
'''

F["kuertov/pipeline.py"] = r'''
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from kuertov.config import log, stage_inc, stages, reset_stages
from kuertov import links, xray as X, storage, geo, net, checker, whitelist, report, publish, cdn, dns
def score_of(st,now):
    if not st or not st.get("oks"): return -1.0
    checks=max(1,st.get("checks") or 1); up=(st.get("oks") or 0)/checks
    fresh=max(0.0,1.0-max(0.0,(now-(st.get("last_ok") or 0))/3600.0)/24.0)
    latf=1.0/(1.0+(st.get("ewma") or 3000.0)/1000.0)
    bonus=1.0+0.05*min(max(0,st.get("streak") or 0),10)
    return up*(0.4+0.6*fresh)*(0.5+0.5*latf)*bonus
def run(a):
    reset_stages(); t0=time.time()
    xray=X.ensure_xray(a.xray); X.check_version(xray,a.skip_version_check)
    X.selfcheck_hysteria2(xray); cdn._load_exclude()
    store=None if a.no_cache else storage.DeadCache(a.cache,a.dead_ttl,a.dead_after)
    if store: log("[i] кеш: %d мёртвых, %d источников"%(len(store.dead),len(store.dead_sources)))
    wl=None
    if not a.no_whitelist:
        try:
            wl=whitelist.load(a.wl_ttl,a.wl_file,log)
            log("[i] БС: %d IP, %d IP:порт, %d /24, RU-ASN %d (режим %s)"%(
                len(wl.ips),len(wl.pairs),len(wl.nets24),len(wl.ru_asn),a.wl_match))
        except Exception as e: log("[!] БС не загружены (%s) — LTE пропущены"%type(e).__name__)
    try:
        raw=net.load_sources(a.sources,cache=store,recheck=a.recheck_dead,workers=a.src_workers,
                             tg_path=a.tg_sources,tg_limit=a.tg_limit,tg_days=a.tg_days,
                             insecure=a.insecure_sources,xray=xray,sub_file=a.out,tg_proxy=a.tg_proxy)
        if store and store.dead_sources:
            with open("dead_sources.txt","w",encoding="utf-8",newline="\n") as f:
                f.write("\n".join(sorted(store.dead_sources))+"\n")
        log("[i] DNS-предпроверка %d ссылок..."%len(raw))
        pre=dns.precheck(raw,links.parse_link,links.server_addr)
        dns_ok=[]; dns_skip=Counter()
        for link,ob,st,note in pre:
            if ob is None: dns_skip["parse"]+=1; continue
            if st in ("ok","private"): dns_ok.append((link,ob)); continue
            dns_skip[st]+=1
        log("[i] DNS: ок %d, пропущено %d (%s)"%(len(dns_ok),sum(dns_skip.values()),
            ", ".join("%s=%d"%kv for kv in dns_skip.most_common(5))))
        stage_inc("dns_ok",len(dns_ok))
        for k,v in dns_skip.items(): stage_inc("dns_"+k,v)
        tasks=[]; seen=set(); skipped=Counter()
        for l,ob in dns_ok:
            k=storage.DeadCache.key(links.canonical(ob))
            if k in seen: skipped["дубликат"]+=1; continue
            seen.add(k); tasks.append((l,ob,k))
        log("[i] уникальных: %d; пропущено: %d"%(len(tasks),sum(skipped.values())))
        for r,n in skipped.most_common(12): log("    - %s: %d"%(r,n))
        dead_cached=0
        if store and not a.recheck_dead:
            before=len(tasks); tasks=[t for t in tasks if not store.is_dead(t[2])]
            dead_cached=before-len(tasks)
            log("[i] по кешу пропущено %d, проверить %d"%(dead_cached,len(tasks)))
        if a.max>0: tasks=tasks[:a.max]
        by_link={l:(ob,k) for l,ob,k in tasks}
        results=[]; alive_n=0
        if tasks:
            log("[i] проверка %d: потоков %d, раундов %d, TG=%s, CDN-фильтр=%s%s"%(
                len(tasks),a.workers,a.confirm,a.tg_check,not a.no_cdn,
                " (dry-run)" if a.dry_run else ""))
            with ThreadPoolExecutor(max_workers=a.workers) as pool:
                futs=[pool.submit(checker.check_one,xray,l,ob,k,store,a.timeout,a.tcp_timeout,
                                  a.dry_run,a.confirm,a.tg_check,skip_cdn=a.no_cdn)
                      for l,ob,k in tasks]
                done=0
                for fu in as_completed(futs):
                    try: r=fu.result()
                    except Exception as e:
                        r={"link":"","ok":False,"stage":"error","reason":"%s: %s"%(type(e).__name__,e)}
                    results.append(r); done+=1; alive_n+=1 if r.get("ok") else 0
                    if done%100==0 or done==len(tasks):
                        log("[%d/%d] живых: %d"%(done,len(tasks),alive_n))
        else: log("[i] нечего проверять")
        rc=Counter((r.get("stage"),(r.get("reason") or "")[:60]) for r in results if not r.get("ok"))
        if rc:
            log("[i] топ причин отказа:")
            for (s,reason),n in rc.most_common(6): log("    - %s: %s: %d"%(s,reason or "-",n))
        alive=sorted([(r.get("ms") or 0,r["link"]) for r in results if r.get("ok") and r.get("link")])
        recheck=[]
        if alive and not a.dry_run and not a.no_final_recheck:
            if a.recheck_delay>0:
                log("[i] пауза %dс перед перепроверкой..."%a.recheck_delay); time.sleep(a.recheck_delay)
            log("[i] финальная перепроверка %d..."%len(alive)); surv={}
            with ThreadPoolExecutor(max_workers=min(a.workers,16)) as pool:
                futs={pool.submit(checker.check_one,xray,l,by_link[l][0],by_link[l][1],store,
                                  a.timeout,a.tcp_timeout,False,a.confirm,a.tg_check,
                                  skip_cdn=a.no_cdn):l for _,l in alive if l in by_link}
                for fu in as_completed(futs):
                    l=futs[fu]
                    try: r=fu.result()
                    except Exception: continue
                    recheck.append(r)
                    if r.get("ok"): surv[l]=r.get("ms") or 0
            log("[i] перепроверка: отсеяно %d, осталось %d"%(len(alive)-len(surv),len(surv)))
            alive=sorted((ms,l) for l,ms in surv.items())
        info={r["link"]:r for r in results if r.get("link")}
        for r in recheck:
            if r.get("link"): info[r["link"]]=r
        slow=0
        if a.max_latency>0 and not a.dry_run:
            slow=sum(1 for ms,_ in alive if ms>a.max_latency)
            alive=[(ms,l) for ms,l in alive if ms<=a.max_latency]
        kinds={}
        if wl:
            for ms,l in alive:
                if l not in by_link: continue
                ob,_=by_link[l]; h,p=links.server_addr(ob); best=None
                ip=geo.resolve_ip_cached(h); cc=None
                if ip and store: cc,_=store.geo_get(ip)
                asn,_=cdn.asn_of(ip) if ip else (None,None)
                for ip2 in geo.resolve_all_ips(h):
                    k=wl.match(ip2,p,country=cc,asn=asn)
                    if k=="port": best="port"; break
                    if k and not best: best=k
                kinds[l]=best
            c=Counter(kinds.values())
            log("[i] БС среди живых: port %d, ip %d, cidr %d, /24 %d, ru_asn %d, ru_cc %d"%(
                c.get("port",0),c.get("ip",0),c.get("cidr",0),c.get("subnet",0),
                c.get("ru_asn",0),c.get("ru_cc",0)))
        def is_lte(l):
            k=kinds.get(l)
            if not k: return False
            if a.wl_match=="port": return k=="port"
            if a.wl_match=="ip": return k in ("port","ip","cidr")
            return True
        now=time.time(); gates=Counter(); tg_on=a.tg_check!="off"; scored=[]
        for ms,l in alive:
            if l not in by_link: continue
            ob,key=by_link[l]; lte=is_lte(l)
            if not lte:
                st=store.stats_get(key) if store else None
                if st and a.min_uptime>0:
                    if (st.get("checks") or 0)<a.min_checks: gates["checks"]+=1; continue
                    if (st.get("oks") or 0)/max(1,st.get("checks") or 1)<a.min_uptime:
                        gates["uptime"]+=1; continue
                if st and a.fresh_minutes>0 and (st.get("last_ok") or 0)>0 and \
                        now-st["last_ok"]>a.fresh_minutes*60:
                    gates["fresh"]+=1; continue
            st=store.stats_get(key) if store else None
            scored.append((lte,score_of(st,now),ms,l,ob,key))
        scored.sort(key=lambda x:(not x[0],-x[1]))
        per_ep={}; capped=[]; ep_drop=0
        for lte,sc,ms,l,ob,key in scored:
            ep=links.endpoint_of(ob)
            if not lte and a.per_endpoint>0 and per_ep.get(ep,0)>=a.per_endpoint:
                ep_drop+=1; continue
            if not lte: per_ep[ep]=per_ep.get(ep,0)+1
            capped.append((lte,sc,ms,l,ob,key))
        top_drop=0
        if a.top>0 and len(capped)>a.top:
            top_drop=len(capped)-a.top; capped=capped[:a.top]
        if not capped and alive:
            log("[!] всё отсеяно гейтами — аварийный выпуск топ-100 по пингу")
            capped=[(is_lte(l),0,ms,l,by_link[l][0],by_link[l][1]) for ms,l in sorted(alive)[:100]]
        items=[(ms,l,ob,key) for _,_,ms,l,ob,key in capped]
        flags=[x[0] for x in capped]; lte_n=sum(flags)
        log("[i] к публикации: LTE %d, обычных %d"%(lte_n,len(capped)-lte_n))
        log("[i] гейты: uptime %d, мало проверок %d, несвежие %d, медленные %d, дублей IP:порт %d, сверх топа %d"%(
            gates["uptime"],gates["checks"],gates["fresh"],slow,ep_drop,top_drop))
        meta={l:{"is_lte":bool(lte),"tg_web":bool(info.get(l,{}).get("tg_web")),
                 "tg_dc":bool(info.get(l,{}).get("tg_dc")),"tg_checked":tg_on}
              for lte,_,_,l,_,_ in capped}
        names=geo.make_names(items,store,not a.no_geo,meta) if not a.no_rename else \
            ["Сервер %d"%(i+1) for i in range(len(items))]
        n=0
        for i,f in enumerate(flags):
            if f: n+=1; names[i]="%s %d"%(a.lte_name,n)
        if not items:
            log("[!] опубликованных 0 — файлы не перезаписываю"); return 2
        report.write(a.out,items,names,flags,info,store)
        if wl and not lte_n: report.lte_debug(items,wl)
        dur=int(time.time()-t0)
        log("[i] итог за %dс: опубликовано %d (LTE %d), конфиг-фейл %d, сеть-фейл %d"%(
            dur,len(items),lte_n,sum(1 for r in results if r.get("stage")=="config"),
            sum(1 for r in results if r.get("stage")=="network")))
        log("[i] стадии: "+", ".join("%s=%d"%kv for kv in sorted(stages().items())))
        for (ms,l,_,_),nm in list(zip(items,names))[:10]:
            cold=info.get(l,{}).get("ms_cold")
            log("    %6s ms%s  %s"%(ms,(" (cold %s)"%cold) if cold else "",nm))
        report.metrics({"at":datetime.now(timezone.utc).isoformat(),"duration_sec":dur,
                        "links_in":len(raw),"unique":len(seen),"checked":len(results),
                        "alive":alive_n,"published":len(items),"lte":lte_n,
                        "dead_cached":dead_cached,"gates":dict(gates),"slow":slow,"stages":stages()})
        if a.no_push or a.dry_run: log("[i] пуш пропущен"); return 0
        msg="kuertov: %d servers, LTE %d (%s)"%(len(items),lte_n,
            datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
        publish.push(a.repo,a.branch,[a.out+s for s in (".txt","_b64.txt",".json","_report.txt")],msg,
                     moshub_project=a.moshub_project,moshub_host=a.moshub_host,
                     moshub_token=a.moshub_token,moshub_path=a.moshub_path)
        return 0
    finally:
        if store: store.close()
'''

# ========================= ВНЕШНИЕ ФАЙЛЫ =========================

F["cli.py"] = r'''
import argparse, os, sys
from kuertov.config import SOURCES, TG_SOURCES, CACHE, OUT, REPO, BRANCH, log
from kuertov import pipeline, report
def build():
    p=argparse.ArgumentParser(description="kuertov parser")
    p.add_argument("cmd",nargs="?",default="run",choices=("run","stats","menu"))
    p.add_argument("--sources",default=SOURCES); p.add_argument("--tg-sources",default=TG_SOURCES)
    p.add_argument("--tg-limit",type=int,default=20000); p.add_argument("--tg-days",type=int,default=7)
    p.add_argument("--tg-proxy",default=None)
    p.add_argument("--tg-check",choices=("off","any","web","dc","both"),default="dc")
    p.add_argument("--no-whitelist",action="store_true")
    p.add_argument("--wl-match",choices=("port","ip","subnet"),default="subnet")
    p.add_argument("--wl-ttl",type=float,default=24.0); p.add_argument("--wl-file",default="whitelist_ips.txt")
    p.add_argument("--lte-name",default="LTE"); p.add_argument("--out",default=OUT)
    p.add_argument("--xray",default=None)
    p.add_argument("--workers",type=int,default=12)
    p.add_argument("--src-workers",type=int,default=4)
    p.add_argument("--timeout",type=float,default=8.0)
    p.add_argument("--tcp-timeout",type=float,default=6.0); p.add_argument("--confirm",type=int,default=3)
    p.add_argument("--recheck-delay",type=int,default=45); p.add_argument("--max-latency",type=int,default=2000)
    p.add_argument("--min-uptime",type=float,default=0.0); p.add_argument("--min-checks",type=int,default=1)
    p.add_argument("--fresh-minutes",type=int,default=30); p.add_argument("--per-endpoint",type=int,default=1)
    p.add_argument("--top",type=int,default=0); p.add_argument("--max",type=int,default=0)
    p.add_argument("--no-final-recheck",action="store_true"); p.add_argument("--cache",default=CACHE)
    p.add_argument("--dead-ttl",type=float,default=3.0); p.add_argument("--dead-after",type=int,default=1)
    p.add_argument("--recheck-dead",action="store_true"); p.add_argument("--no-cache",action="store_true")
    p.add_argument("--no-rename",action="store_true"); p.add_argument("--no-geo",action="store_true")
    p.add_argument("--no-cdn",action="store_true",help="не фильтровать CDN/облака")
    p.add_argument("--insecure-sources",action="store_true"); p.add_argument("--repo",default=REPO)
    p.add_argument("--path",default=OUT+".txt"); p.add_argument("--branch",default=BRANCH)
    p.add_argument("--token",default=None); p.add_argument("--no-push",action="store_true")
    p.add_argument("--allow-empty",action="store_true"); p.add_argument("--dry-run",action="store_true")
    p.add_argument("--skip-version-check",action="store_true")
    p.add_argument("--moshub-project",default=None,help="ID проекта на MosHub (hub.mos.ru)")
    p.add_argument("--moshub-host",default="https://hub.mos.ru")
    p.add_argument("--moshub-token",default=None,help="токен MosHub (или env MOSHUB_TOKEN, или moshub_token.txt)")
    p.add_argument("--moshub-path",default=None,help="путь файла в репо MosHub (по умолчанию basename)")
    return p
def menu(p):
    while True:
        os.system("cls" if os.name=="nt" else "clear")
        print("="*60); print("  KUERTOV PARSER"); print("="*60)
        print("  1. Полный прогон (workers=12, 150 req/s, CDN-фильтр)")
        print("  2. Быстрый (300 ссылок, без публикации)")
        print("  3. Без публикации")
        print("  4. Только конфиги (dry-run)")
        print("  5. Перепроверить мёртвых")
        print("  6. Без CDN-фильтра")
        print("  7. Статистика")
        print("  8. Произвольные аргументы")
        print("  0. Выход"); print("-"*60)
        try: c=input("Выбор: ").strip()
        except (KeyboardInterrupt,EOFError): return 0
        if c in ("0",""): return 0
        extra={"1":[],"2":["--max","300","--confirm","1","--no-final-recheck","--no-push"],
               "3":["--no-push"],"4":["--dry-run","--max","500","--no-push"],
               "5":["--recheck-dead"],"6":["--no-cdn"]}.get(c)
        if c=="7": report.stats(OUT)
        elif c=="8":
            try: raw=input("Аргументы: ").strip()
            except (KeyboardInterrupt,EOFError): raw=""
            extra=raw.split() if raw else None
        if extra is not None:
            a=p.parse_args(["run"]+extra)
            try: pipeline.run(a)
            except KeyboardInterrupt: log("[!] прервано")
            except SystemExit as e: log(str(e))
            except Exception as e: log("[!] сбой: %s: %s"%(type(e).__name__,e))
        try: input("\nEnter — в меню... ")
        except (KeyboardInterrupt,EOFError): return 0
def main():
    p=build(); a=p.parse_args()
    if a.cmd=="menu": return menu(p)
    if a.cmd=="stats": report.stats(a.out); return 0
    return pipeline.run(a)
if __name__=="__main__":
    sys.exit(main())
'''

F["go.bat"] = "@echo off\r\nchcp 65001 >nul\r\ncd /d \"%~dp0\"\r\nset PYTHONUTF8=1\r\nset PYTHONIOENCODING=utf-8\r\nif \"%1\"==\"\" (python cli.py menu) else (python cli.py %*)\r\npause\r\n"

F["sources.txt"] = """# Источники подписок — по одному URL на строку.
# Строки, начинающиеся с #, игнорируются.

https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/mix_b64.txt
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/bs_b64.txt
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/factory_b64.txt
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/fast_b64.txt
https://raw.githubusercontent.com/Diversan313/apex-parser/main/subs/main/alive_bs.txt
https://raw.githubusercontent.com/Diversan313/apex-parser/main/subs/main/alive_fast.txt
https://raw.githubusercontent.com/nikita29a/FreeProxyList/main/mirror/1.txt
https://raw.githubusercontent.com/nikita29a/FreeProxyList/main/mirror/2.txt
https://raw.githubusercontent.com/nikita29a/FreeProxyList/main/mirror/3.txt
https://sub.vlessfo.ru/vlessforu/working_configs.txt
https://raw.githubusercontent.com/ByeWhiteLists/ByeWhiteLists2/refs/heads/main/ByeWhiteLists2.txt
"""

F["tg_sources.txt"] = """# Telegram-источники для kuertov parser — по одному на строке.
# Строки, начинающиеся с #, игнорируются.
#
# Поддерживаются форматы:
#   @channel                        — канал по юзернейму
#   https://t.me/channel            — то же самое
#   https://t.me/s/channel          — публичное веб-превью (работает БЕЗ api_id)
#   https://t.me/c/3868506451/61    — приватный канал (аккаунт должен состоять в нём)
#
# ВПИШИ СЮДА СВОИ КАНАЛЫ, например:
# https://t.me/BUNKER_K0TA/52
# https://t.me/free_vpn123456
# https://t.me/HappKeysHubOriginal
# https://t.me/FreeCFGHub
"""

F["tg_config.json"] = """{
  "api_id": 12345678,
  "api_hash": "your_api_hash_here",
  "session": "kuertov",
  "days": 7,
  "max_messages": 20000
}
"""

F["github_token.txt"] = "# Вставь сюда свой GitHub Personal Access Token\n# https://github.com/settings/tokens\n"

F["moshub_token.txt"] = "# Вставь сюда свой MosHub Personal Access Token\n# https://hub.mos.ru/-/profile/personal_access_tokens\n"

F["cdn_exclude.txt"] = """# ASN, которые исключаем (CDN/облака, не работающие на вход в РФ)
# Формат: ASN # имя
13335 # Cloudflare
15169 # Google
8075 # Microsoft
16509 # Amazon
20940 # Akamai
54113 # Fastly
14061 # DigitalOcean
16276 # OVH
20473 # Vultr
63949 # Linode/Akamai
36351 # SoftLayer
24940 # Hetzner
12876 # Scaleway/Online
"""

F["ru_hosting_asn.txt"] = """# Вставь сюда список ASN российских хостингов (по одному на строку)
# Пример:
# 197695
# 49505
"""

F["requirements.txt"] = """requests>=2.31.0
PySocks>=1.7.1
telethon>=1.36.0
python-socks[asyncio]>=2.4.3
"""


def main():
    print("="*60)
    print("  KUERTOV PARSER — установка всех файлов")
    print("="*60)
    created = 0
    for path, src in F.items():
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(src.lstrip("\n"))
        print("[+] " + path)
        created += 1
    print("\n[+] создано файлов: %d" % created)
    print("\nПроверка:")
    print("  python -m compileall kuertov cli.py")
    print("  python cli.py run --dry-run --max 20 --no-push")
    print("Запуск меню: go.bat")
    print("\nЧто дальше:")
    print("  1. Открой tg_sources.txt и раскомментируй каналы (убери #)")
    print("  2. Открой tg_config.json и вставь api_id/api_hash")
    print("  3. Открой github_token.txt и вставь токен GitHub")
    print("  4. Открой moshub_token.txt и вставь токен MosHub (если нужен)")
    print("  5. Открой ru_hosting_asn.txt и вставь список ASN российских хостингов")
    print("  6. Запусти: go.bat")


if __name__ == "__main__":
    main()