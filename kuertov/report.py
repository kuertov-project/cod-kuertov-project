import base64, json
from collections import Counter
from kuertov.config import METRICS, LTE_DEBUG, log
from kuertov import links, geo


def write(base, items, names, flags, info, store):
    final = [links.set_remark(l, nm) for (_, l, _, _), nm in zip(items, names)]
    text = "\n".join(final) + ("\n" if final else "")
    with open(base + ".txt", "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    with open(base + "_b64.txt", "w", encoding="utf-8", newline="\n") as f:
        f.write(base64.b64encode(text.encode("utf-8")).decode() + "\n")
    obs = []
    for (_, _, ob, _), nm in zip(items, names):
        o = links.to_legacy(ob)
        o["tag"] = nm
        obs.append(o)
    with open(base + ".json", "w", encoding="utf-8", newline="\n") as f:
        json.dump({"outbounds": obs}, f, ensure_ascii=False, indent=2)
    try:
        rows = ["имя\tendpoint\twarm\tcold\tuptime\tпроверок\tTG\tLTE"]
        for (ms, l, ob, key), nm, lf in zip(items, names, flags):
            st = store.stats_get(key) if store else None
            chk = (st.get("checks") or 0) if st else 0
            up = ((st.get("oks") or 0) / max(1, chk)) if st else 0.0
            i = info.get(l, {})
            cold = i.get("ms_cold")
            tg = ("web+" if i.get("tg_web") else "") + ("dc" if i.get("tg_dc") else "")
            rows.append("%s\t%s\t%sms\t%s\t%.2f\t%d\t%s\t%s" % (
                nm, links.endpoint_of(ob), ms, ("%sms" % cold) if cold is not None else "-",
                up, chk, tg or "-", "да" if lf else "нет"))
        with open(base + "_report.txt", "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(rows) + "\n")
    except Exception:
        pass
    return final


def metrics(p):
    try:
        with open(METRICS, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(p, ensure_ascii=False) + "\n")
    except Exception:
        pass


def lte_debug(items, wl):
    try:
        rows = ["host:port\tip\tстатус_в_БС"]
        for ms, l, ob, key in items[:500]:
            h, p = links.server_addr(ob)
            ips = geo.resolve_all_ips(h) or ["?"]
            rows.append("%s:%s\t%s\t%s" % (h, p, ips[0], wl.match(ips[0], p) or "-"))
        with open(LTE_DEBUG, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(rows) + "\n")
        log("[i] LTE=0: смотри %s" % LTE_DEBUG)
    except Exception:
        pass


def stats(base):
    try:
        with open(base + ".txt", "r", encoding="utf-8") as f:
            ls = [l.strip() for l in f if l.strip() and not l.startswith("#")]
    except Exception:
        ls = []
    pr = Counter()
    tr = Counter()
    sec = Counter()
    for l in ls:
        try:
            ob = links.parse_link(l)
        except Exception:
            pr["нераспознано"] += 1
            continue
        pr[ob.get("protocol")] += 1
        st = ob.get("streamSettings") or {}
        tr[st.get("method") or st.get("network") or "?"] += 1
        sec[st.get("security") or "none"] += 1
    log("Подписка: %d серверов" % len(ls))
    for title, c in (("Протоколы", pr), ("Транспорты", tr), ("Шифрование", sec)):
        log("  " + title + ": " + ", ".join("%s=%d" % kv for kv in c.most_common(8)))
    try:
        with open(METRICS, "r", encoding="utf-8") as f:
            runs = [json.loads(x) for x in f if x.strip()]
        for r in runs[-5:]:
            log("  %s  проверено %s → живых %s → опубл. %s за %ss" % (
                str(r.get("at", ""))[:16], r.get("checked"), r.get("alive"),
                r.get("published"), r.get("duration_sec")))
    except Exception:
        pass