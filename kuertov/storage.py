import hashlib, sqlite3, threading, time
from kuertov.config import SOURCE_TTL, GEO_TTL


class DeadCache:
    def __init__(self, path, ttl_days, dead_after=1):
        self.conn = sqlite3.connect(path, check_same_thread=False, timeout=30)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.lock = threading.Lock()
        self.dead_after = max(1, int(dead_after))
        c = self.conn
        c.execute("CREATE TABLE IF NOT EXISTS dead(key TEXT PRIMARY KEY, ts REAL, reason TEXT, "
                  "fails INTEGER DEFAULT 1, fatal INTEGER DEFAULT 0)")
        cols = {r[1] for r in c.execute("PRAGMA table_info(dead)")}
        if "fails" not in cols:
            c.execute("ALTER TABLE dead ADD COLUMN fails INTEGER DEFAULT 1")
        if "fatal" not in cols:
            c.execute("ALTER TABLE dead ADD COLUMN fatal INTEGER DEFAULT 0")
        c.execute("CREATE TABLE IF NOT EXISTS sources(url TEXT PRIMARY KEY, ts REAL, status TEXT, ttl REAL)")
        sc = {r[1] for r in c.execute("PRAGMA table_info(sources)")}
        if "ttl" not in sc:
            c.execute("ALTER TABLE sources ADD COLUMN ttl REAL")
        c.execute("CREATE TABLE IF NOT EXISTS geo(ip TEXT PRIMARY KEY, cc TEXT, city TEXT, ts REAL)")
        gc = {r[1] for r in c.execute("PRAGMA table_info(geo)")}
        if "city" not in gc:
            c.execute("ALTER TABLE geo ADD COLUMN city TEXT")
        c.execute("CREATE TABLE IF NOT EXISTS stats(key TEXT PRIMARY KEY, checks INTEGER, oks INTEGER, "
                  "last_ok REAL, ewma REAL, streak INTEGER, endpoint TEXT, tg_web INTEGER, tg_dc INTEGER)")
        self.ttl = ttl_days * 86400 if ttl_days and ttl_days > 0 else 0
        self._purge()
        self.dead = {r[0]: (r[1] or 1, r[2] or 0) for r in c.execute("SELECT key,fails,fatal FROM dead")}
        self.dead_sources = {r[0]: r[1] for r in c.execute("SELECT url,ts FROM sources")}
        self.marked = 0

    def _purge(self):
        self.purged_start_errors = 0
        now = time.time()
        if self.ttl > 0:
            self.conn.execute("DELETE FROM dead WHERE ts<?", (now - self.ttl,))
        self.conn.execute("DELETE FROM sources WHERE ts + COALESCE(ttl,?) < ?", (SOURCE_TTL, now))
        self.conn.execute("DELETE FROM geo WHERE ts<?", (now - GEO_TTL,))
        # ремонт кеша: записи с причиной "XrayStartError: ..." ставил старый код,
        # когда xray не поднялся из-за перегрузки ПК (прогон 06.12.2026 отравил
        # ~1900 живых ссылок). Это сбой среды, а не смерть сервера — вычищаем,
        # чтобы они не блокировали проверку до истечения TTL.
        cur = self.conn.execute("DELETE FROM dead WHERE reason LIKE 'XrayStartError:%'")
        self.purged_start_errors = max(0, cur.rowcount or 0)
        self.conn.commit()

    @staticmethod
    def key(s):
        return hashlib.sha256(s.encode("utf-8")).hexdigest()

    def is_dead(self, k):
        e = self.dead.get(k)
        if not e:
            return False
        f, fatal = e
        return bool(fatal) or f >= self.dead_after

    def mark_dead(self, k, reason, fatal=False):
        with self.lock:
            r = self.conn.execute("SELECT fails FROM dead WHERE key=?", (k,)).fetchone()
            f = (r[0] if r and r[0] else 0) + 1
            self.conn.execute("INSERT OR REPLACE INTO dead VALUES (?,?,?,?,?)",
                              (k, time.time(), (reason or "")[:200], f, 1 if fatal else 0))
            self.conn.commit()
            self.dead[k] = (f, 1 if fatal else 0)
            self.marked += 1

    def mark_alive(self, k):
        with self.lock:
            if k in self.dead:
                self.conn.execute("DELETE FROM dead WHERE key=?", (k,))
                self.conn.commit()
                self.dead.pop(k, None)

    def is_source_dead(self, u):
        return u in self.dead_sources

    def mark_source_dead(self, u, status, ttl=SOURCE_TTL):
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO sources VALUES (?,?,?,?)",
                              (u, time.time(), status, float(ttl)))
            self.conn.commit()
            self.dead_sources[u] = time.time()

    def geo_get(self, ip):
        with self.lock:
            r = self.conn.execute("SELECT cc,city FROM geo WHERE ip=?", (ip,)).fetchone()
        return (r[0], r[1]) if r else (None, None)

    def geo_set(self, ip, cc, city):
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO geo VALUES (?,?,?,?)", (ip, cc, city, time.time()))
            self.conn.commit()

    def stats_get(self, k):
        with self.lock:
            r = self.conn.execute("SELECT checks,oks,last_ok,ewma,streak,endpoint,tg_web,tg_dc "
                                  "FROM stats WHERE key=?", (k,)).fetchone()
        if not r:
            return None
        return {"checks": r[0], "oks": r[1], "last_ok": r[2], "ewma": r[3], "streak": r[4],
                "endpoint": r[5], "tg_web": r[6], "tg_dc": r[7]}

    def stats_update(self, k, ok, ms, ep, tw=False, td=False):
        with self.lock:
            r = self.conn.execute("SELECT checks,oks,last_ok,ewma,streak FROM stats WHERE key=?", (k,)).fetchone()
            checks = (r[0] if r else 0) + 1
            oks = (r[1] if r else 0) + (1 if ok else 0)
            last_ok = (r[2] if r else 0) or 0
            ewma = r[3] if r else None
            streak = (r[4] if r else 0) or 0
            if ok:
                last_ok = time.time()
                if ms:
                    ewma = float(ms) if ewma is None else 0.3 * float(ms) + 0.7 * float(ewma)
                streak = streak + 1 if streak >= 0 else 1
            else:
                streak = -1 if streak >= 0 else streak - 1
            self.conn.execute("INSERT OR REPLACE INTO stats VALUES (?,?,?,?,?,?,?,?,?)",
                              (k, checks, oks, last_ok, ewma, streak, ep, 1 if tw else 0, 1 if td else 0))
            self.conn.commit()

    def close(self):
        with self.lock:
            try:
                self.conn.commit()
                self.conn.close()
            except Exception:
                pass
