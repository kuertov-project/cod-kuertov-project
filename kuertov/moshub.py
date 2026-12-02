"""Публикация подписки на МосХаб (GitLab API). Один коммит на все файлы."""
import base64, json, os, urllib.parse
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from kuertov.config import (MOSHUB_CONFIG, MOSHUB_HOST, MOSHUB_PROJECT,
                            MOSHUB_BRANCH, MOSHUB_TOKEN_FILE, log)

SUB_NAME = "kuertov_sub_b64.txt"


def settings(project=None, host=None, branch=None):
    cfg = {}
    if os.path.isfile(MOSHUB_CONFIG):
        try:
            with open(MOSHUB_CONFIG, "r", encoding="utf-8-sig") as f:
                data = json.load(f)
            if isinstance(data, dict):
                cfg = data
            else:
                log("[!] %s: ожидался JSON-объект {...}" % MOSHUB_CONFIG)
        except Exception as e:
            log("[!] %s битый: %s" % (MOSHUB_CONFIG, type(e).__name__))
    h = str(host or cfg.get("host") or MOSHUB_HOST or "").strip().rstrip("/")
    if h and not h.lower().startswith(("http://", "https://")):
        h = "https://" + h
    return {
        "host": h,
        "project": str(project or cfg.get("project") or MOSHUB_PROJECT or "").strip(),
        "branch": str(branch or cfg.get("branch") or MOSHUB_BRANCH or "").strip(),
    }


def token(explicit=None):
    for cand in (explicit, os.environ.get("MOSHUB_TOKEN")):
        if cand and cand.strip():
            return cand.strip()
    if os.path.isfile(MOSHUB_TOKEN_FILE):
        try:
            with open(MOSHUB_TOKEN_FILE, "r", encoding="utf-8-sig") as f:
                for ln in f:
                    s = ln.strip()
                    if s and not s.startswith("#"):
                        return s
        except OSError as e:
            log("[!] токен-файл не прочитан: %s" % type(e).__name__)
    return None


def _session(tok):
    s = requests.Session()
    s.headers.update({"PRIVATE-TOKEN": tok, "User-Agent": "kuertov/1.0"})
    kw = dict(total=3, backoff_factor=1, status_forcelist=(502, 503, 504),
              raise_on_status=False)
    try:  # urllib3 >= 1.26
        retry = Retry(allowed_methods=frozenset(("GET", "HEAD")), **kw)
    except TypeError:  # старый urllib3
        retry = Retry(method_whitelist=frozenset(("GET", "HEAD")), **kw)
    ad = HTTPAdapter(max_retries=retry)
    s.mount("https://", ad)
    s.mount("http://", ad)
    return s


def _exists(s, api, branch, path):
    """True/False. На любой другой ответ (401/403/5xx/сеть) — исключение, а не
    молчаливое «нет файла», иначе вместо update уйдёт create и коммит упадёт."""
    url = api + "/repository/files/" + urllib.parse.quote(path, safe="")
    r = s.head(url, params={"ref": branch}, timeout=30)
    if r.status_code in (405, 501):  # прокси без HEAD
        r = s.get(url, params={"ref": branch}, timeout=30)
    if r.status_code == 200:
        return True
    if r.status_code == 404:
        return False
    raise RuntimeError("проверка %s: HTTP %d" % (path, r.status_code))


_HINTS = {
    401: " — токен не принят",
    403: " — нет прав на запись: нужен scope api/write_repository, роль Developer+, "
         "и ветка не должна быть защищена от push",
}


def push(files, message, project=None, host=None, branch=None, tok=None, prefix=""):
    """-> (ok, текст_для_лога). Все файлы уходят одним коммитом."""
    st = settings(project, host, branch)
    if not st["host"]:
        return False, "не задан host — впиши его в moshub_config.json (поле host)"
    if not st["project"]:
        return False, "не задан ID проекта — впиши его в moshub_config.json (поле project)"
    if not st["branch"]:
        return False, "не задана ветка — впиши её в moshub_config.json (поле branch)"
    t = token(tok)
    if not t:
        return False, "нет токена — впиши его в %s (первой строкой, без #)" % MOSHUB_TOKEN_FILE

    if isinstance(files, (str, os.PathLike)):  # одна строка, а не список
        files = [files]
    files = [os.fspath(f) for f in (files or [])]
    found = [f for f in files if os.path.isfile(f)]
    for f in files:
        if f not in found:
            log("[!] файл не найден, пропускаю: %s" % f)
    if not found:
        return False, "нечего публиковать: файлы не найдены"

    pfx = (prefix or "").strip("/")
    base = pfx + "/" if pfx else ""
    remotes = {}  # удалённый путь -> локальный файл
    for local in found:
        remote = base + os.path.basename(local)
        if remotes.get(remote, local) != local:
            return False, "два разных файла с именем %s: %s и %s" % (
                os.path.basename(local), remotes[remote], local)
        remotes[remote] = local

    message = (message or "").strip() or "Update subscription"
    s = _session(t)
    api = "%s/api/v4/projects/%s" % (st["host"], urllib.parse.quote(st["project"], safe=""))

    try:
        r = s.get(api, timeout=30)
        if r.status_code == 401:
            return False, "токен не принят (401) — нужен scope api / write_repository"
        if r.status_code == 403:
            return False, "доступ к проекту запрещён (403) — проверь права токена"
        if r.status_code == 404:
            return False, "проект %s не найден (404) — проверь ID и права токена" % st["project"]
        r.raise_for_status()
        web = (r.json().get("web_url") or "").rstrip("/")
    except Exception as e:
        return False, "проект недоступен: %s: %s" % (type(e).__name__, e)

    actions = []
    try:
        for remote, local in remotes.items():
            with open(local, "rb") as f:
                content = base64.b64encode(f.read()).decode()
            act = "update" if _exists(s, api, st["branch"], remote) else "create"
            actions.append({"action": act, "file_path": remote,
                            "content": content, "encoding": "base64"})
    except Exception as e:
        return False, "подготовка файлов не удалась: %s: %s" % (type(e).__name__, e)

    try:
        r = s.post(api + "/repository/commits",
                   json={"branch": st["branch"], "commit_message": message, "actions": actions},
                   timeout=(10, 90))
        if r.status_code >= 400:
            return False, "коммит отклонён %d%s: %s" % (
                r.status_code, _HINTS.get(r.status_code, ""), r.text[:200])
        sha = (r.json().get("id") or "")[:12]
    except Exception as e:
        return False, "коммит не удался: %s: %s" % (type(e).__name__, e)

    target = base + SUB_NAME
    if target not in remotes:  # подписки среди файлов нет — ссылка на первый файл
        target = next(iter(remotes))
    url = ("%s/-/blob/%s/%s" % (web, st["branch"], urllib.parse.quote(target))
           if web else sha)
    skipped = len(files) - len(found)
    extra = " (пропущено: %d)" % skipped if skipped else ""
    return True, "%d файл(ов)%s, коммит %s → %s" % (len(remotes), extra, sha, url)