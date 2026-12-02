import json, os, platform, re, shutil, socket, subprocess, tempfile, threading, time, zipfile
import requests
from kuertov.config import MIN_XRAY, UA, log


def version(x):
    try:
        r = subprocess.run([x, "version"], capture_output=True, text=True, timeout=20)
        m = re.search(r"Xray\s+(\d+)\.(\d+)\.(\d+)", r.stdout + r.stderr)
        if m:
            return tuple(int(v) for v in m.groups())
    except Exception:
        pass
    return None


def download():
    log("[i] Xray не найден — скачиваю релиз...")
    sysname = platform.system().lower()
    mach = platform.machine().lower()
    arch = "64" if mach in ("x86_64", "amd64") else ("arm64-v8a" if mach in ("aarch64", "arm64") else None)
    if not arch:
        raise SystemExit("[!] архитектура: %s" % mach)
    plat = {"windows": "windows", "darwin": "macos", "linux": "linux"}.get(sysname)
    if not plat:
        raise SystemExit("[!] ОС не поддерживается: %s" % sysname)
    name = "Xray-%s-%s.zip" % (plat, arch)

    h = {"User-Agent": UA}
    api_h = {**h, "Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        api_h["Authorization"] = "Bearer " + token  # токен только для api.github.com (лимиты)
    resp = requests.get("https://api.github.com/repos/XTLS/Xray-core/releases/latest", headers=api_h, timeout=30)
    resp.raise_for_status()
    rel = resp.json()
    a = next((a for a in rel.get("assets", []) if a["name"] == name), None)
    if not a:
        raise SystemExit("[!] нет ассета %s" % name)

    # browser_download_url не расходует лимит API и не требует спец. заголовков
    url = a.get("browser_download_url")
    if url:
        r = requests.get(url, headers=h, timeout=180, allow_redirects=True)
    else:
        r = requests.get(a["url"], headers={**h, "Accept": "application/octet-stream"}, timeout=180, allow_redirects=True)
    r.raise_for_status()

    dest = os.path.abspath("xray-bin")
    os.makedirs(dest, exist_ok=True)
    zp = os.path.join(dest, "xray.zip")
    bn = "xray.exe" if sysname == "windows" else "xray"
    try:
        with open(zp, "wb") as f:
            f.write(r.content)
        with zipfile.ZipFile(zp) as z:
            z.extract(bn, dest)
    except (zipfile.BadZipFile, KeyError) as e:
        raise SystemExit("[!] не удалось распаковать Xray: %s: %s" % (type(e).__name__, e))
    finally:
        if os.path.exists(zp):
            os.remove(zp)
    path = os.path.join(dest, bn)
    os.chmod(path, 0o755)
    log("[+] Xray: %s" % path)
    return path


def ensure_xray(explicit=None):
    if explicit:
        if os.path.isfile(explicit):
            return explicit
        raise SystemExit("[!] xray не найден: %s" % explicit)
    f = shutil.which("xray")
    if f:
        return f
    local = os.path.abspath(os.path.join("xray-bin", "xray.exe" if os.name == "nt" else "xray"))
    return local if os.path.isfile(local) else download()


def check_version(x, skip=False):
    v = version(x)
    if v:
        log("[i] Xray %s: %s" % (".".join(map(str, v)), x))
        if v < MIN_XRAY and not skip:
            raise SystemExit("[!] нужен Xray >= %s или --skip-version-check" % ".".join(map(str, MIN_XRAY)))
    else:
        log("[!] версия Xray не определена (продолжаю)")


def make_config(ob, port):
    return {"log": {"loglevel": "warning"},
            "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": port, "protocol": "socks",
                          "settings": {"auth": "noauth", "udp": True}}],
            "outbounds": [ob]}


def write_cfg(cfg):
    d = tempfile.mkdtemp(prefix="krt_")
    p = os.path.join(d, "config.json")
    try:
        with open(p, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False)
    except Exception:
        shutil.rmtree(d, ignore_errors=True)
        raise
    return d, p


def selfcheck_hysteria2(x):
    ob = {"protocol": "hysteria", "tag": "selftest",
          "settings": {"version": 2, "address": "127.0.0.1", "port": 1},
          # было "method": "hysteria" — такого поля в Xray нет, оно молча игнорировалось
          "streamSettings": {"network": "hysteria", "security": "tls",
                             "tlsSettings": {"serverName": "x"},
                             "hysteriaSettings": {"version": 2, "auth": "x"}}}
    try:
        d, p = write_cfg(make_config(ob, 10808))
    except Exception as e:
        log("[!] hysteria2 selfcheck: %s" % type(e).__name__)
        return False, type(e).__name__
    try:
        r = subprocess.run([x, "run", "-c", p, "-test"], capture_output=True, text=True, timeout=15)
        if r.returncode == 0:
            log("[i] hysteria2: ПОДДЕРЖИВАЕТСЯ (проверено через xray -test)")
            return True, "ok"
        err = (r.stdout + r.stderr).lower()
        if "unknown" in err or "not supported" in err or "unrecognized" in err:
            log("[!] hysteria2: НЕ поддерживается этим ядром")
            return False, "unsupported"
        log("[i] hysteria2: неясный результат, предполагаем поддержку")
        return True, "unclear"
    except Exception as e:
        log("[!] hysteria2 selfcheck: %s" % type(e).__name__)
        return False, type(e).__name__
    finally:
        shutil.rmtree(d, ignore_errors=True)


_port_lock = threading.Lock()
_recent_ports = []


def free_port():
    # Порт освобождается сразу после закрытия сокета, поэтому в многопоточной проверке
    # два потока могли получить один и тот же порт. Помним последние выданные порты.
    with _port_lock:
        p = None
        for _ in range(50):
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                p = s.getsockname()[1]
            if p not in _recent_ports:
                break
        _recent_ports.append(p)
        del _recent_ports[:-512]
        return p


def stop_proc(proc):
    if proc is None:
        return
    try:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    except Exception:
        pass


def tail(path, n=1200):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - n))
            return f.read().decode("utf-8", "replace").strip()
    except Exception:
        return ""


def syntax_test(x, ob):
    d, p = write_cfg(make_config(ob, 10808))
    try:
        r = subprocess.run([x, "run", "-c", p, "-test"], capture_output=True, text=True, timeout=30)
        if r.returncode == 0:
            return True, ""
        raw = [l.strip() for l in (r.stdout + "\n" + r.stderr).splitlines() if l.strip()]
        errs = [l for l in raw if "warning" not in l.lower() and "deprecated" not in l.lower()]
        return False, (" | ".join((errs or raw)[-3:]))[:220] or "config test failed"
    except subprocess.TimeoutExpired:
        return False, "timeout: xray -test"
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def start(x, ob, wait=6.0):
    port = free_port()
    d, p = write_cfg(make_config(ob, port))
    lf = open(os.path.join(d, "xray.log"), "wb")
    try:
        proc = subprocess.Popen([x, "run", "-c", p], stdout=lf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    except Exception:
        lf.close()
        shutil.rmtree(d, ignore_errors=True)
        raise
    end = time.time() + wait
    while time.time() < end:
        if proc.poll() is not None:
            break
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                pass
        except OSError:
            time.sleep(0.1)
            continue
        # порт открыт — убеждаемся, что это наш процесс, а не чужой слушатель на том же порту
        if proc.poll() is None:
            return proc, port, d, lf
        break
    # не поднялся за wait секунд, но процесс мог остаться жить — раньше он утекал
    stop_proc(proc)
    return None, None, d, lf


def proxies(port):
    return {"http": "socks5h://127.0.0.1:%d" % port, "https": "socks5h://127.0.0.1:%d" % port}