import argparse, os, subprocess, sys, time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kuertov import pipeline, net, xray, storage, whitelist, cdn, dns, links, checker, geo, report


def git_commit_and_push(repo_path, branch="main", files=None):
    """Коммит и push в локальный git-репозиторий."""
    if not os.path.isdir(repo_path):
        print("[!] git-репозиторий не найден: %s" % repo_path)
        return False
    if not os.path.isdir(os.path.join(repo_path, ".git")):
        print("[!] %s не является git-репозиторием" % repo_path)
        return False
    
    original_dir = os.getcwd()
    try:
        os.chdir(repo_path)
        
        # Копируем файлы в репозиторий
        if files is None:
            files = [
                "whitelist.txt", "whitelist_b64.txt", "whitelist.json",
                "blacklist.txt", "blacklist_b64.txt", "blacklist.json"
            ]
        
        copied = []
        for f in files:
            if os.path.isfile(f):
                fname = os.path.basename(f)
                dst = os.path.join(repo_path, fname)
                with open(f, "r", encoding="utf-8") as src:
                    content = src.read()
                with open(dst, "w", encoding="utf-8", newline="\n") as out:
                    out.write(content)
                copied.append(fname)
        
        if not copied:
            print("[!] нечего коммитить")
            return False
        
        # Git add + commit + push
        subprocess.run(["git", "add"] + copied, check=True, capture_output=True)
        
        # Проверяем, есть ли изменения
        result = subprocess.run(["git", "diff", "--cached", "--quiet"], capture_output=True)
        if result.returncode == 0:
            print("[i] файлы не изменились, коммит не нужен")
            return True
        
        msg = "auto: update subscriptions %s" % datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        subprocess.run(["git", "commit", "-m", msg], check=True, capture_output=True)
        print("[+] коммит создан: %s" % msg)
        
        # Push
        try:
            subprocess.run(["git", "push", "origin", branch], check=True, capture_output=True, timeout=30)
            print("[+] отправлено в git: %s" % ", ".join(copied))
            return True
        except subprocess.TimeoutExpired:
            print("[!] git push таймаут")
            return False
        except subprocess.CalledProcessError as e:
            print("[!] ошибка git push: %s" % e.stderr.decode("utf-8", errors="replace")[:200])
            return False
            
    except subprocess.CalledProcessError as e:
        print("[!] ошибка git: %s" % e.stderr.decode("utf-8", errors="replace")[:200])
        return False
    finally:
        os.chdir(original_dir)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--git-repo", required=True, help="путь к локальному git-репозиторию")
    parser.add_argument("--git-branch", default="main")
    parser.add_argument("--xray", default=r"D:\kuertov-backup\xray-bin\xray.exe")
    parser.add_argument("--sources", default="sources.txt")
    parser.add_argument("--cache", default="dead_cache.db")
    parser.add_argument("--wl-file", default="ru_whitelist.txt")
    parser.add_argument("--workers", type=int, default=64)
    parser.add_argument("--timeout", type=float, default=8.0)
    args = parser.parse_args()
    
    print("[i] запуск парсера для GitHub (без отправки на МосХаб)")
    
    # Запускаем pipeline с теми же параметрами, что и основной
    a = argparse.Namespace(
        xray=args.xray,
        sources=args.sources,
        cache=args.cache,
        wl_file=args.wl_file,
        workers=args.workers,
        timeout=args.timeout,
        tcp_timeout=2.0,
        confirm=2,
        tg_check="dc",
        no_cdn=False,
        dry_run=False,
        recheck_dead=False,
        src_workers=48,
        tg_sources="tg_sources.txt",
        tg_limit=20000,
        tg_days=7,
        insecure_sources=False,
        tg_proxy=None,
        max=0,
        recheck_delay=0,
        no_final_recheck=False,
        max_latency=0,
        no_whitelist=False,
        wl_ttl=24.0,  # ЧАСЫ (whitelist.load(ttl_hours=...)); было 3600 — получалось 3600 часов
        wl_match="subnet",
        min_uptime=0,
        min_checks=0,
        fresh_minutes=0,
        per_endpoint=0,
        top=0,
        no_rename=False,
        lte_name="BS",
        no_cache=False,
        dead_ttl=3.0,  # ДНИ (storage.DeadCache(ttl_days=...)); было 86400 — кеш мёртвых не чистился никогда
        dead_after=3,
        no_push=True,  # <-- ВАЖНО: не отправляем на МосХаб
        moshub_project=None,
        moshub_host=None,
        moshub_branch=None,
        moshub_token=None,
    )
    
    rc = pipeline.run(a)
    
    if rc == 0:
        print("[i] парсинг завершён, коммичу в git...")
        git_commit_and_push(args.git_repo, args.git_branch)
    else:
        print("[!] парсинг завершился с кодом %d, коммит пропущен" % rc)
    
    sys.exit(rc)


if __name__ == "__main__":
    main()