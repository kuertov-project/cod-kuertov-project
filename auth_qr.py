import json, os, sys, time
from telethon.sync import TelegramClient
import qrcode

cfg = json.load(open("tg_config.json", encoding="utf-8"))
c = TelegramClient("kuertov", int(cfg["api_id"]), cfg["api_hash"],
                   proxy=None, connection_retries=1, timeout=20)
try:
    c.connect()
except Exception as e:
    print("[!] не подключился к Telegram API (%s)." % type(e).__name__)
    print("    Включи VPN на ПК (TUN-режим) и повтори.")
    sys.exit(1)

if c.is_user_authorized():
    print("[+] сессия уже авторизована, ничего делать не нужно")
    sys.exit(0)


def show_qr(url):
    print()
    img = qrcode.QRCode()
    img.add_data(url)
    img.print_ascii(invert=True)
    try:
        img.make_image().save("qr_login.png")
        os.startfile("qr_login.png")
    except Exception:
        pass
    print("СКАНИРУЙ: Telegram -> Настройки -> Устройства -> Подключить устройство")
    print()


qr = c.qr_login()
show_qr(qr.url)

ok = False
for attempt in range(3):
    deadline = time.time() + 50
    while time.time() < deadline:
        try:
            if c.is_user_authorized():
                ok = True
                break
        except Exception:
            pass
        time.sleep(1)
    if ok:
        break
    print("[!] QR устарел, генерирую новый...")
    qr = c.qr_login()
    show_qr(qr.url)

if not ok:
    print("[!] не удалось войти за 3 попытки. Проверь VPN и повтори.")
    sys.exit(1)

print("[+] вошёл, сессия сохранена в kuertov.session")
print("[i] теперь ВЫКЛЮЧИ VPN и запускай: python cli.py run")