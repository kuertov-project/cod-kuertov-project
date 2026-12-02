"""Публикация подписки. Только МосХаб."""
from kuertov.config import log
from kuertov import moshub


def push(files, message, project=None, host=None, branch=None, token=None, prefix=""):
    ok, info = moshub.push(files, message, project=project, host=host,
                           branch=branch, tok=token, prefix=prefix)
    if ok:
        log("[+] МосХаб: %s" % info)
    else:
        log("[!] МосХаб: %s" % info)
    return ok