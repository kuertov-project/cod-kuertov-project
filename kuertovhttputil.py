"""Настроенный сетевой слой: сессии, пулы соединений, без лишних проверок окружения."""
import threading
import requests
from requests.adapters import HTTPAdapter

_POOL = 16


def new_session(pool=_POOL):
    s = requests.Session()
    s.trust_env = False  # не читать HTTP_PROXY/HTTPS_PROXY из окружения: быстрее и честнее
    a = HTTPAdapter(pool_connections=pool, pool_maxsize=pool, max_retries=0)
    s.mount("http://", a)
    s.mount("https://", a)
    return s


_local = threading.local()


def session():
    """Одна сессия на поток-воркер: держит живые соединения к повторяющимся хостам."""
    s = getattr(_local, "s", None)
    if s is None:
        s = new_session()
        _local.s = s
    return s