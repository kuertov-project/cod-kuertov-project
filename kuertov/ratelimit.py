import threading, time


class Bucket:
    def __init__(self, rate=150.0, burst=60):
        self.rate = rate
        self.burst = burst
        self.tokens = float(burst)
        self.last = time.monotonic()
        self.lock = threading.Lock()

    def acquire(self, n=1):
        while True:
            with self.lock:
                now = time.monotonic()
                dt = now - self.last
                self.tokens = min(self.burst, self.tokens + dt * self.rate)
                self.last = now
                if self.tokens >= n:
                    self.tokens -= n
                    return
            time.sleep(1.0 / self.rate)


BUCKET = Bucket()


def wait(n=1):
    BUCKET.acquire(n)