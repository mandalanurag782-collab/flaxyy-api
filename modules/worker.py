import threading
import time

from .otp_ap import APWorker
from .otp_pp import PPWorker
from .otp_ss import SSWorker


def _new_stats(mode):
    if mode == 'SS':
        return {'tried': 0, 'found': 0, 'fail': 0}
    return {'sent': 0, 'ok': 0, 'fail': 0}


class BlacklistJob:
    def __init__(self, gmail, threads_per_mode=7, use_tor=True, rate_limit=0.1):
        self.gmail = gmail
        self.threads_per_mode = threads_per_mode
        self.use_tor = use_tor
        self.rate_limit = rate_limit

        self.stop_event = threading.Event()
        self.started_at = time.time()
        self.hits = []

        self._lock = threading.Lock()
        self._stats = {
            'AP': _new_stats('AP'),
            'PP': _new_stats('PP'),
            'SS': _new_stats('SS'),
        }
        self._threads = []

    def _spawn_mode(self, mode, worker_cls):
        for i in range(self.threads_per_mode):
            w = worker_cls(
                email=self.gmail,
                tid=i,
                use_tor=self.use_tor,
                stop_event=self.stop_event,
                stats=self._stats[mode],
                lock=self._lock,
                hits=self.hits,
                rate_limit=self.rate_limit,
            )

            def _run(worker=w):
                while not self.stop_event.is_set():
                    try:
                        worker.run_once()
                    except Exception:
                        time.sleep(0.15)

            t = threading.Thread(target=_run, daemon=True, name=f'{mode}-{i}')
            t.start()
            self._threads.append(t)

    def start(self):
        self._spawn_mode('AP', APWorker)
        self._spawn_mode('PP', PPWorker)
        self._spawn_mode('SS', SSWorker)

    def stop(self):
        self.stop_event.set()

    def is_running(self):
        return not self.stop_event.is_set() and any(t.is_alive() for t in self._threads)

    def status(self):
        with self._lock:
            stats = {k: dict(v) for k, v in self._stats.items()}
            hits_count = len(self.hits)

        return {
            'gmail': self.gmail,
            'running': not self.stop_event.is_set(),
            'threads_per_mode': self.threads_per_mode,
            'threads_total': len(self._threads),
            'threads_alive': sum(1 for t in self._threads if t.is_alive()),
            'use_tor': self.use_tor,
            'started_at': self.started_at,
            'uptime': round(time.time() - self.started_at, 2),
            'modes': stats,
            'hits': hits_count,
            'total_sent': (
                stats['AP'].get('sent', 0)
                + stats['PP'].get('sent', 0)
                + stats['SS'].get('tried', 0)
            ),
        }


class BlacklistRegistry:
    def __init__(self):
        self._jobs = {}
        self._lock = threading.Lock()

    def add(self, job):
        with self._lock:
            self._jobs[job.gmail] = job

    def get(self, gmail):
        with self._lock:
            return self._jobs.get(gmail)

    def remove(self, gmail):
        with self._lock:
            return self._jobs.pop(gmail, None)

    def all(self):
        with self._lock:
            return list(self._jobs.values())

    def all_hits(self):
        result = []
        with self._lock:
            for j in self._jobs.values():
                result.extend(j.hits)
        return result
