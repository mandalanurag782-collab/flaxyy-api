import socket
import subprocess
import threading
import time
import warnings

import requests

warnings.filterwarnings('ignore')

TOR_PROXY = 'socks5h://127.0.0.1:9050'
TOR_CTRL_PORT = 9051


class TorController:
    def __init__(self):
        self._lock = threading.Lock()
        self._proc = None
        self._ready = False

    def start_tor(self, wait=4):
        with self._lock:
            if self._proc and self._proc.poll() is None:
                return self._ready

            try:
                self._proc = subprocess.Popen(
                    ['tor', '-f', '/etc/tor/torrc'],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                time.sleep(wait)
                self._ready = self._check()
                return self._ready
            except Exception:
                self._ready = False
                return False

    def _check(self, timeout=6):
        try:
            s = requests.Session()
            s.proxies = {'http': TOR_PROXY, 'https': TOR_PROXY}
            s.verify = False
            r = s.get('https://check.torproject.org/', timeout=timeout)
            s.close()
            return r.status_code == 200
        except Exception:
            return False

    def rotate_ip(self):
        # 1) controller
        try:
            from stem import Signal
            from stem.control import Controller

            with Controller.from_port(port=TOR_CTRL_PORT) as c:
                c.authenticate()
                c.signal(Signal.NEWNYM)
            time.sleep(1)
            return True
        except Exception:
            pass

        # 2) raw socket
        try:
            s = socket.socket()
            s.settimeout(4)
            s.connect(('127.0.0.1', TOR_CTRL_PORT))
            s.send(b'AUTHENTICATE ""\r\n')
            s.send(b'SIGNAL NEWNYM\r\n')
            s.send(b'QUIT\r\n')
            s.close()
            time.sleep(1)
            return True
        except Exception:
            pass

        # 3) HUP signal (Termux-friendly)
        try:
            subprocess.run(['pkill', '-HUP', 'tor'], capture_output=True)
            time.sleep(1)
            return True
        except Exception:
            return False

    def is_running(self):
        return self._proc is not None and self._proc.poll() is None

    def proxy_dict(self):
        return {'http': TOR_PROXY, 'https': TOR_PROXY}

    def stop_tor(self):
        with self._lock:
            if self._proc and self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=5)
                except Exception:
                    self._proc.kill()
            self._proc = None
            self._ready = False


tor_ctl = TorController()
