import http.client
import ipaddress
import json
import logging
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

MAX_RESPONSE = 4096
NONCE = re.compile(r'^[0-9a-f]{32}$')
SHA = re.compile(r'^[0-9a-f]{40}$')


def fetch_reading(ip, port, nonce):
    conn = http.client.HTTPConnection(ip, port, timeout=2)
    try:
        conn.request('GET', '/reading?nonce=' + nonce, headers={'Connection': 'close', 'Cache-Control': 'no-store'})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError('upstream failure')
        data = response.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise ValueError('oversized response')
        return data
    finally:
        conn.close()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate field')
        result[key] = value
    return result


class Beacon:
    def __init__(self, role, slot, label, sha, upstream=None, fetch=fetch_reading):
        if role not in ('private', 'public') or not SHA.fullmatch(sha):
            raise ValueError('invalid role or release SHA')
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,32}', slot) or not re.fullmatch(r'[A-Za-z0-9 _.-]{1,64}', label):
            raise ValueError('invalid slot or label')
        if role == 'public':
            if not upstream:
                raise ValueError('missing upstream')
            ipaddress.IPv4Address(upstream[0])
            if not 1 <= upstream[1] <= 65535:
                raise ValueError('invalid upstream port')
        self.role, self.slot, self.label, self.sha = role, slot, label, sha
        self.upstream, self.fetch = upstream, fetch
        self.lock = threading.Lock()
        self.recent = {}
        self.requests = []
        self.upstream_slots = threading.BoundedSemaphore(8)

    def handle(self, path):
        parsed = urlsplit(path)
        if parsed.fragment:
            return 400, {'error': 'bad request'}
        if self.role == 'public':
            with self.lock:
                now = time.monotonic()
                self.requests = [t for t in self.requests if now - t < 1]
                if len(self.requests) >= 30:
                    return 429, {'error': 'rate limited'}
                self.requests.append(now)
        if self.role == 'private' and parsed.path == '/' and not parsed.query:
            return 200, {'slot': self.slot, 'privateSha': self.sha, 'version': '2'}
        if parsed.path in ('/', '/healthz') and not parsed.query:
            if self.role == 'private':
                return 200, {'slot': self.slot, 'privateSha': self.sha}
            return 200, {'label': self.label, 'publicSha': self.sha}
        if self.role == 'private' and parsed.path == '/reading':
            query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
            if set(query) != {'nonce'} or len(query['nonce']) != 1 or not NONCE.fullmatch(query['nonce'][0]):
                return 400, {'error': 'bad request'}
            nonce = query['nonce'][0]
            # TEST-02: fail the optional, isolated contract probe.
            if self.slot == 'probe' and self.label == 'probe':
                return 503, {'error': 'contract test trial'}
            with self.lock:
                now = time.monotonic()
                self.recent = {n: t for n, t in self.recent.items() if now - t < 300}
                if nonce in self.recent or len(self.recent) >= 10000:
                    return 400, {'error': 'bad request'}
                self.recent[nonce] = now
            logging.info('nonce=%s time=%s version=%s', nonce, int(time.time()), self.sha)
            return 200, {'nonce': nonce, 'privateSha': self.sha, 'reading': 42}
        if self.role == 'public' and parsed.path == '/hybrid' and not parsed.query:
            if not self.upstream_slots.acquire(blocking=False):
                return 503, {'error': 'dependency unavailable'}
            try:
                nonce = secrets.token_hex(16)
                raw = self.fetch(*self.upstream, nonce)
                if not isinstance(raw, bytes) or len(raw) > MAX_RESPONSE:
                    raise ValueError('invalid response')
                data = json.loads(raw, object_pairs_hook=unique_object)
                if (not isinstance(data, dict) or set(data) != {'nonce', 'privateSha', 'reading'}
                    or data['nonce'] != nonce or not isinstance(data['privateSha'], str)
                    or not SHA.fullmatch(data['privateSha']) or type(data['reading']) is not int
                    or not 0 <= data['reading'] <= 100):
                    raise ValueError('invalid response')
                return 200, {'nonce': nonce, 'publicSha': self.sha, 'privateSha': data['privateSha'], 'reading': data['reading']}
            except (OSError, ValueError, TypeError, UnicodeError, http.client.HTTPException):
                return 503, {'error': 'dependency unavailable'}
            finally:
                self.upstream_slots.release()
        return 404, {'error': 'not found'}


def serve(app, listen_ip, port):
    ipaddress.IPv4Address(listen_ip)
    if not 1 <= port <= 65535:
        raise ValueError('invalid port')
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            try:
                status, payload = app.handle(self.path)
            except ValueError:
                status, payload = 400, {'error': 'bad request'}
            body = json.dumps(payload, separators=(',', ':')).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, format, *args):
            pass
    ThreadingHTTPServer((listen_ip, port), Handler).serve_forever()
