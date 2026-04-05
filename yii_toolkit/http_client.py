import http.client
import ssl
from urllib.parse import urlencode, urlparse

DEFAULT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
DEFAULT_TIMEOUT = 15


class HttpResponse:
    def __init__(self, status, headers, body, url):
        self.status = status
        self.headers = headers
        self.body = body
        self.url = url
        self.text = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else body


class HttpClient:
    def __init__(self, proxy=None, timeout=DEFAULT_TIMEOUT, verify_ssl=False, user_agent=DEFAULT_UA, cookies=None, headers=None):
        self.proxy = proxy
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.ua = user_agent
        self.cookies = cookies or {}
        self.extra_hdrs = headers or {}
        self.session_cookies = {}

    def _parse_url(self, url):
        p = urlparse(url)
        scheme = p.scheme or "http"
        host = p.netloc
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
        port = p.port or (443 if scheme == "https" else 80)
        return scheme, host.split(":")[0], port, path

    def _build_cookie_header(self):
        merged = {**self.session_cookies, **self.cookies}
        return "; ".join(f"{k}={v}" for k, v in merged.items()) if merged else None

    def _store_cookies(self, response_headers):
        for key, val in response_headers.items():
            if key.lower() == "set-cookie":
                parts = val.split(";")[0].strip()
                if "=" in parts:
                    k, v = parts.split("=", 1)
                    self.session_cookies[k.strip()] = v.strip()

    def request(self, method, url, data=None, headers=None, follow_redirects=True, max_redirects=5):
        scheme, host, port, path = self._parse_url(url)
        req_headers = {
            "Host": host if port in (80, 443) else f"{host}:{port}",
            "User-Agent": self.ua,
            "Accept": "*/*",
            "Connection": "close",
        }
        cookie_hdr = self._build_cookie_header()
        if cookie_hdr:
            req_headers["Cookie"] = cookie_hdr
        if headers:
            req_headers.update(headers)
        if self.extra_hdrs:
            req_headers.update(self.extra_hdrs)

        body_bytes = None
        if data:
            if isinstance(data, dict):
                body_bytes = urlencode(data).encode()
                req_headers["Content-Type"] = "application/x-www-form-urlencoded"
            elif isinstance(data, str):
                body_bytes = data.encode()
            elif isinstance(data, bytes):
                body_bytes = data
            req_headers["Content-Length"] = str(len(body_bytes))

        ctx = ssl.create_default_context()
        if not self.verify_ssl:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        try:
            if scheme == "https":
                conn = http.client.HTTPSConnection(host, port, timeout=self.timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=self.timeout)

            conn.request(method, path, body=body_bytes, headers=req_headers)
            resp = conn.getresponse()
            body = resp.read()
            resp_hdrs = dict(resp.getheaders())
            self._store_cookies(resp_hdrs)

            if follow_redirects and resp.status in (301, 302, 303, 307, 308) and max_redirects > 0:
                location = resp.getheader("Location")
                if location:
                    if not location.startswith("http"):
                        location = f"{scheme}://{host}:{port}{location}"
                    return self.request("GET", location, headers=headers, follow_redirects=True, max_redirects=max_redirects - 1)

            return HttpResponse(resp.status, resp_hdrs, body, url)
        except Exception:
            return None

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url, data=None, **kwargs):
        return self.request("POST", url, data=data, **kwargs)
