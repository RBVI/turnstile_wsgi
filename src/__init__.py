"""Turnstile WSGI Middleware.

TurnstileMiddleware implements the Cloudflare Turnstile algorithm as
WSGI middleware.  The middleware intercepts GET requests and sends
specially crafted HTML back to get a Cloudflare Turnstile token.
Sucessfully getting that token causes a reload (a GET request) of same
URL with the token given via a cookie.  The middleware sees that GET,
and if token verifies, falls through to the next middleware/application.

By default, Turnstile challenges are skipped for requests with
authenticated users, from private networks, and for direct image, audio,
video, font, and json requests.
"""
from __future__ import annotations
import typing
from http.cookies import SimpleCookie
import re
import sys
import urllib.parse
import uuid
import requests
from . import skipfuncs
if typing.TYPE_CHECKING:
    from collections.abc import Iterable, Callable
    if sys.version_info >= (3, 11):
        from wsgiref.types import WSGIApplication, WSGIEnvironment, StartResponse
    else:
        from .types import WSGIApplication, WSGIEnvironment, StartResponse

#
# Detect optional compression packages that can be used for HTTP encoding.
#
try:
    import brotli
    HAS_BROTLI = True
except ImportError:
    HAS_BROTLI = False
try:
    import gzip
    HAS_GZIP = True
except ImportError:
    HAS_GZIP = False
try:
    import zlib
    HAS_ZLIB = True
except ImportError:
    HAS_ZLIB = False
if sys.version_info >= (3, 14):
    from compression import zstd
    HAS_ZSTD = True
else:
    try:
        import zstandard as zstd
        HAS_ZSTD = True
    except ImportError:
        HAS_ZSTD = False

###############################################################################


COOKIE_NAME: str = "ts_snafu"
"""Cookie used to store Turnstile token."""

#
# The HTML used to do the Turnstile challenge
#
CHALLENGE: bytes = b"""\
<html lang="en">
<head>
  <meta charset="UTF-8">
  <script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit" defer></script>
</head>
<body>
  <noscript>Enable JavaScript to see content</noscript>
  <div id="w"></div>
  <script>
    onload = function() {
      c = console;
      turnstile.render(w, {
        sitekey: "SITE_KEY",
        callback: function(t) {
          document.cookie = `COOKIE_NAME=${encodeURIComponent(t)}; max-age=1; path=/; samesite=strict`;
          location.reload()
        },
        "error-callback": function(e) {
          c.log("Error:", e)
        },
        "expired-callback": function() {
          c.log("Token expired")
        },
        "timeout-callback": function() {
          c.log("Timed out")
        },
        "unsupported-callback": function() {
          c.log("Unsupported browswer")
        }
      })
    }
  </script>
</body>
</html>
"""

###############################################################################


def default_skip(environ: WSGIEnvironment) -> bool:
    """Provide default skip function.

    Skip Turnstile challenge on (a) authenticated connections,
    (b) direct fetching of audio, video, images, fonts, and JSON,
    (c) on safe networks.
    """
    return (
        skipfuncs.is_user_authenticated(environ)
        or skipfuncs.is_direct_fetch(environ)
        or skipfuncs.is_safe_network(environ)
    )


class VerificationError(Exception):
    """Turnstile verification error."""


class TurnstileMiddleware:
    """Turnstile WSGI Middleware.

    Arguments are the Turnstile site key, secret key, and an optional
    a pass through function that is used to decide when the Turnstile
    challenge should be skipped.
    """

    TIMEOUT = 10            # how many seconds to wait for Cloudflare to respond
    MAX_RETRIES = 3         # how many times to retry validation request
    SITE_KEY_LENGTH = 24    # Length of Turnstile site key
    SECRET_KEY_LENGTH = 35  # Length of Turnstile secret key

    def __init__(self, app: WSGIApplication, site_key: bytes, secret_key: bytes, skip: Callable[[WSGIEnvironment], bool] = default_skip) -> None:
        """Create middleware."""
        if len(site_key) != self.SITE_KEY_LENGTH:
            msg = "site_key is wrong length"
            raise ValueError(msg)
        if len(secret_key) != self.SECRET_KEY_LENGTH:
            msg = "secret_key is wrong length"
            raise ValueError(msg)
        self.app = app
        self.site_key = site_key
        self.secret_key = secret_key
        self.skip = skip
        # minify challenge
        trailing_space = re.compile(rb"([>){},:;=]) ")
        chall = CHALLENGE.replace(b"COOKIE_NAME", COOKIE_NAME.encode()).replace(b"SITE_KEY", site_key).replace(b" =", b"=")
        self.challenge = trailing_space.sub(lambda t: t.group(1), b" ".join(chall.split()))
        # compress challenge once for each supported compression type
        self.compressed_challenge = {}
        self.compression_order = []
        if HAS_GZIP:
            self.compression_order.append("gzip")
            self.compressed_challenge["gzip"] = gzip.compress(self.challenge, compresslevel=9)
        if HAS_ZLIB:
            self.compression_order.append("deflate")
            if sys.version_info >= (3, 11):
                self.compressed_challenge["deflate"] = zlib.compress(
                    self.challenge, level=zlib.Z_BEST_COMPRESSION, wbits=-zlib.MAX_WBITS)
            else:
                compressor = zlib.compressobj(zlib.Z_BEST_COMPRESSION, wbits=-zlib.MAX_WBITS)
                data = compressor.compress(self.challenge)
                data += compressor.flush()
                self.compressed_challenge["deflate"] = data
        if HAS_BROTLI:
            self.compression_order.append("br")
            self.compressed_challenge["br"] = brotli.compress(self.challenge)
        if HAS_ZSTD:
            self.compression_order.append("zstd")
            self.compressed_challenge["zstd"] = zstd.compress(self.challenge)
        # order compressed challenges so smallest is last, aka, best
        self.compression_order.sort(key=lambda x: -len(self.compressed_challenge[x]))

    def __call__(self, environ: WSGIEnvironment, start_response: StartResponse) -> Iterable[bytes]:
        """Implement Turnstile protocol."""
        if self.skip is not None and self.skip(environ):
            return self.app(environ, start_response)
        method = environ["REQUEST_METHOD"]
        if method != "GET":
            # not my problem...
            return self.app(environ, start_response)
        compressed = ""
        cookies = SimpleCookie()
        cookies.load(environ.get("HTTP_COOKIE", ""))
        if COOKIE_NAME not in cookies:
            # issue challenge
            status = "200 OK"
            content_type = "text/html; charset=utf-8"
            compressed = self.get_content_encoding(environ)
            if compressed:
                response_body = [self.compressed_challenge[compressed]]
            else:
                response_body = [self.challenge]
        else:
            try:
                self.verify_token(environ, cookies[COOKIE_NAME].value)
                return self.app(environ, start_response)
            except VerificationError as err:
                response_body = [
                    b"Verification failed: ",
                    str(err).replace("-", " ").encode(errors="replace"),
                ]
            status = "400 Bad Request"
            content_type = "text/plain"

        headers = [
            ("Content-Type", content_type),
            ("Content-Length", str(sum(len(r) for r in response_body))),
        ]
        if compressed:
            headers.append(("Content-Encoding", compressed))
        start_response(status, headers)
        return response_body

    def verify_token(self, environ: WSGIEnvironment, token: str) -> None:
        """Verify Cloudflare Turnstile token."""
        token = urllib.parse.unquote(token)
        user_ip = environ.get("REMOTE_ADDR")

        # Validate against Cloudflare
        info: dict = {}  # needed for mypy
        count = 0
        idempotency_key = str(uuid.uuid4())
        while count < self.MAX_RETRIES:
            try:
                response = requests.post(
                    "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                    data={
                        "secret": self.secret_key,
                        "response": token,
                        "remoteip": user_ip,
                        "idempotency_key": idempotency_key,
                    },
                    timeout=self.TIMEOUT,
                )
                response.raise_for_status()
            except requests.exceptions.ConnectTimeout:
                info = {
                    "success": False,
                    "error-codes": ["Unable to connect to Cloudflare Turnstile"],
                }
            except requests.exceptions.ReadTimeout:
                info = {
                    "success": False,
                    "error-codes": ["Response from Cloudflare timed out"],
                }
            except requests.exceptions.RequestException as err:
                info = {
                    "success": False,
                    "error-codes": [str(err)],
                }
            else:
                info = response.json()
                if info.get("success", False):
                    return
                break
            count += 1
        error_codes = info.get("error-codes")
        if not error_codes:
            error_codes = ["unknown error"]
        msg = " ".join(e for e in error_codes)
        raise VerificationError(msg)

    def get_content_encoding(self, environ: WSGIEnvironment) -> str:
        """Find preferred compression encoding for challenge response.

        Parse Accept-Encoding header with q weights.  Find compression encodings that
        are supported and return the one with the smallest compressed size.
        """
        # For example: "Accept-Encoding: zstd;q=1.0, br;q=0.9, gzip;q=0.8"
        # Implicity ignore "identity;q=0" by falling back to no compression
        accept_encoding = environ.get("HTTP_ACCEPT_ENCODING", "")
        if not accept_encoding:
            return ""
        encodings = [[x.strip() for x in encoding.split(";", 1)] for encoding in accept_encoding.split(",")]
        ordered = []
        for e_w in encodings:
            if len(e_w) == 1 or not e_w[1].startswith("q="):
                weight = 1.0
            else:
                try:
                    weight = float(e_w[1].split("=", 1)[1])
                except ValueError:
                    weight = 1.0
            if weight <= 0:
                continue
            try:
                c_index = self.compression_order.index(e_w[0])
            except ValueError:
                continue
            # ignore q weight and weight by compressed size
            size = len(self.compressed_challenge[e_w[0]])
            ordered.append((size, c_index))
        if not ordered:
            return ""
        ordered.sort()
        return self.compression_order[ordered[0][1]]
