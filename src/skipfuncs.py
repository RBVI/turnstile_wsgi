"""Skip function building blocks.

Several functions are provided that can be used to help decide when to
skip the Cloudflare Turnstile challenge.  If your WSGI application has
different needs, then you'll need to give an alternate skip function to
the TurnstileMiddleware class.
"""
import ipaddress
import mimetypes
import sys
if sys.version_info >= (3, 11):
    from wsgiref.types import WSGIEnvironment
else:
    from .types import WSGIEnvironment

###############################################################################


SAFE_NETWORKS: set = {
    # localhost
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv6Network("::1/128"),
    # internal/private networks.  RFC 1918, RFC 4193
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv6Network("fc00::/7"),
}
"""Networks to skip Turnstile check on."""


def is_safe_network(environ: WSGIEnvironment) -> bool:
    """Return if request is from a safe network.

    Checks if IP address is in :py:data:`SAFE_NETWORKS`.
    By default, private networks, and localhost are safe.
    """
    remote_addr = environ.get("REMOTE_ADDR", "127.0.0.1")
    client_ip = ipaddress.ip_address(remote_addr)
    return any(client_ip in network for network in SAFE_NETWORKS)

###############################################################################


def is_user_authenticated(environ: WSGIEnvironment) -> bool:
    """Return if connection is authenticated by web server."""
    return bool(environ.get("REMOTE_USER"))

###############################################################################


def is_trac_authenticated(environ: WSGIEnvironment) -> bool:
    """Return if user is logged into Trac."""
    from http.cookies import SimpleCookie
    cookie = SimpleCookie(environ.get("HTTP_COOKIE", ""))
    return "trac_auth" in cookie


###############################################################################


DIRECT_FETCH = {
    "audio",
    "font",
    "image",
    "video",
}
"""Mime type (not including subtype) to skip Turnstile check on."""


def is_direct_fetch(environ: WSGIEnvironment) -> bool:
    """Check if directly fetching into an image/audio/video.

    Turnstile will fail to work if the response won't be interpreted as
    HTML (i.e., no JavaScript support).  Since the mime types of the URL
    are guessed, most of possible Sec-Fetch-Dest values are not supported.
    So an alternative might need to be implemented for your setup.
    """
    sec_fetch_dest = environ.get("HTTP_SEC_FETCH_DEST", "").lower()
    if sec_fetch_dest in DIRECT_FETCH:
        path_info = environ["PATH_INFO"]
        mime_type = mimetypes.guess_type("file://" + path_info)[0]
        if mime_type:
            mtype, subtype = mime_type.split("/")
            if sec_fetch_dest == mtype:
                # URL's mimetype matches what was requested
                return True
            if sec_fetch_dest == "json" and subtype == "json":
                return True
    return False
