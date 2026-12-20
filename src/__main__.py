#!/bin/python3
"""WSGI Turnstile test server."""
from __future__ import annotations
import typing
import contextlib
import getopt
import mimetypes
import os
from pathlib import Path
import sys
import textwrap
from wsgiref.simple_server import make_server
from .skipfuncs import is_direct_fetch
from . import TurnstileMiddleware
if typing.TYPE_CHECKING:
    from collections.abc import Iterable
    if sys.version_info >= (3, 11):
        from wsgiref.types import WSGIEnvironment, StartResponse
    else:
        from .types import WSGIEnvironment, StartResponse

# testing site keys:
SITE_KEYS = {
    "visible_pass": "1x00000000000000000000AA",
    "visible_fail": "2x00000000000000000000AB",
    "invisible_pass": "1x00000000000000000000BB",
    "invisible_fail": "2x00000000000000000000BB",
    "visible_interactive": "3x00000000000000000000FF",
}

# testing secret keys:
SECRET_KEYS = {
    "pass": "1x0000000000000000000000000000000AA",
    "fail": "2x0000000000000000000000000000000AA",
    "spent": "3x0000000000000000000000000000000AA",
}

# default configuration:
DEFAULT_HOSTNAME = "localhost"
DEFAULT_PORT = 8000
DEFAULT_SITE_KEY = "visible_pass"
DEFAULT_SECRET_KEY = "pass"


class WSGIApp:
    """Serve existing files within HTML directory."""

    def __init__(self, html_dir: Path) -> None:
        """Create WSGI application."""
        self.html_dir = html_dir

    def __call__(self, environ: WSGIEnvironment, start_response: StartResponse) -> Iterable[bytes]:
        """Show file."""
        # protect against escaping html_dir by eliminating .. from within path
        path_info = Path(os.path.normpath(environ["PATH_INFO"]))
        path = self.html_dir / path_info.relative_to(path_info.anchor)
        if path.is_dir():
            path /= "index.html"
        # also check for escaping via a leading ..
        if path_info.parts[0] == ".." or not path.exists():
            start_response("404 Not found", [("Content-Type", "text/plain")])
            return []
        mime_type = mimetypes.guess_type(path.as_uri())[0]
        if not mime_type:
            mime_type = "application/octet-stream"
        start_response("200 OK", [("Content-Type", mime_type)])
        with path.open("rb") as data:
            return [data.read()]
        return [b""]


def usage(file: typing.TextIO = sys.stderr) -> None:
    """Show usage."""
    site_keys = " ".join(f"'{s}'" for s in SITE_KEYS)
    secret_keys = " ".join(f"'{s}'" for s in SECRET_KEYS)
    print(textwrap.dedent(f"""\
       usage: {sys.argv[0]} [-?|--help] [-h|--host hostname] [-p|--port port] [-s|--site site_key] [-S|--secret secret_key] html_dir

       Run web server on localhost with Cloudflare Turnstile WSGI middleware.
       Provide ability to use Turnstile test keys.

       site_key must be a {TurnstileMiddleware.SITE_KEY_LENGTH} byte string or one of: {site_keys}
       secret_key must be a {TurnstileMiddleware.SECRET_KEY_LENGTH} byte string or one of: {secret_keys}
       default hostname: '{DEFAULT_HOSTNAME}'
       default port: {DEFAULT_PORT}
       default site_key: '{DEFAULT_SITE_KEY}'
       default secret_key: '{DEFAULT_SECRET_KEY}'
       """), file=file)


class Options:
    """Hold command line option values."""

    def __init__(self) -> None:
        """Set default option values."""
        self.hostname = DEFAULT_HOSTNAME
        self.port = DEFAULT_PORT
        self.site_key = DEFAULT_SITE_KEY
        self.secret_key = DEFAULT_SECRET_KEY
        self.html_dir = Path()


def get_options(argv: list[str]) -> Options:
    """Get option values from argv."""
    options = Options()

    # parse arguments
    try:
        opts, args = getopt.getopt(argv[1:], "?h:p:s:S:", ["help", "host=", "port=", "site=", "secret="])
    except getopt.GetoptError as err:
        print(f"error: {err}", file=sys.stderr)
        usage()
        raise SystemExit(2) from None
    for opt, arg in opts:
        if opt in ["-?", "--help"]:
            usage(sys.stdout)
            raise SystemExit(0)
        if opt in ["-h", "--host"]:
            options.hostname = arg
        elif opt in ["-p", "--port"]:
            options.port = int(arg)
        elif opt in ["-s", "--site"]:
            options.site_key = arg
        elif opt in ["-S", "--secret"]:
            options.secret_key = arg
    if len(args) != 1:
        print("error: expected single HTML directory", file=sys.stderr)
        usage()
        raise SystemExit(2)
    options.html_dir = Path(args[0])

    # show and validate options
    print(f"Site key: {options.site_key}")
    options.site_key = SITE_KEYS.get(options.site_key, options.site_key)
    if len(options.site_key) != TurnstileMiddleware.SITE_KEY_LENGTH:
        print("error: invalid site key length", file=sys.stderr)
        raise SystemExit(3)
    print(f"Secret key: {options.secret_key}")
    options.secret_key = SECRET_KEYS.get(options.secret_key, options.secret_key)
    if len(options.secret_key) != TurnstileMiddleware.SECRET_KEY_LENGTH:
        print("error: invalid secret key length", file=sys.stderr)
        raise SystemExit(3)
    print(f"Serving files from {options.html_dir}")
    options.html_dir = options.html_dir.absolute()
    if not options.html_dir.exists():
        print("error: HTML directory does not exist", file=sys.stderr)
        raise SystemExit(3)

    return options


def main() -> None:
    """Run simple test server."""
    options = get_options(sys.argv)

    # wrap WSGI application with Turnstile
    app = TurnstileMiddleware(
        WSGIApp(options.html_dir),
        options.site_key.encode(),
        options.secret_key.encode(),
        skip=is_direct_fetch,
    )

    # create test web server
    server = make_server(options.hostname, options.port, app)
    print(f"Serving HTTP on {options.hostname} port {options.port}...")

    # Respond to requests until interupted
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()


if __name__ == "__main__":
    main()
