Protecting WSGI applications from Bots
======================================

To prevent a web site from being overrun by bots, some sort of test
needs to be done to see if the request is legitimate or not.  Bots are
constantly being improved, so it helps if the prevention technology is
constangly being improved too.  Cloudflare Turnstile[^1] is one such
technology.

The TurnstileMiddleware class implements the Cloudflare Turnstile
challenge algorithm in WSGI[^2] middleware.  The middleware intercepts
HTTP GET requests and sends specially crafted HTML with JavaScript to
get a single use Cloudflare Turnstile token.  With that token, the web
page is reloaded, which preserves the browswer history, and invokes the
next middleware/application.


When should the Turnstile challenge be skipped?
-----------------------------------------------

By default, the TurnstileMiddleware skips the Turnstile challenge in the
following cases:

* If the user has authenticated with the web server
  - avoids rechecking users you know
* If the request is from a private (unrouted) network
  - not from the Internet, so any bot access is from your own bot
* If the request is directly fetching an image, audio, video, font, or JSON
  - Turnstile requires JavaScript to work.  So it can't be used if the
    HTTP request won't be interpreted as HTML.

An alternate `skip` function should be written if any of the above
assumptions are incorrect or insufficient.


How to Use
----------

It is recommended to install the Google Brotli[^5] compression support.
Brotli compression is widely supported and gives the smallest version
of the challenge code.  That is done automatically if you install using
`python3 -m pip install turnstile_wsgi[compression]`.

In the web server configuration, give the path to the WSGI Python file.
For example, for Apache:
```
WSGIScriptAlias WWW_PATH PATH/NAME.wsgi
```

And in `NAME.wsgi`, wrap the existing application:
```
import turnstile_wsgi

SITE_KEY = 'value from Cloudflare'
SECRET_KEY = 'value from Cloudflare'

application = turnstile_wsgi.TurnstileMiddleware(application, SITE_KEY, SECRET_KEY)
```

If the default skip function is inadequate or incorrect, an alternative
can be passed as an additional argument to TurnstileMiddleware.


Test Server
-----------

`python3 -m turnstile_wsgi HTML_DIR` starts a simple web server for
testing that serves the files in `HTML_DIR`.  Give the `--help` option
to see the full set of options and default values.

The site key (`--site`) can be set to your site key, or, symbolically, to one of
the test site keys: `visible_pass`, `visible_fail`, `invisible_pass`,
`invisible_fail`, or `visible_interactive`.

And the secret key (`--secret`) can be set to your secret key, or symbolically,
to one the test secret keys: `pass`, `fail`, or `spent`.

See Turnstile testing[^4] for a description of the test site keys and secret keys.


Future Improvements
-------------------

It would be nice to allow a single Turnstile challenge to authorize
multiple URL requests.  To do that, the server would need to issue a
time-limited (cryptographically signed) session cookie after a successful
challenge.  And then check that cookie on the subsequent requests.  If it
is valid, then skip the Turnstile challenge.  Otherwise, reissue the
challenge.


References
----------

[^1]: [Cloudflare Turnstile](https://www.cloudflare.com/products/turnstile/)
[^2]: [PEP 3333](https://peps.python.org/pep-3333/) – Python Web Server Gateway Interface
[^3]: [Turnstile Developer Documentation](https://developers.cloudflare.com/turnstile/)
[^4]: [Turnstile Testing](https://developers.cloudflare.com/turnstile/troubleshooting/testing/)
[^5]: [Google Brotli Compression](https://github.com/google/brotli)
