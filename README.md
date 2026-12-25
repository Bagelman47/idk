# idk

A small penetration-testing tool made for finding specific vulnerabilities in sites.

> **Only scan systems you own or have permission to test.** The checks send requests that will show up in the target's logs.

## Install

Needs Python 3.10 or newer. From this folder:

```
python -m pip install -e .
```

Keep the `-e`: it makes the `idk` command use the files in this folder, including the banner, `config.json` and your reports.

To run it without installing, use `python -m pip install -r requirements.txt`, then `python idk.py` in place of `idk`.

## Use

```
idk                              # open the menu
idk example.com                  # run Triage directly
idk http://localhost:8080 -t 5   # with a 5 second timeout
```

`https://` is assumed if you leave it out. In the menu, use the up/down arrows and Enter. Esc or `q` goes back or quits.

### Triage

- HTTP status, redirects and headers that identify the server
- Links, forms and JavaScript files on the homepage
- Public metadata: `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`
- Sensitive exposures: `.git`, `.env` and `.svn` files, `/.DS_Store`, `/phpinfo.php`, `/server-status`
- Missing security headers

A file is only reported as found if its content looks right, because many sites answer 200 for every path. The contents of exposed files are never printed.

### Routes

Available from the menu. Searches the homepage's external and inline scripts for:

- API paths, such as `/api/...` and `/webhook/...`, with their HTTP methods where the code makes them clear (`?` where it doesn't)
- Hardcoded tokens and webhook URLs

It doesn't call the routes or test the tokens. It uses regex on scripts referenced in the homepage's HTML, so it misses scripts that load later and paths built up in code.

### Endpoints

Available from the menu. Requests a short built-in list of common backend routes, such as `/admin`, `/login`, `/api`, `/docs`, `/openapi.json`, `/health` and `/debug`, several at a time (see `threads`). It reports which ones exist, redirect or deny access.

It also requests a made-up path. Routes that get the same answer as that path are grouped as `[?]`, because the site probably answers that way for everything. To change the list, edit `ENDPOINTS` in `idk.py`.

### Cookies

Available from the menu. Checks every `Set-Cookie` header sent by the page you enter and by any redirects on the way to it. It flags:

- Missing `HttpOnly`: scripts can read the cookie, so XSS can steal it
- Missing `Secure`: the cookie can be sent over plain HTTP
- Missing, invalid or weak `SameSite`, including `None` without `Secure`: possible CSRF

It also decodes JWT, Base64 and JSON values to show what the site stores in them. Signatures aren't checked, and encrypted values can't be read. Session cookies are often set on the login page, so try that URL too. Decoded values are printed in full and included in saved reports.

### Methods

Available from the menu. Checks the URL you enter in two ways:

- **Allowed methods:** sends an `OPTIONS` request and lists what the server says it accepts. `TRACE` is flagged, and methods that can change data, such as `PUT` and `DELETE`, are marked for checking. This is only what the server claims, and those methods are never sent.
- **CORS:** sends requests with `Origin: https://evil.example` and flags the site if it reflects that origin, especially with `Access-Control-Allow-Credentials: true`.

CORS is often set up only on API routes, so try those URLs too, such as ones found by Routes or Endpoints.

### Ports

Available from the menu. Scans TCP ports 1 to 1024 on the URL's host, plus common development, database and admin ports such as 3000, 5000, 8000 and 8080. For each open port it shows the raw banner. If a service doesn't send one, it's sent an HTTP `HEAD` request, over TLS on ports such as 443.

It uses 100 threads and waits up to 1.5 seconds per connection, whatever `threads` is set to. That's easy to notice and may trigger alarms or blocking. If the site is behind a CDN such as Cloudflare, you're scanning the CDN's server, so make sure your permission covers it. To change the list, edit `PORTS` in `idk.py`.

### TLS

Available from the menu. Connects to the URL's host, on port 443 unless you give another, and reports:

- The certificate's subject and issuer, how many days it has left, and whether your computer trusts it for that host
- Which TLS versions the server accepts, flagging the outdated 1.0 and 1.1
- Every subject alternative name, which often reveals other subdomains

Names in a certificate aren't automatically covered by your permission to test, and may be on different servers. The certificate is always checked here, even if `verify_tls` is off.

### Custom modules

Each `.py` file in the `modules` folder becomes a menu option. To make one:

1. Copy `modules/_template.py` to a new name without the leading underscore, such as `modules/directory_listing.py`.
2. Set `NAME` to the menu label and put your check in `run(target, client, config)`.
3. Restart `idk` and choose your module from the menu.

For example, this module looks for folders that list their files publicly:

```python
from urllib.parse import urljoin

from idk import origin, probe, say, section

NAME = "Directory listing"
FOLDERS = ["/uploads/", "/backup/", "/files/", "/images/"]


def run(target, client, config):
    section("Directory listing")
    for folder in FOLDERS:
        status, body = probe(client, urljoin(origin(target), folder))
        if status == 200 and "<title>Index of /" in body:
            say("!", f"{folder} - lists its files")
        else:
            say("-", f"{folder} - no listing ({status})")
```

`run` is given:

| Argument | What it is |
|---|---|
| `target` | The URL that was entered, as an `httpx.URL`. Use `target.host` for just the host |
| `client` | An `httpx.Client` that already uses your timeout, redirect, TLS and User-Agent settings |
| `config` | A dict of the [settings](#settings), such as `config["threads"]` |

You can import these helpers from `idk`:

| Helper | What it does |
|---|---|
| `section(title)` | Prints a heading |
| `say(mark, text)` | Prints a result line with one of the [markers](#markers), and strips terminal control characters from site content |
| `origin(url)` | Returns the site's root, such as `https://example.com/` |
| `probe(client, url)` | Sends a GET without following redirects. Returns the status and, for a 200, up to the first 8 KB as text |
| `run_parallel(func, items, threads)` | Calls `func` on each item using several threads, and yields the results in order |

Good to know:

- **Reports:** anything your module prints is saved if `save_reports` is on, under the module's file name. `run` doesn't need to return anything.
- **Errors:** a failed request ends the module with a message, and no report is saved. To carry on after one, catch `httpx.HTTPError` yourself. Other errors print a traceback and return you to the menu.
- **Not in the menu?** Look for a `Skipped modules/...` message when `idk` starts. Usual causes are a syntax error, a missing `run` function or a `NAME` that's already used. Files starting with `_` are always ignored.
- **Other packages:** modules can import anything installed in the same Python environment as `idk`.

Modules are ordinary Python code that runs as soon as the menu opens, so only add ones you trust.

### Markers

| Marker | Meaning |
|---|---|
| `[+]` | Found or present |
| `[i]` | Found, and meant to be public |
| `[!]` | Needs attention: exposed file, token, missing header or a redirect warning |
| `[?]` | Uncertain, check by hand |
| `[*]` | Information, including access denied (401 or 403) |
| `[-]` | Not found or skipped |

## Settings

Change these in the Settings menu, which saves to `config.json`, or edit that file yourself. Command-line options apply to a single run.

| `config.json` | Default | Option | What it does |
|---|---|---|---|
| `timeout` | `10` | `-t`, `--timeout` | Seconds to wait for a response |
| `threads` | `5` | `--threads` | Requests to run at once, 1 to 50 |
| `follow_redirects` | `true` | `--[no-]follow-redirects` | Follow HTTP redirects |
| `verify_tls` | `true` | `-k`, `--[no-]insecure` | Check TLS certificates (`-k` turns this off) |
| `trust_local_ca` | `true` | `--[no-]trust-local-ca` | Trust the CAs installed on this computer |
| `user_agent` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) idk-tui/1.0.0` | `--user-agent` | User-Agent header to send |
| `save_reports` | `false` | `--[no-]save-reports` | Save each finished scan to a text file |
| `reports_dir` | `reports` | `--reports-dir` | Folder for reports, next to `idk.py` |

Changing the reports directory in the Settings menu also renames the existing folder, unless it holds other files or the new name is taken.

**Routes prints tokens in full, and saved reports include them.** Take care when sharing reports or committing that folder.
