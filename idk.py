"""idk - a small web recon tool. Only scan systems you have permission to test."""

import argparse
import contextlib
import importlib.util
import io
import json
import math
import os
import re
import secrets
import shutil
import ssl
import sys
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

import httpx
import truststore
from bs4 import BeautifulSoup

try:
    import msvcrt  # Windows
except ImportError:
    msvcrt = None
    import termios
    import tty

BANNER_FILE = Path(__file__).parent / "ascii.txt"
CONFIG_FILE = Path(__file__).parent / "config.json"
DEFAULT_CONFIG = {
    "timeout": 10.0,
    "threads": 5,
    "follow_redirects": True,
    "verify_tls": True,
    "trust_local_ca": True,
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) idk-tui/1.0.0",
    "save_reports": False,
    "reports_dir": "reports",
}
MAX_THREADS = 50
MODULES_DIR = Path(__file__).parent / "modules"
REPORTS_ROOT = Path(__file__).parent
REPORT_FILE = re.compile(r"idk-.+-\d{8}-\d{6}(?:-\d+)?\.txt")
TAGLINE = "idk whats running here yet how about we find out"
MAX_PROBE_BYTES = 8192
MAX_SCRIPT_BYTES = 5 * 1024 * 1024
MAX_ENDPOINT_BYTES = 64 * 1024

SERVER_HEADERS = [
    "Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
    "X-Generator", "Via",
]

# path -> regex the body must match. Many sites answer 200 for every path, so
# the status code alone doesn't prove that a file is exposed.
ENV_PATTERN = r"(?m)^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*="
# Meant to be public, so finding them is informational.
PUBLIC_METADATA = {
    "/robots.txt": r"(?im)^\s*(?:user-agent|disallow|allow|sitemap)\s*:",
    "/sitemap.xml": r"(?i)<(?:\w+:)?(?:urlset|sitemapindex)\b",
    "/.well-known/security.txt": r"(?im)^\s*contact\s*:",
}
# Should never be reachable from outside.
SENSITIVE_FILES = {
    "/.git/HEAD": r"\A(?:ref: refs/|[0-9a-f]{40}\s*\Z)",
    "/.git/config": r"(?m)^\s*\[core\]",
    "/.env": ENV_PATTERN,
    "/env": ENV_PATTERN,
    "/.env.local": ENV_PATTERN,
    "/.env.production": ENV_PATTERN,
    "/.svn/entries": r"\A\d+\s",
    "/.DS_Store": r"\A\x00\x00\x00\x01Bud1",
    "/phpinfo.php": r"(?i)<title>[^<]*phpinfo\(\)",
    "/server-status": r"(?i)Apache Server Status",
}

# Common backend routes for Endpoints. They are requested with GET, so leave out
# anything that a GET could change, such as /logout.
ENDPOINTS = [
    # Sign-in and administration
    "/admin", "/administrator", "/login", "/signin", "/register", "/dashboard",
    "/panel", "/wp-admin/", "/wp-login.php", "/phpmyadmin/",
    # APIs and their documentation
    "/api", "/api/v1", "/api/v2", "/graphql", "/graphiql", "/docs", "/redoc",
    "/api-docs", "/v3/api-docs", "/openapi.json", "/swagger", "/swagger.json",
    "/swagger-ui.html",
    # Monitoring
    "/health", "/healthz", "/status", "/metrics", "/version", "/info",
    "/actuator", "/actuator/health",
    # Development and internal tools
    "/debug", "/console", "/config", "/internal", "/dev", "/test", "/backup",
]

SECURITY_HEADERS = {
    "Strict-Transport-Security": "browsers may connect over plain HTTP",
    "Content-Security-Policy": "no restriction on script/content sources (XSS)",
    "X-Frame-Options": "page can be framed (clickjacking)",
    "X-Content-Type-Options": "browsers may MIME-sniff responses",
    "Referrer-Policy": "referrer handling is left to browser defaults",
    "Permissions-Policy": "browser features are not restricted",
}

# --- Patterns for Routes. Quantifiers that could rescan the same text are
# bounded, because minified bundles put megabytes on a single line.
VERB = r"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)"
URL_CHARS = r"[^\s\"'`<>\\]"
# A quoted path, absolute URL or `${base}/path` template.
QUOTED_URL = rf"[\"'`]((?:https?://|/|\$\{{[^}}\"'`]{{1,100}}\}}/){URL_CHARS}*)[\"'`]"

CLIENT_CALL = re.compile(rf"\.(get|post|put|patch|delete|head|options)\(\s*{QUOTED_URL}")
FETCH_CALL = re.compile(rf"\bfetch\(\s*{QUOTED_URL}")
XHR_OPEN = re.compile(rf"\.open\(\s*[\"'`]{VERB}[\"'`]\s*,\s*{QUOTED_URL}", re.I)
# axios({method: "post", url: "/x"}) and $.ajax({url: "/x", type: "POST"})
METHOD_THEN_URL = re.compile(
    rf"\b(?:method|type)[\"']?\s*:\s*[\"'`]{VERB}[\"'`][^{{}}]{{0,200}}?\burl[\"']?\s*:\s*{QUOTED_URL}",
    re.I)
URL_THEN_METHOD = re.compile(
    rf"\burl[\"']?\s*:\s*{QUOTED_URL}[^{{}}]{{0,200}}?\b(?:method|type)[\"']?\s*:\s*[\"'`]{VERB}[\"'`]",
    re.I)
METHOD_OPTION = re.compile(rf"\bmethod[\"']?\s*:\s*[\"'`]{VERB}[\"'`]", re.I)

# Any string that looks like an API route, even if no request call is visible.
ROUTE_STRING = re.compile(
    rf"""["'`](
        (?:https?://[^\s"'`<>\\/]+|\$\{{[^}}"'`]{{1,100}}\}})?
        (?:/[^\s"'`<>\\/?\#]+)*?
        /(?:api|webhooks?|hooks|graphql|gql|rest|t?rpc|v\d+|auth|oauth2?|admin|internal|private|debug|callback)
        (?=[/?\#"'`\\]){URL_CHARS}*
      | https?://api[.-]{URL_CHARS}+
      | (?:api|webhooks?)/{URL_CHARS}+
    )(?=\\?["'`])""",
    re.I | re.X)
STATIC_FILE = re.compile(
    r"\.(?:m?js|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|html?)(?:[?#]|$)", re.I)

WEBHOOK_URL = re.compile(
    rf"""https?://(?:
        hooks\.slack\.com/ | hooks\.zapier\.com/ | hook\.[\w.-]{{0,40}}make\.com/
      | (?:\w+\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/
      | api\.telegram\.org/bot
      | {URL_CHARS}{{0,200}}?(?:webhook|/hooks/)
    ){URL_CHARS}*""",
    re.I | re.X)

TOKEN_PATTERNS = {
    "AWS access key ID": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "Google API key": r"\bAIza[\w-]{35}",
    "GitHub token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{60,})",
    "GitLab token": r"\bglpat-[\w-]{20,}",
    "Slack token": r"\bxox[abeprs]-[A-Za-z0-9-]{10,}",
    "Stripe secret key": r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}",
    "Stripe publishable key (meant to be public)": r"\bpk_(?:live|test)_[A-Za-z0-9]{16,}",
    "OpenAI/Anthropic key": r"\bsk-(?:(?:ant|proj)-[\w-]{20,}|[A-Za-z0-9]{48}\b)",
    "SendGrid key": r"\bSG\.[\w-]{22}\.[\w-]{43}",
    "JWT": r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]+",
    "Bearer token": r"\bBearer\s+([\w.~+/-]{16,}=*)",
    "Private key": r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----",
}
# apiKey: "...", client_secret = "..." - a guess, so reported as [?].
NAMED_SECRET = re.compile(
    r"""((?:api[_-]?key|secret|token|passw(?:or)?d)[\w-]{0,30})["']?\s*[:=]\s*
        ["'`]((?=[^"'`]{0,200}\d)(?=[^"'`]{0,200}[a-z])[\w.~+/=!@\#$%^&*-]{12,200})["'`]""",
    re.I | re.X)


def clean(value):
    """Strip control characters so a target can't inject terminal escapes."""
    return "".join(c if c.isprintable() else "?" for c in str(value))


def say(mark, text):
    print(f"  [{mark}] {clean(text)}")


def section(title):
    print(f"\n== {title} ==")


def origin(url):
    return str(url.copy_with(raw_path=b"/", fragment=None))


def same_site(a, b):
    return a.host.removeprefix("www.") == b.host.removeprefix("www.")


def say_not_followed(response):
    say("!", f"Redirects to {response.headers['location']} - not followed "
             "(follow_redirects is off), so results are for the redirect response")


def report_http(response):
    section("HTTP status, redirects and server headers")
    for hop in response.history:
        say("*", f"{hop.status_code} {hop.url} -> {hop.headers.get('location', '?')}")
    if response.has_redirect_location:
        say_not_followed(response)
    elif not response.history:
        say("*", "No redirects")
    say("+", f"{response.status_code} {response.reason_phrase} {response.url}")

    found = [h for h in SERVER_HEADERS if h in response.headers]
    for name in found:
        say("+", f"{name}: {response.headers[name]}")
    if not found:
        say("*", "No server-identifying headers")


def scrape(html, page_url):
    """Return (links, forms, scripts) with URLs made absolute."""
    soup = BeautifulSoup(html, "html.parser")

    def absolute(value, base):
        try:
            return urljoin(base, value.strip())
        except ValueError:  # malformed URL in the page
            return value.strip()

    base_tag = soup.find("base", href=True)
    base = absolute(base_tag["href"], page_url) if base_tag else page_url

    links = {absolute(a["href"], base) for a in soup.select("a[href], area[href]")}
    scripts = {absolute(s["src"], base) for s in soup.select("script[src]")}
    scripts |= {
        absolute(tag["href"], base)
        for tag in soup.select(
            'link[rel~="modulepreload"][href], link[rel~="preload"][as="script"][href]'
        )
    }

    forms = []
    for form in soup.find_all("form"):
        action = form.get("action", "").strip()
        forms.append({
            "method": form.get("method", "get").upper(),
            # A form with no action submits to the page itself.
            "action": absolute(action, base) if action else page_url,
            "fields": [
                f"{f.get('name') or '(unnamed)'}:"
                f"{f.get('type', 'text') if f.name == 'input' else f.name}"
                for f in form.find_all(["input", "select", "textarea"])
            ],
        })
    return sorted(links), forms, sorted(scripts)


def report_scrape(response):
    links, forms, scripts = scrape(response.text, str(response.url))

    section(f"Links ({len(links)})")
    for link in links:
        say("+", link)

    section(f"Forms ({len(forms)})")
    for form in forms:
        say("+", f"{form['method']} {form['action']}")
        say(" ", f"fields: {', '.join(form['fields']) or 'none'}")

    section(f"JavaScript files ({len(scripts)})")
    for script in scripts:
        say("+", script)


def run_parallel(func, items, threads):
    """Yield func(item) for each item, in order, using several threads."""
    pool = ThreadPoolExecutor(threads)
    try:
        yield from pool.map(func, items)
    finally:
        pool.shutdown(cancel_futures=True)


def probe(client, url):
    """GET without following redirects; return (status, first bytes as text)."""
    with client.stream("GET", url, follow_redirects=False) as response:
        body = b""
        if response.status_code == 200:
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) >= MAX_PROBE_BYTES:
                    break
        text = body[:MAX_PROBE_BYTES].decode("utf-8", "replace")
        return response.status_code, text.removeprefix("\ufeff")


def check_files(client, base, threads):
    section(f"Public metadata on {clean(base)}")
    check_paths(client, base, PUBLIC_METADATA, "i", "found", threads)
    section(f"Sensitive exposures on {clean(base)}")
    check_paths(client, base, SENSITIVE_FILES, "!", "EXPOSED", threads)


def check_paths(client, base, files, mark, label, threads):
    def try_probe(path):
        try:
            return probe(client, urljoin(base, path))
        except httpx.HTTPError as exc:
            return None, type(exc).__name__

    results = run_parallel(try_probe, files, threads)
    for (path, pattern), (status, body) in zip(files.items(), results):
        if status is None:
            say("?", f"{path} - request failed: {body}")
        elif status == 200 and re.search(pattern, body):
            say(mark, f"{path} - {label}")
        elif status == 200:
            say("?", f"{path} - 200, but content doesn't match (likely a catch-all page)")
        elif status in (401, 403):
            say("*", f"{path} - {status}, access denied")
        else:
            say("-", f"{path} - {status}")


def audit_headers(response):
    section(f"Security headers on {clean(response.url)}")
    headers = response.headers
    for name, risk in SECURITY_HEADERS.items():
        if name in headers:
            say("+", f"{name}: {headers[name]}")
        elif name == "Strict-Transport-Security" and response.url.scheme != "https":
            say("!", "Site is served over plain HTTP (HSTS only applies to HTTPS)")
        elif name == "X-Frame-Options" and "frame-ancestors" in headers.get(
            "Content-Security-Policy", ""
        ).lower():
            say("+", "X-Frame-Options: not set, but covered by CSP frame-ancestors")
        else:
            say("!", f"{name} MISSING - {risk}")


def parse_target(value):
    value = value.strip()
    if "://" not in value:
        value = "https://" + value
    try:
        url = httpx.URL(value)
    except httpx.InvalidURL as exc:
        raise argparse.ArgumentTypeError(f"invalid URL: {exc}")
    if url.scheme not in ("http", "https") or not url.host:
        raise argparse.ArgumentTypeError("expected an http(s) URL or a hostname")
    return url


def call_arguments(text, start):
    """Return the text from start to the call's closing parenthesis, or None."""
    depth = 1
    for i in range(start, min(len(text), start + 3000)):
        if text[i] in "([{":
            depth += 1
        elif text[i] in ")]}":
            depth -= 1
            if depth == 0:
                return text[start:i]
    return None


def fetch_method(args):
    """Work out the verb from what follows the URL in fetch(url, ...)."""
    if args is None:
        return None
    if match := METHOD_OPTION.search(args):
        return match[1].upper()
    # fetch defaults to GET, but only claim that if nothing could override it.
    literal_options = re.match(r"[^,]*,\s*\{", args) and "..." not in args
    if "," not in args or (literal_options and not re.search(r"\bmethod\b", args)):
        return "GET"
    return None


def extract_routes(text):
    """Return ({path: verbs}, all verbs seen). Verbs are empty if unknown."""
    calls = [(m[2], m[1]) for m in CLIENT_CALL.finditer(text)]
    calls += [(m[1], fetch_method(call_arguments(text, m.end())))
              for m in FETCH_CALL.finditer(text)]
    calls += [(m[2], m[1]) for m in XHR_OPEN.finditer(text)]
    calls += [(m[2], m[1]) for m in METHOD_THEN_URL.finditer(text)]
    calls += [(m[1], m[2]) for m in URL_THEN_METHOD.finditer(text)]
    # Webhook URLs get their own section, so skip them here.
    calls += [(m[1], None) for m in ROUTE_STRING.finditer(text)
              if not WEBHOOK_URL.match(m[1])]

    routes = {}
    verbs = {m[1].upper() for m in METHOD_OPTION.finditer(text)}
    for path, verb in calls:
        if STATIC_FILE.search(path) or not re.search(r"\w", path):
            continue
        found = routes.setdefault(path, set())
        if verb:
            found.add(verb.upper())
            verbs.add(verb.upper())
    return routes, verbs


def extract_secrets(text):
    """Return [(mark, label, value)] for tokens and webhook URLs."""
    found = {}
    for match in WEBHOOK_URL.finditer(text):
        found.setdefault(match[0], ("!", "Webhook URL"))
    for label, pattern in TOKEN_PATTERNS.items():
        mark = "i" if "public" in label else "!"
        for match in re.finditer(pattern, text):
            value = match[match.lastindex or 0]
            found.setdefault(value, (mark, label))
    for match in NAMED_SECRET.finditer(text):
        # Skip values that a specific pattern has already identified.
        if not any(known in match[2] for known in found):
            found[match[2]] = ("?", f"Possible secret in '{match[1]}'")
    return [(mark, label, value) for value, (mark, label) in found.items()]


def fetch_script(client, url):
    """Return (source text or None, note for the report)."""
    try:
        with client.stream("GET", url) as response:
            if response.status_code != 200:
                return None, f"skipped, status {response.status_code}"
            if "html" in response.headers.get("content-type", ""):
                return None, "skipped, server returned HTML"
            body = bytearray()
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > MAX_SCRIPT_BYTES:
                    break
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        return None, f"request failed: {type(exc).__name__}"
    note = f"{len(body):,} bytes"
    if len(body) > MAX_SCRIPT_BYTES:
        note = f"only the first {MAX_SCRIPT_BYTES:,} bytes were read"
    return body[:MAX_SCRIPT_BYTES].decode("utf-8", "replace"), note


def collect_scripts(client, response, threads):
    """Return [(name, source)] for the page's external and inline scripts."""
    _, _, urls = scrape(response.text, str(response.url))
    soup = BeautifulSoup(response.text, "html.parser")
    inline = [tag.get_text() for tag in soup.find_all("script", src=False)]
    inline = [text for text in inline if text.strip()]

    section(f"Scripts ({len(urls)} external, {len(inline)} inline)")
    sources = []
    fetchable = []
    for url in urls:
        if url.lower().startswith(("http://", "https://")):
            fetchable.append(url)
        else:
            say("-", f"{url[:100]} - skipped, not an http(s) URL")
    results = run_parallel(lambda url: fetch_script(client, url), fetchable, threads)
    for url, (text, note) in zip(fetchable, results):
        say("-" if text is None else "+", f"{url} - {note}")
        if text is not None:
            sources.append((urlsplit(url).path.rsplit("/", 1)[-1] or url, text))
    for number, text in enumerate(inline, 1):
        say("+", f"inline #{number} - {len(text):,} characters")
        sources.append((f"inline #{number}", text))
    return sources


def report_routes(sources):
    routes, verbs, secrets = {}, {}, {}
    for name, text in sources:
        # Undo the slash escaping used in JSON embedded in scripts.
        text = re.sub(r"\\u002f|\\/", "/", text, flags=re.I)
        found_routes, found_verbs = extract_routes(text)
        for path, methods in found_routes.items():
            entry = routes.setdefault(path, (set(), []))
            entry[0].update(methods)
            entry[1].append(name)
        for verb in found_verbs:
            verbs.setdefault(verb, []).append(name)
        for secret in extract_secrets(text):
            secrets.setdefault(secret, []).append(name)

    section(f"API routes ({len(routes)})")
    for path, (methods, names) in sorted(routes.items()):
        say("+", f"{','.join(sorted(methods)) or '?'} {path}  ({', '.join(names)})")

    section(f"HTTP methods ({len(verbs)})")
    for verb, names in sorted(verbs.items()):
        say("+", f"{verb}  ({', '.join(names)})")

    section(f"Hardcoded tokens and webhook URLs ({len(secrets)})")
    for (mark, label, value), names in sorted(secrets.items()):
        say(mark, f"{label}: {value}  ({', '.join(names)})")


def make_client(config):
    verify = config["verify_tls"]
    if verify and config["trust_local_ca"]:
        # Use the operating system's trusted CAs instead of httpx's bundled list.
        verify = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    return httpx.Client(
        headers={"User-Agent": config["user_agent"]},
        timeout=config["timeout"],
        verify=verify,
        follow_redirects=config["follow_redirects"],
    )


def fetch_homepage(client, target):
    """Fetch the page; print the error and return None on failure."""
    try:
        return client.get(target)
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        print(f"\nCouldn't reach {clean(target)}: "
              f"{clean(exc) or type(exc).__name__}", file=sys.stderr)
        return None


def triage(target, config):
    """Run every check against target; return a process exit code."""
    with make_client(config) as client:
        response = fetch_homepage(client, target)
        if response is None:
            return 1

        report_http(response)

        # Don't probe a third-party host just because the target redirected there.
        base = origin(response.url)
        if not same_site(target, response.url):
            base = origin(target)
            say("!", f"Redirected to another host ({response.url.host}). The page and "
                     f"headers below are from there; file checks stay on {target.host}")

        report_scrape(response)
        check_files(client, base, config["threads"])
        audit_headers(response)
    return 0


def routes(target, config):
    """Search the homepage's JavaScript for API routes, methods and secrets."""
    with make_client(config) as client:
        response = fetch_homepage(client, target)
        if response is None:
            return 1
        print(f"\nReading scripts from {clean(response.url)} "
              f"(status {response.status_code})")
        if response.has_redirect_location:
            say_not_followed(response)
        if not same_site(target, response.url):
            say("!", f"Redirected to another host ({response.url.host})")
        report_routes(collect_scripts(client, response, config["threads"]))
    return 0


def read_key():
    """Block for one key press; return 'up', 'down', 'enter', 'quit' or None."""
    if msvcrt:
        key = msvcrt.getwch()
        if key == "\x03":  # getwch swallows Ctrl+C
            raise KeyboardInterrupt
        if key in ("\x00", "\xe0"):  # prefix for special keys
            return {"H": "up", "P": "down"}.get(msvcrt.getwch())
    else:
        fd = sys.stdin.fileno()
        saved = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd)
            key = os.read(fd, 8).decode("utf-8", "ignore")
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, saved)
    return {
        "\x1b[A": "up", "\x1bOA": "up", "k": "up",
        "\x1b[B": "down", "\x1bOB": "down", "j": "down",
        "\r": "enter", "\n": "enter",
        "\x1b": "quit", "q": "quit",
    }.get(key)


def select(options, index=0):
    """Arrow-key menu; return the chosen option, or None if the user quit."""
    # A wrapped line would throw off the redraw, so cut long options to fit.
    width = max(shutil.get_terminal_size().columns - 5, 10)
    print("\nUp/Down to move, Enter to select\n")
    print("\x1b[?25l", end="")  # hide cursor
    try:
        while True:
            for i, option in enumerate(options):
                if len(option) > width:
                    option = option[:width - 3] + "..."
                line = f" > {option} " if i == index else f"   {option} "
                style = "\x1b[7m" if i == index else ""
                print(f"\x1b[2K{style}{line}\x1b[0m")
            sys.stdout.flush()

            key = read_key()
            if key == "enter":
                return options[index]
            if key == "quit":
                return None
            if key in ("up", "down"):
                index = (index + (1 if key == "down" else -1)) % len(options)
            print(f"\x1b[{len(options)}A", end="")  # redraw over the old menu
    finally:
        print("\x1b[?25h", end="", flush=True)


def ask_target():
    """Prompt until the URL is valid; return None if left blank."""
    while True:
        try:
            value = input("\nURL (blank to go back): ").strip()
        except EOFError:
            return None
        if not value:
            return None
        try:
            return parse_target(value)
        except argparse.ArgumentTypeError as exc:
            print(f"  {clean(exc)}")


class Tee(io.TextIOBase):
    """Writes to the terminal and keeps a copy."""

    def __init__(self, terminal):
        self.terminal = terminal
        self.copy = io.StringIO()

    def write(self, text):
        self.copy.write(text)
        return self.terminal.write(text)

    def flush(self):
        self.terminal.flush()


def run_scan(name, scan, target, config):
    """Run a scan and, if save_reports is on, save what it printed."""
    if not config["save_reports"]:
        return scan(target, config)
    started = datetime.now()
    tee = Tee(sys.stdout)
    with contextlib.redirect_stdout(tee):
        code = scan(target, config)
    if code == 0:
        save_report(name, target, started, tee.copy.getvalue(), config["reports_dir"])
    return code


def save_report(name, target, started, text, folder_name):
    host = target.host + (f"_{target.port}" if target.port else "")
    host = re.sub(r"[^A-Za-z0-9.-]", "_", host)[:100]
    stem = f"idk-{name}-{host}-{started:%Y%m%d-%H%M%S}"
    folder = REPORTS_ROOT / folder_name
    header = (f"idk {name} report\nTarget: {clean(target)}\n"
              f"Started: {started:%Y-%m-%d %H:%M:%S}\n")
    try:
        folder.mkdir(exist_ok=True)
        path, number = folder / f"{stem}.txt", 2
        while path.exists():
            path, number = folder / f"{stem}-{number}.txt", number + 1
        path.write_text(header + text, encoding="utf-8")
    except OSError as exc:
        print(f"\nCouldn't save the report: {clean(exc)}", file=sys.stderr)
    else:
        print(f"\nReport saved to {path}")


def rename_reports_dir(old_name, new_name):
    """Rename the reports folder; return new_name, or raise ArgumentTypeError."""
    old, new = REPORTS_ROOT / old_name, REPORTS_ROOT / new_name
    try:
        if new.exists() and not new.is_dir():
            raise argparse.ArgumentTypeError(f"'{new_name}' is already a file")
        if not old.is_dir() or old_name == new_name:
            return new_name
        if new.exists() and not new.samefile(old):  # same if only the case differs
            print(f"  '{new_name}' already exists, so new reports will go there. "
                  f"Older ones stay in '{old_name}'.")
        elif not all(REPORT_FILE.fullmatch(item.name) for item in old.iterdir()):
            print(f"  '{old_name}' contains other files, so it wasn't renamed. "
                  f"New reports will go in '{new_name}'.")
        else:
            old.rename(new)
            print(f"  Renamed '{old_name}' to '{new_name}'")
    except OSError as exc:
        raise argparse.ArgumentTypeError(f"couldn't rename the folder: {exc}")
    return new_name


class ConfigError(Exception):
    pass


def read_config_text():
    try:
        return CONFIG_FILE.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return ""
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"can't read {CONFIG_FILE.name}: {exc}")


def load_config():
    """Return the settings in config.json, with defaults for any left out."""
    try:
        data = json.loads(read_config_text().strip() or "{}")
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{CONFIG_FILE.name} isn't valid JSON: {exc}")
    if not isinstance(data, dict):
        raise ConfigError(f"{CONFIG_FILE.name} must contain a JSON object: {{...}}")
    unknown = [str(key) for key in data if key not in DEFAULT_CONFIG]
    if unknown:
        raise ConfigError(f"unknown setting in {CONFIG_FILE.name}: {', '.join(unknown)} "
                          f"(expected {', '.join(DEFAULT_CONFIG)})")

    config = DEFAULT_CONFIG | data
    for name in ("follow_redirects", "verify_tls", "trust_local_ca", "save_reports"):
        if not isinstance(config[name], bool):
            raise ConfigError(f"{CONFIG_FILE.name}: {name} must be true or false")
    try:
        # str() so that a JSON true/false isn't accepted as 1/0.
        config["timeout"] = parse_timeout(str(config["timeout"]))
        config["threads"] = parse_threads(str(config["threads"]))
        for name in ("user_agent", "reports_dir"):
            if not isinstance(config[name], str):
                raise argparse.ArgumentTypeError(f"{name} must be text")
        config["user_agent"] = parse_user_agent(config["user_agent"])
        config["reports_dir"] = parse_reports_dir(config["reports_dir"])
    except argparse.ArgumentTypeError as exc:
        raise ConfigError(f"{CONFIG_FILE.name}: {exc}")
    return config


def save_setting(name, value):
    """Change one setting in config.json, keeping the values of the others."""
    try:
        config = load_config() | {name: value}
        text = json.dumps(config, indent=4, ensure_ascii=False)
        CONFIG_FILE.write_text(text + "\n", encoding="utf-8")
    except (ConfigError, OSError) as exc:
        print(f"  Not saved, applies to this session only: {clean(exc)}")


def edit_settings(config):
    """Settings menu; update config in place and save each change."""
    def ask(name, prompt, parse):
        try:
            value = input(f"\n{prompt} (blank to keep): ").strip()
            if value:
                config[name] = parse(value)
                save_setting(name, config[name])
        except EOFError:
            pass
        except argparse.ArgumentTypeError as exc:
            print(f"  {clean(exc)}")

    def toggle(name):
        config[name] = not config[name]
        save_setting(name, config[name])

    index = 0
    while True:
        options = [
            f"Timeout: {config['timeout']:g} seconds",
            f"Threads: {config['threads']}",
            f"Follow redirects: {'on' if config['follow_redirects'] else 'off'}",
            f"Verify TLS certificates: {'on' if config['verify_tls'] else 'off'}",
            f"Trust local CA: {'on' if config['trust_local_ca'] else 'off'}"
            + (" (unused while Verify TLS is off)"
               if config["trust_local_ca"] and not config["verify_tls"] else ""),
            f"User agent: {config['user_agent']}",
            f"Save reports: {'on' if config['save_reports'] else 'off'}",
            f"Reports directory: {config['reports_dir']}",
            "Back",
        ]
        choice = select(options, index)
        if choice is None or choice == "Back":
            return
        index = options.index(choice)
        if index == 0:
            ask("timeout", "Timeout in seconds", parse_timeout)
        elif index == 1:
            ask("threads", f"Threads, 1 to {MAX_THREADS}", parse_threads)
        elif index == 2:
            toggle("follow_redirects")
        elif index == 3:
            toggle("verify_tls")
        elif index == 4:
            toggle("trust_local_ca")
        elif index == 5:
            ask("user_agent", "User agent", parse_user_agent)
        elif index == 6:
            toggle("save_reports")
        else:
            ask("reports_dir", "Reports directory name", lambda value:
                rename_reports_dir(config["reports_dir"], parse_reports_dir(value)))


def fetch_endpoint(client, base, path):
    """Return (status, redirect location, body text), or an error name."""
    try:
        with client.stream("GET", urljoin(base, path), follow_redirects=False) as response:
            body = bytearray()
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) >= MAX_ENDPOINT_BYTES:
                    break
            text = body[:MAX_ENDPOINT_BYTES].decode("utf-8", "replace")
            return response.status_code, response.headers.get("location", ""), text
    except httpx.HTTPError as exc:
        return type(exc).__name__


def page_title(text):
    match = re.search(r"<title[^>]*>([^<]{1,200})", text, re.I)
    return " ".join(match[1].split()) if match else ""


def same_response(path, result, decoy_path, decoy):
    """Check if two responses match, apart from mentions of their own path."""
    (status, location, text), (decoy_status, decoy_location, decoy_text) = result, decoy
    if status != decoy_status:
        return False
    if location or decoy_location:
        # Login redirects often carry the path along, such as /login?next=%2Fadmin
        return (unquote(location).replace(path, "")
                == unquote(decoy_location).replace(decoy_path, ""))
    name, decoy_name = path.strip("/"), decoy_path.strip("/")
    text, decoy_text = text.replace(name, ""), decoy_text.replace(decoy_name, "")
    if text == decoy_text:
        return True
    if page_title(text) != page_title(decoy_text):
        return False
    # Allow for small differences such as a CSRF token or timestamp.
    words, decoy_words = set(re.findall(r"\w+", text)), set(re.findall(r"\w+", decoy_text))
    return len(words & decoy_words) >= 0.9 * max(len(words | decoy_words), 1)


def report_endpoints(client, base, threads):
    section(f"Endpoints on {clean(base)} ({len(ENDPOINTS)} checked)")
    # See how the site answers for a path that can't exist, to spot catch-all pages.
    decoy_path = f"/{secrets.token_hex(12)}"
    decoy = fetch_endpoint(client, base, decoy_path)

    missing, catch_all = [], []
    results = run_parallel(lambda path: fetch_endpoint(client, base, path), ENDPOINTS, threads)
    for path, result in zip(ENDPOINTS, results):
        if isinstance(result, str):
            say("?", f"{path} - request failed: {result}")
            continue
        status, location, text = result
        if status in (404, 410):
            missing.append(path)
        elif not isinstance(decoy, str) and same_response(path, result, decoy_path, decoy):
            catch_all.append(path)
        elif 200 <= status < 300:
            title = page_title(text)
            say("+", f"{path} - {status}" + (f' "{title}"' if title else ""))
        elif 300 <= status < 400:
            say("+", f"{path} - {status} -> {location or '?'}")
        elif status in (401, 403):
            say("*", f"{path} - {status}, access denied")
        elif status == 405:
            say("+", f"{path} - 405, exists but doesn't accept GET")
        elif status == 429:
            say("?", f"{path} - 429, rate limited (try fewer threads)")
        else:
            say("?", f"{path} - {status}")
    if catch_all:
        say("?", f"{len(catch_all)} answered like a made-up path does ({decoy[0]}), so "
                 f"they may not exist: {', '.join(catch_all)}")
    if missing:
        say("-", f"{len(missing)} not found")


def endpoints(target, config):
    """Check a short wordlist of common backend routes."""
    with make_client(config) as client:
        response = fetch_homepage(client, target)
        if response is None:
            return 1
        print(f"\nHomepage: {response.status_code} {clean(response.url)}")
        if response.has_redirect_location:
            say_not_followed(response)
        # As in triage, never probe a third-party host.
        base = origin(response.url)
        if not same_site(target, response.url):
            base = origin(target)
            say("!", f"Redirected to another host ({response.url.host}); "
                     f"checks stay on {target.host}")
        report_endpoints(client, base, config["threads"])
    return 0


def load_modules(taken):
    """Load modules/*.py; return {menu label: (file stem, run function)}."""
    # Let modules use `from idk import ...` even when this file runs as a script.
    sys.modules.setdefault("idk", sys.modules[__name__])
    modules = {}
    for path in sorted(MODULES_DIR.glob("*.py")):
        if path.name.startswith("_"):
            continue
        try:
            spec = importlib.util.spec_from_file_location(f"idk_modules.{path.stem}", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            label = clean(getattr(module, "NAME", path.stem.replace("_", " ").capitalize()))
            if not callable(getattr(module, "run", None)):
                raise ValueError("it has no run(target, client, config) function")
            if label in taken or label in modules:
                raise ValueError(f"the menu already has an option called '{label}'")
        except (Exception, SystemExit) as exc:
            print(f"Skipped modules/{path.name}: {type(exc).__name__}: {clean(exc)}")
            continue
        modules[label] = (path.stem, module.run)
    return modules


def module_scan(run):
    """Wrap a module's run function so that it can be used like triage."""
    def scan(target, config):
        try:
            with make_client(config) as client:
                run(target, client, config)
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            print(f"\nRequest failed: {clean(exc) or type(exc).__name__}", file=sys.stderr)
            return 1
        except (Exception, SystemExit):
            print("\nThe module crashed:", file=sys.stderr)
            traceback.print_exc()
            return 1
        return 0
    return scan


def run_tui(config):
    if msvcrt:
        os.system("")  # turns on ANSI escape handling in older Windows consoles
    # menu label -> (name used in report files, scan function)
    actions = {
        "Triage": ("triage", triage),
        "Routes": ("routes", routes),
        "Endpoints": ("endpoints", endpoints),
    }
    for label, (stem, run) in load_modules([*actions, "Exit", "Settings"]).items():
        actions[label] = (stem, module_scan(run))
    while (choice := select([*actions, "Exit", "Settings"])) not in ("Exit", None):
        if choice == "Settings":
            edit_settings(config)
            continue
        if choice == "Triage":
            print(f"\n{TAGLINE}")
        target = ask_target()
        if target is None:
            continue
        try:
            run_scan(*actions[choice], target, config)
        except KeyboardInterrupt:
            print("\nScan cancelled")
    return 0


def parse_timeout(value):
    try:
        seconds = float(value)
    except ValueError:
        seconds = 0
    if not (math.isfinite(seconds) and seconds > 0):
        raise argparse.ArgumentTypeError("timeout must be a number above 0")
    return seconds


def parse_threads(value):
    try:
        threads = int(value)
    except ValueError:
        threads = 0
    if not 1 <= threads <= MAX_THREADS:
        raise argparse.ArgumentTypeError(
            f"threads must be a whole number from 1 to {MAX_THREADS}")
    return threads


def parse_user_agent(value):
    value = value.strip()
    if not value or not (value.isascii() and value.isprintable()):
        raise argparse.ArgumentTypeError(
            "user agent must be one line of plain ASCII text")
    return value


def parse_reports_dir(value):
    """Accept a plain folder name that is also valid on Windows."""
    name = value.strip()
    reserved = re.match(r"(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)", name, re.I)
    if reserved or not re.fullmatch(r"\w(?:[\w .-]{0,98}[\w-])?", name):
        raise argparse.ArgumentTypeError(
            "reports directory must be a folder name, not a path "
            "(letters, numbers, spaces, dots, - and _)")
    return name


def main():
    # Windows may default to a legacy code page when output is piped.
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    # Shown before parsing so it also appears when the arguments are wrong.
    if BANNER_FILE.is_file():
        print(BANNER_FILE.read_text(encoding="utf-8"), flush=True)

    parser = argparse.ArgumentParser(
        description="Basic web recon. Only scan systems you have permission to test."
    )
    parser.add_argument("target", type=parse_target, nargs="?",
                        help="URL or hostname to scan directly; omit to open the menu")
    parser.add_argument("-t", "--timeout", type=parse_timeout,
                        help="request timeout in seconds (overrides config.json)")
    parser.add_argument("--threads", type=parse_threads,
                        help="requests to run at once (overrides config.json)")
    parser.add_argument("--follow-redirects", action=argparse.BooleanOptionalAction,
                        help="follow HTTP redirects (overrides config.json)")
    parser.add_argument("-k", "--insecure", action=argparse.BooleanOptionalAction,
                        help="skip TLS certificate verification (overrides config.json)")
    parser.add_argument("--trust-local-ca", action=argparse.BooleanOptionalAction,
                        help="trust the CAs installed on this computer "
                             "(overrides config.json)")
    parser.add_argument("--user-agent", type=parse_user_agent,
                        help="User-Agent header to send (overrides config.json)")
    parser.add_argument("--save-reports", action=argparse.BooleanOptionalAction,
                        help="save the results to a file (overrides config.json)")
    parser.add_argument("--reports-dir", type=parse_reports_dir, metavar="NAME",
                        help="folder to save reports in (overrides config.json)")
    args = parser.parse_args()

    try:
        config = load_config()
    except ConfigError as exc:
        parser.error(str(exc))
    if args.timeout is not None:
        config["timeout"] = args.timeout
    if args.threads is not None:
        config["threads"] = args.threads
    if args.follow_redirects is not None:
        config["follow_redirects"] = args.follow_redirects
    if args.insecure is not None:
        config["verify_tls"] = not args.insecure
    if args.trust_local_ca is not None:
        config["trust_local_ca"] = args.trust_local_ca
    if args.user_agent is not None:
        config["user_agent"] = args.user_agent
    if args.save_reports is not None:
        config["save_reports"] = args.save_reports
    if args.reports_dir is not None:
        config["reports_dir"] = args.reports_dir

    if args.target is not None:
        print(TAGLINE, flush=True)
        return run_scan("triage", triage, args.target, config)
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        parser.error("the menu needs an interactive terminal; pass a target instead")
    return run_tui(config)


def cli():
    """Entry point for both `python idk.py` and the installed `idk` command."""
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    cli()
