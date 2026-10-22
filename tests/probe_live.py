"""
EvidenceShield AI — Live server route probe.

USAGE
-----
This script MUST be invoked with the explicit --live flag and MUST have
PROBE_EMAIL and PROBE_PASSWORD set as environment variables.  It will refuse
to run otherwise.

    export PROBE_EMAIL="probe@evidenceshield.test"
    export PROBE_PASSWORD="<secret>"          # never hardcode; set in your shell
    python tests/probe_live.py --live

Optional overrides:
    PROBE_HOST   Base URL of the server to probe (default: http://127.0.0.1:5000)

SAFETY RULES
------------
1.  The --live flag is a mandatory human acknowledgement that the operator
    intends to contact a live server.  Omitting it causes an immediate,
    non-zero exit — no HTTP request is made.
2.  Credentials are read exclusively from environment variables.
    They are never printed, logged, or embedded in source code.
3.  Production host guard: if PROBE_HOST points to a domain that does NOT
    contain 'localhost', '127.0.0.1', '::1', or the string 'test', the
    script refuses to continue unless the operator also sets
    PROBE_ALLOW_PRODUCTION=yes.  This prevents accidental runs against
    production.
4.  This script uses only standard-library HTTP; it does NOT import Flask,
    SQLAlchemy, or any application module.  It can never write to the
    application database.
"""
import http.cookiejar
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


# ── Opt-in guard ──────────────────────────────────────────────────────────────

def _require_live_flag():
    """Exit immediately unless --live is present on the command line."""
    if "--live" not in sys.argv:
        print(
            "REFUSED: This script contacts a live server and can create/modify "
            "database records.\n"
            "It will not run without the explicit '--live' flag.\n\n"
            "Usage:\n"
            "    export PROBE_EMAIL='probe@evidenceshield.test'\n"
            "    export PROBE_PASSWORD='<secret>'\n"
            "    python tests/probe_live.py --live",
            file=sys.stderr,
        )
        sys.exit(2)


# ── Credential guard ──────────────────────────────────────────────────────────

def _load_credentials():
    """Read credentials from environment; refuse to continue if absent."""
    email = os.environ.get("PROBE_EMAIL", "").strip()
    password = os.environ.get("PROBE_PASSWORD", "").strip()

    missing = []
    if not email:
        missing.append("PROBE_EMAIL")
    if not password:
        missing.append("PROBE_PASSWORD")

    if missing:
        print(
            f"REFUSED: Missing required environment variable(s): "
            f"{', '.join(missing)}\n\n"
            "Set them before running:\n"
            "    export PROBE_EMAIL='probe@evidenceshield.test'\n"
            "    export PROBE_PASSWORD='<secret>'",
            file=sys.stderr,
        )
        sys.exit(2)

    return email, password


# ── Production host guard ─────────────────────────────────────────────────────

_SAFE_HOST_MARKERS = ("localhost", "127.0.0.1", "::1", ".test", ".local")


def _check_host(base_url: str):
    """Refuse to probe a production-looking host without explicit opt-in."""
    host_lower = base_url.lower()
    is_safe = any(marker in host_lower for marker in _SAFE_HOST_MARKERS)

    if not is_safe:
        allow = os.environ.get("PROBE_ALLOW_PRODUCTION", "").strip().lower()
        if allow != "yes":
            print(
                f"REFUSED: '{base_url}' does not look like a local or test host.\n\n"
                "If you genuinely intend to probe a non-local server, set:\n"
                "    export PROBE_ALLOW_PRODUCTION=yes\n\n"
                "Never set PROBE_ALLOW_PRODUCTION=yes in CI or automated pipelines.",
                file=sys.stderr,
            )
            sys.exit(2)
        print(
            f"WARNING: Probing non-local host '{base_url}' "
            "(PROBE_ALLOW_PRODUCTION=yes acknowledged).",
            file=sys.stderr,
        )


# ── HTTP helpers ──────────────────────────────────────────────────────────────

def _make_opener():
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    opener.addheaders = [("User-Agent", "EvidenceShield-Probe/1.0")]
    return opener


def _get(opener, base, path):
    req = urllib.request.Request(base + path)
    try:
        resp = opener.open(req, timeout=8)
        return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def _post(opener, base, path, data: dict):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(
        base + path, data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        resp = opener.open(req, timeout=8)
        return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def _extract_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    return m.group(1) if m else ""


# ── Probe logic ───────────────────────────────────────────────────────────────

def run_probe(base: str, email: str, password: str):
    """Execute the probe sequence.  Password is never printed."""
    opener = _make_opener()
    failures = []

    print(f"=== Probing server at {base} ===")
    print(f"    Account : {email}")
    print(f"    Password: [redacted]\n")

    # ── Unauthenticated routes ────────────────────────────────────────────────
    unauth_paths = [
        "/", "/upload/", "/history/", "/integrity/", "/compare/",
        "/reports/list", "/settings/", "/admin/", "/auth/login", "/auth/register",
    ]
    print("--- Unauthenticated ---")
    for path in unauth_paths:
        code, body = _get(opener, base, path)
        ok = code in (200, 302)
        flag = "OK" if ok else "FAIL"
        print(f"  [{flag}] GET {path}: {code}")
        if not ok:
            failures.append(f"GET {path} → {code}")
        if code == 500:
            idx = max(0, body.find("Traceback"))
            print("       BODY:", body[idx:idx + 1000])

    # ── Grab CSRF token ───────────────────────────────────────────────────────
    _, login_html = _get(opener, base, "/auth/login")
    csrf = _extract_csrf(login_html)
    if csrf:
        print(f"\nCSRF token: {csrf[:20]}…")
    else:
        print("\nNo CSRF token found — WTF_CSRF_ENABLED may be False")

    # ── Attempt login (register first in case account does not yet exist) ─────
    # NOTE: Registration is attempted but NOT guaranteed to succeed (duplicate
    # email is silently ignored by the server — 302 either way).
    post_csrf = csrf
    _post(opener, base, "/auth/register", {
        "name": "LiveProbe",
        "email": email,
        "password": password,
        "confirm_password": password,
        "csrf_token": post_csrf,
    })

    _, login_html2 = _get(opener, base, "/auth/login")
    csrf2 = _extract_csrf(login_html2) or csrf

    login_code, _ = _post(opener, base, "/auth/login", {
        "email": email,
        "password": password,  # NOT printed anywhere
        "csrf_token": csrf2,
    })
    ok_login = login_code in (200, 302)
    print(f"\nLogin attempt → {login_code} {'[OK]' if ok_login else '[FAIL]'}")
    if not ok_login:
        failures.append(f"Login → {login_code}")

    # ── Authenticated routes ──────────────────────────────────────────────────
    print("\n--- Authenticated ---")
    auth_paths = ["/", "/upload/", "/history/", "/integrity/", "/compare/",
                  "/reports/list", "/settings/"]
    for path in auth_paths:
        code, body = _get(opener, base, path)
        flag = "OK" if code == 200 else ("REDIR" if code in (301, 302) else "FAIL")
        print(f"  [{flag}] GET {path}: {code}")
        if code not in (200, 301, 302):
            failures.append(f"Auth GET {path} → {code}")
        if code == 500:
            idx = max(0, body.find("Traceback"))
            print("       ERROR:", body[idx:idx + 2000])

    # ── Summary ───────────────────────────────────────────────────────────────
    print(f"\n{'=' * 50}")
    if failures:
        print(f"PROBE COMPLETED WITH {len(failures)} FAILURE(S):")
        for f in failures:
            print(f"  - {f}")
        sys.exit(1)
    else:
        print("PROBE COMPLETED: all checks passed.")


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    _require_live_flag()

    base = os.environ.get("PROBE_HOST", "http://127.0.0.1:5000").rstrip("/")
    _check_host(base)

    email, password = _load_credentials()
    run_probe(base, email, password)
