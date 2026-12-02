"""Monitor registration routes for the local defensive monitor UI."""

from __future__ import annotations

import secrets
from urllib.parse import urlencode

from . import monitor_auth
from .monitor_auth_ui import render_auth_page, render_register
from .google_sso import GoogleLoginError, PENDING_TTL, normalize_email
from .monitor_challenges import factor_page
from . import server

GOOGLE_FORM_ORIGIN = "https://accounts.google.com"


def _next_target(query: dict, form: dict | None) -> str:
    if form is not None and "next" in form:
        return monitor_auth.return_target(form.get("next", "/"))
    return monitor_auth.return_target(query.get("next", "/"))


def register_html(auth, target: str, nonce: str, status: int = 200, error: str = ""):
    html = render_register(
        target,
        auth.for_session(nonce),
        restricted=auth.provider.domain_restricted,
        error=error,
    )
    status, headers, body = server._html_response(status, html, logout_form=True)
    headers["Content-Security-Policy"] += " " + GOOGLE_FORM_ORIGIN
    return status, headers, body


def route(auth, method: str, path: str, query: dict, headers: dict, port: int, read_form):
    host = server._matches_authority(headers.get("Host"), "127.0.0.1", port, "https")
    if not host:
        if method == "POST":
            return server._error(400, "bad_host")
        return server._redirect(f"https://127.0.0.1:{port}{path}?{urlencode({'next': monitor_auth.return_target(query.get('next', '/'))})}")
    origin = headers.get("Origin")
    if method == "POST" and not server._matches_authority(origin, "https://127.0.0.1", port, "https"):
        return server._error(403, "bad_origin")
    if path == "/auth/login":
        if method != "GET":
            return server._error(405, "method_not_allowed")
        target = _next_target(query, None)
        return server._html_response(200, render_auth_page("login", monitor_auth.login_path(target)), logout_form=True)
    if path == "/auth/mfa":
        return factor_page(auth, method, query, headers, port, read_form)
    if path == "/auth/register":
        if method == "GET":
            nonce = secrets.token_urlsafe(32)
            cookie = monitor_auth.cookie(f"aym_register_{port}", nonce, "/auth/register", PENDING_TTL)
            status, head, body = register_html(auth, _next_target(query, None), nonce)
            head["Set-Cookie"] = (cookie,)
            return status, head, body
        if method == "POST":
            nonce = monitor_auth.read_cookie(headers.get("Cookie", ""), f"aym_register_{port}")
            if read_form is None:
                return server._error(403, "invalid_csrf")
            form = read_form()
            target = _next_target(query, form)
            if nonce is None or form is None or not auth.accepts(nonce, form.get("csrf")):
                return server._error(403, "invalid_csrf")
            try:
                email = normalize_email(form.get("email", ""))
            except ValueError:
                return register_html(auth, target, nonce, status=400, error="有効なメールアドレスを入力してください。")
            try:
                url, correlation = auth.provider.begin(port, target, registration_email=email)
            except GoogleLoginError:
                return server._html_response(
                    503,
                    render_auth_page("unavailable", monitor_auth.login_path(target)),
                    logout_form=True,
                )
            expired = monitor_auth.cookie(f"aym_register_{port}", "", "/auth/register", 0)
            pending = monitor_auth.cookie(f"aym_login_{port}", correlation, "/auth/google", PENDING_TTL)
            return server._redirect(url, pending, expired)
        return server._error(405, "method_not_allowed")
    return None
