"""Monitor registration routes for the local defensive monitor UI."""

from __future__ import annotations

import secrets
from urllib.parse import urlencode

from . import _monitor_auth, monitor_auth
from .monitor_auth_ui import render_auth_page, render_register
from .google_sso import GoogleLoginError, PENDING_TTL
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
    origin = headers.get("Origin")
    origin_ok = server._matches_authority(origin, "https://127.0.0.1", port, "https")
    action = _monitor_auth.registration_action(path, method, host, origin_ok)
    if action == "bad_host":
        return server._error(400, "bad_host")
    if action == "canonical":
        return server._redirect(f"https://127.0.0.1:{port}{path}?{urlencode({'next': monitor_auth.return_target(query.get('next', '/'))})}")
    if action == "bad_origin":
        return server._error(403, "bad_origin")
    if action == "login":
        target = _next_target(query, None)
        return server._html_response(200, render_auth_page("login", monitor_auth.login_path(target)), logout_form=True)
    if action == "method":
        return server._error(405, "method_not_allowed")
    if action == "factor":
        return factor_page(auth, method, query, headers, port, read_form)
    if action == "register_form":
        nonce = secrets.token_urlsafe(32)
        cookie = monitor_auth.cookie(f"aym_register_{port}", nonce, "/auth/register", PENDING_TTL)
        status, head, body = register_html(auth, _next_target(query, None), nonce)
        head["Set-Cookie"] = (cookie,)
        return status, head, body
    if action == "register_submit":
        nonce = monitor_auth.read_cookie(headers.get("Cookie", ""), f"aym_register_{port}")
        form = None
        if read_form is not None:
            form = read_form()
        target = _next_target(query, form)
        valid_csrf = nonce is not None and form is not None and auth.accepts(nonce, form.get("csrf"))
        raw = (form or {}).get("email", "")
        status_code, email = _monitor_auth.registration_email(raw if isinstance(raw, str) else "", valid_csrf)
        if status_code == 403:
            return server._error(403, "invalid_csrf")
        if status_code == 400:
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
    return None
