import time
import secrets

from . import monitor_auth
from ._monitor_auth import Challenge
from .monitor_auth_ui import render_factor, render_auth_page, render_codes
from .google_sso import GoogleLoginError, PENDING_TTL, SESSION_TTL


def begin_factor(auth, subject, expiry_unix, target, port):
    from .monitor_factors import new_seed

    now = time.time()
    with auth.challenge_lock:
        identity_expiry = expiry_unix
        seed = None if auth.factors.enrolled(subject) else new_seed()
        token = secrets.token_urlsafe(32)
        expiry = min(identity_expiry, now + PENDING_TTL)
        challenge = Challenge(
            subject=subject,
            expiry=expiry,
            identity_expiry=identity_expiry,
            target=monitor_auth.return_target(target),
            seed=seed,
        )
        auth.challenges.insert(token, challenge, now)

    session_cookie = monitor_auth.cookie(
        f"aym_session_{port}", "", path="/", max_age=0
    )
    factor_cookie = monitor_auth.cookie(
        f"aym_factor_{port}", token, path="/auth/mfa", max_age=int(expiry - now)
    )
    from .server import _redirect

    return _redirect(
        "/auth/mfa",
        session_cookie,
        factor_cookie,
    )


def factor_page(auth, method, query, headers, port, read_form):
    from .server import _error, _html_response, _redirect

    if auth.factors is None:
        return _error(404, 'not_found')
    from .monitor_factors import FactorRejected
    if method not in ('GET', 'POST'):
        return _error(405, 'method_not_allowed')

    token = monitor_auth.read_cookie(
        headers.get('Cookie', ''), f'aym_factor_{port}')
    if token is None:
        return _html_response(
            401,
            render_auth_page('login', monitor_auth.login_path('/')))

    form = {}
    if method == 'POST':
        form = read_form() or {}

    with auth.challenge_lock:
        challenge = auth.challenges.active(token, time.time())
        if challenge is None:
            return _html_response(
                401,
                render_auth_page('login', monitor_auth.login_path('/')))

        csrf = auth.for_session(token)
        mode = (query if method == 'GET' else form).get('mode')
        stage = challenge.stage(mode == 'recovery')
        if method == 'GET':
            html = render_factor(stage, csrf, seed=challenge.reveal_seed(), target=challenge.target)
            return _html_response(200, html, logout_form=True)

        if not auth.accepts(token, form.get('csrf')):
            return _error(403, 'csrf_mismatch')

        status, retry_after = challenge.post_guard(stage, mode, time.time())
        if status == 400:
            return _error(400, 'bad_request')
        if status == 429:
            return html_response(
                429,
                render_factor(stage, csrf,
                              error='試行回数が多すぎます。しばらく待ってから再度お試しください。'),
                {'Retry-After': str(retry_after)})

        code = (form.get('code') or '').strip()
        try:
            if stage == 'enroll':
                codes = auth.factors.confirm(
                    challenge.subject, challenge.seed, code)
            else:
                codes = auth.factors.verify(
                    challenge.subject, code, recovery=stage == 'recovery')
        except FactorRejected as exc:
            status, wait = challenge.rejected(stage, exc.retry_after, time.time())
            retry_after = str(wait) if wait else None
            if wait:
                message = f'確認コードが正しくありません。{wait}秒後に再度お試しください。'
            else:
                message = '確認コードが正しくありません。もう一度お試しください。'
            html = render_factor(stage, csrf, error=message, target=challenge.target)
            extra = {'Retry-After': retry_after} if retry_after else {}
            return html_response(status, html, extra)

        auth.challenges.remove(token)
        factor_cookie = monitor_auth.cookie(
            f'aym_factor_{port}', '', path='/auth/mfa', max_age=0)
        try:
            active = auth.provider.issue_session(challenge.identity_expiry)
        except GoogleLoginError:
            if not codes:
                return html_response(
                    503,
                    render_auth_page('unavailable', monitor_auth.login_path(challenge.target)),
                    {'Set-Cookie': (factor_cookie,)})
            return html_response(
                200, render_codes(codes, monitor_auth.login_path(challenge.target)),
                {'Set-Cookie': (factor_cookie,)})

        session_cookie = monitor_auth.cookie(
            f'aym_session_{port}', active, path='/', max_age=SESSION_TTL)
        if codes:
            return html_response(
                200, render_codes(codes, challenge.target),
                {'Set-Cookie': (session_cookie, factor_cookie)})
        return _redirect(challenge.target, session_cookie, factor_cookie)


def html_response(status, html, extra=None):
    from .server import _html_response

    status, headers, body = _html_response(status, html, logout_form=True)
    headers.update(extra or {})
    return status, headers, body
