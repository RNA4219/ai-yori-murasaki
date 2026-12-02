"""モニターの認証状態を、製品データを含まない画面で案内する。"""
from html import escape
from importlib import resources
from io import BytesIO
from string import Template
from urllib.parse import parse_qsl, quote, urlencode

from .monitor_auth import login_path


_MESSAGES = {
    "login": ("モニターにログイン", "利用を許可された Google アカウントでログインしてください。"),
    "cancelled": ("ログインをキャンセルしました", "モニターを開くには、もう一度ログインしてください。"),
    "denied": ("このアカウントでは利用できません", "利用を許可された別の Google アカウントを選んでください。"),
    "unavailable": ("現在ログインできません", "時間をおいて、もう一度ログインしてください。"),
}

_REGISTER_HINT = "管理者が許可したドメインのメールアドレスを使ってください。"

_FACTOR_STAGES = {
    "enroll": ("認証アプリの登録", "スマートフォンの認証アプリにアカウントを追加してください。"),
    "verify": ("確認コードの入力", "認証アプリに表示される 6 桁のコードを入力してください。"),
    "recovery": ("リカバリーコードの入力", "保存済みのリカバリーコードを入力してください。コピーして貼り付けできます。"),
}

_FACTOR_MODES = {"enroll": "enroll", "verify": "app", "recovery": "recovery"}


def _load_template(name: str) -> Template:
    web = resources.files("ai_yori_murasaki").joinpath("web")
    return Template(web.joinpath(name).read_text(encoding="utf-8"))


def _render(template: Template, **fields: str) -> bytes:
    return template.substitute(**fields).encode("utf-8")


def _attr(value: str) -> str:
    return escape(value, quote=True)


def _sanitize_next(login_url: str) -> str:
    """login_url のクエリから next を取り出し、同一オリジンの戻り先に整える。"""
    _, _, search = login_url.partition("?")
    for key, value in parse_qsl(search, keep_blank_values=True):
        if key == "next":
            if value.startswith("/") and not value.startswith("//"):
                return value
            break
    return "/"


def _google_button(login_url: str) -> str:
    """既存の Google ログンボタン部分テンプレートを展開する。"""
    return _load_template("monitor-google-link.html").substitute(login_url=_attr(login_url))


def render_auth_page(state: str, login_url: str) -> bytes:
    """login_url は認証ルートが生成した同一オリジンの開始リンク。"""
    heading, message = _MESSAGES[state]
    next_target = _sanitize_next(login_url)
    if state == "denied":
        register_label = "別のメールアドレスで新規登録"
    else:
        register_label = "新規登録"
    register_link = (
        f'<a class="text-link" href="/auth/register?{urlencode({"next": next_target})}">'
        f'{_attr(register_label)}</a>'
    )
    content = _google_button(login_url) + register_link
    return _render(
        _load_template("monitor-login.html"),
        heading=_attr(heading),
        message=_attr(message),
        content=content,
    )


def render_register(target: str, csrf: str, *, restricted: bool = False,
                    error: str = "") -> bytes:
    """新規登録画面。target は return_target 済みの同一オリジン戻り先。"""
    error_block = f'<p class="form-error" role="alert">{_attr(error)}</p>' if error else ""
    hint_block = f'<p class="form-hint">{_REGISTER_HINT}</p>' if restricted else ""
    content = (
        f'<form class="auth-form" action="/auth/register" method="post">'
        f'<input type="hidden" name="csrf" value="{_attr(csrf)}">'
        f'<input type="hidden" name="next" value="{_attr(target)}">'
        f'{error_block}'
        f'<label for="email">メールアドレス</label>'
        f'<input type="email" id="email" name="email" required'
        f' autocomplete="email" inputmode="email">'
        f'{hint_block}'
        f'<button type="submit">Google で新規登録</button>'
        f'</form>'
        f'<p class="form-hint">または</p>'
        + _google_button("/auth/google/start?" + urlencode({"next": target}))
    )
    return _render(
        _load_template("monitor-login.html"),
        heading=_attr("新規登録"),
        message=_attr("利用を許可された Google アカウントを登録してください。"),
        content=content,
    )


def _provisioning_uri(seed: str) -> str:
    import pyotp
    return pyotp.TOTP(seed).provisioning_uri(name="モニター", issuer_name="AI Yori Murasaki")


def _seed_svg(uri: str) -> str:
    try:
        import qrcode
        from qrcode.image.svg import SvgPathFillImage
    except ImportError:
        return ""
    image = qrcode.make(uri, image_factory=SvgPathFillImage)
    buffer = BytesIO()
    image.save(buffer)
    svg = buffer.getvalue().decode("utf-8")
    if svg.startswith("<?xml"):
        svg = svg.split("?>", 1)[1]
    svg = svg.strip()
    return "data:image/svg+xml;charset=utf-8," + quote(svg, safe="")


def render_factor(stage: str, csrf: str, *, seed: str = "", error: str = "", target: str = "/") -> bytes:
    """多要素認証画面。stage は enroll / verify / recovery。"""
    heading, message = _FACTOR_STAGES[stage]
    mode = _FACTOR_MODES.get(stage, "app")
    retry = "retry" if error else ""
    alert = (f'<p class="form-error" id="{retry}" role="alert">{_attr(error)}</p>' if error else "")
    described = f' aria-describedby="{retry}"' if error else ""
    qr_block = ""
    if stage == "enroll" and seed:
        uri = _provisioning_uri(seed)
        svg_data = _seed_svg(uri)
        img = (f'<img src="{svg_data}" alt="認証アプリで読み取る QR コード" width="192" height="192">'
               if svg_data else "")
        qr_block = (
            f'<div class="qr-block">'
            f'<p class="form-hint">認証アプリで次のコードを読み取るか、シードを入力してください。</p>'
            f'{img}'
            f'<code class="seed">{_attr(seed)}</code>'
            f'</div>'
        )
    if stage == "recovery":
        code_label = "リカバリーコード"
        code_input = (f'<input type="text" id="code" name="code" maxlength="51"'
                      f' autocomplete="one-time-code" required{described}>')
    else:
        code_label = "確認コード"
        code_input = (f'<input type="text" id="code" name="code" inputmode="numeric"'
                      f' pattern="[0-9]{{6}}" maxlength="6" autocomplete="one-time-code" required{described}>')
    switch = ""
    if stage in ("verify", "recovery"):
        other = "recovery" if stage == "verify" else "app"
        label = "リカバリーコードで入力" if stage == "verify" else "認証アプリのコードで入力"
        switch = f'<a class="text-link" href="/auth/mfa?mode={other}">{label}</a>'
    elif stage == "enroll" and not seed:
        switch = f'<a class="text-link" href="{_attr(login_path(target))}">認証アプリの設定を最初からやり直す</a>'
    content = (
        f'{alert}'
        f'{qr_block}'
        f'<form class="auth-form" action="/auth/mfa" method="post">'
        f'<input type="hidden" name="csrf" value="{_attr(csrf)}">'
        f'<input type="hidden" name="mode" value="{_attr(mode)}">'
        f'<label for="code">{_attr(code_label)}</label>'
        f'{code_input}'
        f'<button type="submit">確認する</button>'
        f'</form>'
        f'{switch}'
    )
    return _render(
        _load_template("monitor-login.html"),
        heading=_attr(heading),
        message=_attr(message),
        content=content,
    )


def render_codes(codes: list[str], target: str) -> bytes:
    """リカバリーコード 10 個の一覧とダウンロード、保存後の遷移先を案内する。"""
    items = "".join(f'<li><code>{_attr(code)}</code></li>' for code in codes)
    data_url = "data:text/plain;charset=utf-8," + quote("\n".join(codes) + "\n", safe="")
    content = (
        f'<ol class="code-list">{items}</ol>'
        f'<a class="text-link" href="{data_url}" download="aym-recovery-codes.txt">'
        f'リカバリーコードをダウンロード</a>'
        f'<a class="text-link" href="{_attr(target)}">保存して先へ進む</a>'
    )
    return _render(
        _load_template("monitor-login.html"),
        heading=_attr("リカバリーコード"),
        message=_attr("保管用にコードを保存してから先へ進んでください。"),
        content=content,
    )


def add_logout(html: bytes, csrf_token: str) -> bytes:
    """ログイン済みの4画面に、サーバーが検証するフォームを置く。"""
    form = (
        '<form class="session-form" action="/auth/logout" method="post">'
        f'<input type="hidden" name="csrf" value="{escape(csrf_token, quote=True)}">'
        '<button type="submit">ログアウト</button></form>'
    )
    return html.replace(b"<!-- monitor-session -->", form.encode("utf-8"), 1)
