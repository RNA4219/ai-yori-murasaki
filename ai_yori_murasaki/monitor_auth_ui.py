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
    from ._monitor_auth import register_content
    content = register_content(target, csrf, restricted, error, _google_button(login_path(target)))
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
    from ._monitor_auth import factor_content
    svg = _seed_svg(_provisioning_uri(seed)) if stage == "enroll" and seed else ""
    heading, message, content = factor_content(stage, csrf, seed, error, svg, login_path(target))
    return _render(
        _load_template("monitor-login.html"),
        heading=_attr(heading),
        message=_attr(message),
        content=content,
    )


def render_codes(codes: list[str], target: str) -> bytes:
    """リカバリーコード 10 個の一覧とダウンロード、保存後の遷移先を案内する。"""
    from ._monitor_auth import codes_content
    data_url = "data:text/plain;charset=utf-8," + quote("\n".join(codes) + "\n", safe="")
    content = codes_content(codes, target, data_url)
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
