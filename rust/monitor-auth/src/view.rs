use pyo3::exceptions::PyKeyError;
use pyo3::prelude::*;

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

#[pyfunction]
fn codes_content(codes: Vec<String>, target: &str, data_url: &str) -> String {
    let items: String = codes
        .iter()
        .map(|code| format!("<li><code>{}</code></li>", esc(code)))
        .collect();
    format!(
        "<ol class=\"code-list\">{items}</ol>\
         <a class=\"text-link\" href=\"{data_url}\" download=\"aym-recovery-codes.txt\">\
         リカバリーコードをダウンロード</a>\
         <a class=\"text-link\" href=\"{target}\">保存して先へ進む</a>",
        items = items,
        data_url = esc(data_url),
        target = esc(target),
    )
}

#[pyfunction]
fn register_content(
    target: &str,
    csrf: &str,
    restricted: bool,
    error: &str,
    google_button: &str,
) -> String {
    let error_block = if !error.is_empty() {
        format!(r#"<p class="form-error" role="alert">{}</p>"#, esc(error))
    } else {
        String::new()
    };
    let hint_block = if restricted {
        r#"<p class="form-hint">管理者が許可したドメインのメールアドレスを使ってください。</p>"#
            .to_owned()
    } else {
        String::new()
    };
    format!(
        concat!(
            r#"<form class="auth-form" action="/auth/register" method="post">"#,
            r#"<input type="hidden" name="csrf" value="{}">"#,
            r#"<input type="hidden" name="next" value="{}">"#,
            r#"{}"#,
            r#"<label for="email">メールアドレス</label>"#,
            r#"<input type="email" id="email" name="email" required"#,
            r#" autocomplete="email" inputmode="email">"#,
            r#"{}"#,
            r#"<button type="submit">Google で新規登録</button>"#,
            r#"</form>"#,
            r#"<p class="form-hint">または</p>"#,
            r#"{}"#
        ),
        esc(csrf),
        esc(target),
        error_block,
        hint_block,
        google_button
    )
}

fn factor_stages(stage: &str) -> Option<(&'static str, &'static str)> {
    match stage {
        "enroll" => Some((
            "認証アプリの登録",
            "スマートフォンの認証アプリにアカウントを追加してください。",
        )),
        "verify" => Some((
            "確認コードの入力",
            "認証アプリに表示される 6 桁のコードを入力してください。",
        )),
        "recovery" => Some((
            "リカバリーコードの入力",
            "保存済みのリカバリーコードを入力してください。コピーして貼り付けできます。",
        )),
        _ => None,
    }
}

fn factor_mode(stage: &str) -> &'static str {
    match stage {
        "enroll" => "enroll",
        "recovery" => "recovery",
        _ => "app",
    }
}

#[pyfunction]
fn factor_content(
    stage: &str,
    csrf: &str,
    seed: &str,
    error: &str,
    svg_data: &str,
    restart_url: &str,
) -> PyResult<(String, String, String)> {
    let (heading, message) = match factor_stages(stage) {
        Some(pair) => pair,
        None => return Err(PyKeyError::new_err(stage.to_string())),
    };

    let mode = factor_mode(stage);

    let retry = if error.is_empty() { "" } else { "retry" };
    let alert = if !error.is_empty() {
        format!(
            "<p class=\"form-error\" id=\"{}\" role=\"alert\">{}</p>",
            retry,
            esc(error)
        )
    } else {
        String::new()
    };
    let described = if !error.is_empty() {
        format!(" aria-describedby=\"{}\"", retry)
    } else {
        String::new()
    };

    let mut qr_block = String::new();
    if stage == "enroll" && !seed.is_empty() {
        let img = if !svg_data.is_empty() {
            format!(
                "<img src=\"{}\" alt=\"認証アプリで読み取る QR コード\" width=\"192\" height=\"192\">",
                esc(svg_data)
            )
        } else {
            String::new()
        };
        qr_block = format!(
            "<div class=\"qr-block\"><p class=\"form-hint\">認証アプリで次のコードを読み取るか、シードを入力してください。</p>{}<code class=\"seed\">{}</code></div>",
            img,
            esc(seed)
        );
    }

    let (code_label, code_input) = if stage == "recovery" {
        (
            "リカバリーコード",
            format!(
                "<input type=\"text\" id=\"code\" name=\"code\" maxlength=\"51\" autocomplete=\"one-time-code\" required{}>",
                described
            ),
        )
    } else {
        (
            "確認コード",
            format!(
                "<input type=\"text\" id=\"code\" name=\"code\" inputmode=\"numeric\" pattern=\"[0-9]{{6}}\" maxlength=\"6\" autocomplete=\"one-time-code\" required{}>",
                described
            ),
        )
    };

    let mut switch = String::new();
    if stage == "verify" || stage == "recovery" {
        let other = if stage == "verify" { "recovery" } else { "app" };
        let label = if stage == "verify" {
            "リカバリーコードで入力"
        } else {
            "認証アプリのコードで入力"
        };
        switch = format!(
            "<a class=\"text-link\" href=\"/auth/mfa?mode={}\">{}</a>",
            other,
            esc(label)
        );
    } else if stage == "enroll" && seed.is_empty() {
        switch = format!(
            "<a class=\"text-link\" href=\"{}\">認証アプリの設定を最初からやり直す</a>",
            esc(restart_url)
        );
    }

    let content = format!(
        "{}{}<form class=\"auth-form\" action=\"/auth/mfa\" method=\"post\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"mode\" value=\"{}\"><label for=\"code\">{}</label>{}<button type=\"submit\">確認する</button></form>{}",
        alert,
        qr_block,
        esc(csrf),
        esc(mode),
        esc(code_label),
        code_input,
        switch
    );

    Ok((esc(heading), esc(message), content))
}

pub(super) fn install(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(register_content, module)?)?;
    module.add_function(wrap_pyfunction!(factor_content, module)?)?;
    module.add_function(wrap_pyfunction!(codes_content, module)?)?;
    Ok(())
}
