//! The shared HTTP client, the sign-in rule and the CI platform's OIDC token, against a fake
//! server.

use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use fake_http::{Lost, Reply, Server};
use gesta_iac::http::{self, Answer, Http, Request, SignIn, url};
use gesta_iac::oidc::{Oidc, Wanted};
use gesta_iac::secrets::{hide, redact, setting};
use serde_json::json;

fn ok() -> Reply {
    Reply::json(200, json!({ "ok": true }))
}

fn never(_: &Answer) -> bool {
    false
}

#[tokio::test]
async fn a_lost_answer_is_asked_for_again() {
    for lost in [Lost::Before, Lost::After] {
        let server = Server::start(|_| ok());
        server.lose(0, lost);
        server.lose(1, lost);
        let request = Request::post(format!("{}/x", server.url()), "body").header("X-A", "1");
        let answer = Http::new().unwrap().send(&request, never).await.unwrap();
        assert_eq!(answer.status(), 200, "{lost:?}");
        let seen = server.seen();
        assert_eq!(seen.len(), 3, "{lost:?}");
        assert!(seen.iter().all(|r| r.body == "body" && r.header("x-a") == Some("1")));
    }
}

#[tokio::test]
async fn a_server_that_stays_down_is_an_error_after_five_tries() {
    let server = Server::start(|_| ok());
    server.down(true);
    let address = server.url().replace("http://", "http://user:pass@");
    let started = Instant::now();
    let request = Request::get(format!("{address}/v1/x?key=query"));
    let error = Http::new().unwrap().send(&request, never).await.err().unwrap();
    assert_eq!(server.seen().len(), 5);
    assert!(started.elapsed().as_millis() >= 200 + 400 + 800 + 1600);
    let expected = format!("GET /v1/x got no answer from {}: ", server.url());
    assert!(error.starts_with(&expected), "{error}");
    assert!(!error.contains("pass") && !error.contains("query"), "{error}");
}

#[tokio::test]
async fn a_transient_answer_is_asked_for_again_and_any_other_is_returned() {
    let served = AtomicUsize::new(0);
    let server = Server::start(move |_| match served.fetch_add(1, Ordering::Relaxed) {
        0 => Reply::json(503, json!({})),
        _ => Reply::json(400, json!({ "message": "no" })),
    });
    let request = Request::get(server.url());
    let answer = Http::new().unwrap().send(&request, |a| a.status() == 503).await.unwrap();
    assert_eq!((answer.status(), server.seen().len()), (400, 2));
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let elsewhere = Server::start(|_| ok());
    let to = format!("{}/stolen", elsewhere.url());
    let server = Server::start(move |_| Reply::text(307, "text/plain", "").header("Location", &to));
    let request = Request::get(server.url()).header("X-Vault-Token", "a-token");
    let answer = Http::new().unwrap().send(&request, never).await.unwrap();
    assert_eq!(answer.status(), 307);
    assert!(elsewhere.seen().is_empty(), "a redirect carried a credential away");
}

#[tokio::test]
async fn errors_are_short_and_hold_no_secret() {
    hide("a-secret-the-run-read");
    // The secret straddles the cut: hiding it must come first.
    let message = format!("{}a-secret-the-run-read{}", "x".repeat(290), "y".repeat(500));
    let server = Server::start(move |_| Reply::json(200, json!({ "message": message, "n": 4242 })));
    let answer = Http::new().unwrap().send(&Request::get(server.url()), never).await.unwrap();
    let message =
        answer.json::<serde_json::Value>().unwrap()["message"].as_str().unwrap().to_owned();
    let error = answer.error(&message);
    assert!(error.starts_with("GET / answered 200 OK: xxx"), "{error}");
    assert!(!error.contains("a-secret") && error.len() < 350, "{error}");
    assert_eq!(answer.error(" "), "GET / answered 200 OK: no message");
    assert_eq!(answer.error("1 error:\n\t* no\n"), "GET / answered 200 OK: 1 error: * no");

    #[derive(serde::Deserialize)]
    struct Other {
        #[allow(dead_code)]
        n: String,
    }
    let error = answer.json::<Other>().err().unwrap();
    assert_eq!(error, "the answer to GET / is not the expected JSON");
}

#[test]
fn urls_escape_each_segment_and_refuse_to_leave_the_path() {
    let url = |base: &str, segments: &[&str]| http::url(base, segments, &[]);
    assert_eq!(url("http://h/api/", &["v1", "a b"]).unwrap(), "http://h/api/v1/a%20b");
    assert_eq!(url("http://h", &["a/b?c#d"]).unwrap(), "http://h/a%2Fb%3Fc%23d");
    let query = http::url("http://h?a=1", &[], &[("b", "x&y")]).unwrap();
    assert_eq!(query, "http://h/?a=1&b=x%26y");
    for bad in ["", ".", ".."] {
        assert!(url("http://h", &["v1", bad]).is_err(), "{bad:?}");
    }
    for bad in ["vault.example.com", "file:///etc/passwd", "ftp://h", ""] {
        assert!(url(bad, &["v1"]).is_err(), "{bad:?}");
    }
    assert_eq!(http::form(&[("a b", "1&2"), ("c", "é+")]), "a+b=1%262&c=%C3%A9%2B");
}

#[test]
fn a_password_in_an_address_is_never_shown() {
    // The scheme left out, one HTTP is not sent over, and one that does not parse.
    let bad =
        ["ops:pa55-one@vault.example.com", "ftp://ops:pa55-one@host", "http://ops:pa55-one@["];
    for address in bad {
        let error = url(address, &["v1"], &[]).unwrap_err();
        assert!(error.starts_with("the address is not a"), "{error}");
        assert!(!error.contains("pa55-one"), "{error}");
    }

    // Read as a setting, an address with a password stays hidden, and any other is shown.
    let read = |value: &str| {
        hide(value);
        setting(&|_| Some(value.to_owned()), "VAULT_ADDR");
        redact(&format!("asking {value}"))
    };
    assert_eq!(read("https://ops:pa55-two@vault.example.com"), "asking [redacted]");
    assert_eq!(read("ops:pa55-three@vault.example.com"), "asking [redacted]");
    assert_eq!(read("https://vault.example.com:8200"), "asking https://vault.example.com:8200");
}

#[test]
fn a_certificate_file_that_holds_none_is_refused() {
    assert!(Http::trusting(b"").is_err());
    assert!(Http::trusting(b"not a certificate").is_err());
}

#[tokio::test]
async fn a_credential_is_kept_until_it_is_refused_and_replaced_once() {
    // The service accepts `t{n}` for n above what it has refused.
    let server = Server::start(|request| {
        let n: usize = request.bearer().unwrap()[1..].parse().unwrap();
        let accepts: usize = request.query["accepts"].parse().unwrap();
        Reply::json(if n >= accepts { 200 } else { 401 }, json!({}))
    });
    let (http, sign_in) = (Http::new().unwrap(), SignIn::default());
    let obtained = Cell::new(0);
    let call = async |accepts: usize| {
        let obtain = async || {
            obtained.set(obtained.get() + 1);
            Ok(format!("t{}", obtained.get()))
        };
        let send = async |token: &String| {
            let url = format!("{}/?accepts={accepts}", server.url());
            http.send(&Request::get(url).bearer(token), never).await
        };
        let answer = sign_in.call(obtain, send, |a| a.status() == 401).await.unwrap();
        (answer.status(), obtained.get())
    };
    assert_eq!(call(1).await, (200, 1));
    assert_eq!(call(1).await, (200, 1), "it signed in again for nothing");
    assert_eq!(call(2).await, (200, 2), "a refused credential was not replaced");
    assert_eq!(call(9).await, (401, 3), "it signed in more than once for one call");
}

#[tokio::test]
async fn a_sign_in_that_works_once_says_what_refused_the_first() {
    let server = Server::start(|_| Reply::json(403, json!({})));
    let (http, sign_in) = (Http::new().unwrap(), SignIn::default());
    let obtained = Cell::new(0);
    let obtain = async || {
        obtained.set(obtained.get() + 1);
        if obtained.get() == 1 { Ok("t".to_owned()) } else { Err("it was used".to_owned()) }
    };
    let send = async |_: &String| http.send(&Request::get(server.url()), never).await;
    let error = sign_in.call(obtain, send, |a| a.status() == 403).await.err().unwrap();
    assert_eq!(error, "GET / answered 403, and signing in again failed: it was used");
}

// ---- OIDC ---------------------------------------------------------------------------------

fn from<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    |key| vars.iter().find(|(k, _)| *k == key).map(|(_, v)| (*v).to_owned())
}

fn wanted(audience: Option<&str>) -> Wanted<'static> {
    Wanted::new("MY_JWT").file("MY_JWT_FILE").audience(audience.map(str::to_owned))
}

async fn token(vars: &[(&str, &str)], audience: Option<&str>) -> Option<Result<String, String>> {
    let oidc = Oidc::find(&from(vars), &wanted(audience))?;
    Some(oidc.token(&Http::new().unwrap()).await)
}

#[tokio::test]
async fn the_token_comes_from_the_variable_then_the_file_then_github() {
    let server = Server::start(|_| Reply::json(200, json!({ "value": "from-github", "count": 1 })));
    let url = format!("{}/token?api-version=2.0", server.url());
    let file = std::env::temp_dir().join(format!("gesta-oidc-{}", std::process::id()));
    std::fs::write(&file, "from-file\n").unwrap();
    let all = [
        ("MY_JWT", "from-variable"),
        ("MY_JWT_FILE", file.to_str().unwrap()),
        ("ACTIONS_ID_TOKEN_REQUEST_URL", url.as_str()),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "github-bearer"),
    ];
    assert_eq!(token(&all, None).await.unwrap().unwrap(), "from-variable");
    let oidc = Oidc::find(&from(&all[1..]), &wanted(None)).unwrap();
    let http = Http::new().unwrap();
    assert_eq!(oidc.token(&http).await.unwrap(), "from-file");
    // The platform renews the file, so it is read again.
    std::fs::write(&file, "renewed-file").unwrap();
    assert_eq!(oidc.token(&http).await.unwrap(), "renewed-file");
    std::fs::remove_file(&file).unwrap();
    let error = oidc.token(&http).await.unwrap_err();
    assert!(error.contains("which MY_JWT_FILE names"), "{error}");
    assert!(server.seen().is_empty());

    assert_eq!(token(&all[2..], Some("a&b")).await.unwrap().unwrap(), "from-github");
    assert_eq!(token(&all[2..], None).await.unwrap().unwrap(), "from-github");
    let seen = server.seen();
    assert_eq!(seen[0].bearer(), Some("github-bearer"));
    assert_eq!(seen[0].query["audience"], "a&b");
    assert_eq!(seen[0].query["api-version"], "2.0");
    assert!(!seen[1].query.contains_key("audience"));
    assert_eq!(
        redact("from-variable renewed-file from-github github-bearer"),
        ["[redacted]"; 4].join(" ")
    );

    // A job without the permission has neither variable, and half of them is not enough.
    assert!(token(&[], None).await.is_none());
    assert!(token(&all[2..3], None).await.is_none());
}

#[tokio::test]
async fn github_s_refusal_and_an_empty_token_are_errors() {
    let server = Server::start(|request| match request.path.as_str() {
        "/refused" => Reply::text(403, "text/plain", "no id-token permission for github-secret"),
        _ => Reply::json(200, json!({ "value": " " })),
    });
    let ask = async |path: &str| {
        let url = format!("{}{path}", server.url());
        let vars = [
            ("ACTIONS_ID_TOKEN_REQUEST_URL", url.as_str()),
            ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "github-secret"),
        ];
        token(&vars, None).await.unwrap().unwrap_err()
    };
    assert_eq!(
        ask("/refused").await,
        "GitHub's OIDC token request answered 403 Forbidden: no id-token permission for [redacted]"
    );
    assert_eq!(ask("/empty").await, "the OIDC token is empty");
}
