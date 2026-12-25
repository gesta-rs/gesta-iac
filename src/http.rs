//! Requests to a provider's API, for secret sources and key services: a timeout, retries, and
//! errors that hold no secret.
//!
//! ```ignore
//! let http = Http::new()?;
//! let request = Request::get(url("https://vault.example.com", &["v1", "secret", "bank"], &[])?)
//!     .header("X-Vault-Token", &token);
//! let answer = http.send(&request, |answer| answer.status() == 503).await?;
//! ```
//!
//! Requests run on the caller's tokio runtime. One that gets no answer is sent again, so send only
//! what may be repeated: reading, encrypting, decrypting, signing in.

use std::cell::RefCell;
use std::error::Error as _;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, Url};
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::secrets::redact;

/// How long one request may take, its answer included.
pub const TIMEOUT: Duration = Duration::from_secs(30);
/// How long connecting may take, within [`TIMEOUT`].
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a request is sent before its failure is final.
pub const TRIES: u32 = 5;
/// The wait before the second try. It doubles before each one after.
pub const FIRST_WAIT: Duration = Duration::from_millis(200);
/// The most characters of a service's own message an error shows.
pub const MAX_MESSAGE_CHARS: usize = 300;

/// Sends requests. It follows no redirect: a redirect would carry credentials to another address.
pub struct Http {
    client: reqwest::Client,
}

impl Http {
    /// A client that trusts the certificate authorities the platform trusts.
    pub fn new() -> Result<Self, String> {
        Self::build(reqwest::Client::builder())
    }

    /// A client that trusts the certificate authorities in `pem` too.
    pub fn trusting(pem: &[u8]) -> Result<Self, String> {
        let certificates = reqwest::Certificate::from_pem_bundle(pem).ok();
        let certificates = certificates.filter(|c| !c.is_empty());
        let certificates = certificates.ok_or("it holds no PEM certificate")?;
        Self::build(reqwest::Client::builder().tls_certs_merge(certificates))
    }

    fn build(builder: reqwest::ClientBuilder) -> Result<Self, String> {
        let client = builder
            .timeout(TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("gesta-iac/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("cannot make an HTTP client: {}", chain(&e)))?;
        Ok(Self { client })
    }

    /// Send `request` and return its answer, whatever its status. No answer, and one `transient`
    /// accepts, are retried: [`TRIES`] in all, waiting [`FIRST_WAIT`] and then twice as long each
    /// time. The last transient answer is returned like any other. An error says what was asked
    /// and why nothing answered.
    pub async fn send(
        &self,
        request: &Request,
        transient: impl Fn(&Answer) -> bool,
    ) -> Result<Answer, String> {
        let mut wait = FIRST_WAIT;
        let mut tries = 1;
        loop {
            let last = tries >= TRIES;
            match self.once(request).await {
                Ok(answer) if last || !transient(&answer) => return Ok(answer),
                Err(why) if last => return Err(why),
                _ => {}
            }
            tokio::time::sleep(wait).await;
            wait *= 2;
            tries += 1;
        }
    }

    async fn once(&self, request: &Request) -> Result<Answer, String> {
        let url = Url::parse(&request.url).map_err(|e| format!("a URL is not valid: {e}"))?;
        // An address without the name and password a URL may hold.
        let origin = url.origin().ascii_serialization();
        let no_answer = |e: reqwest::Error| {
            let why = chain(&e.without_url());
            redact(&format!("{} got no answer from {origin}: {why}", request.name))
        };
        let mut headers = HeaderMap::new();
        for (name, value) in &request.headers {
            let name = HeaderName::from_bytes(name.as_bytes());
            let value = HeaderValue::from_str(value);
            let (Ok(name), Ok(mut value)) = (name, value) else {
                return Err(format!("{} has a header HTTP cannot carry", request.name));
            };
            value.set_sensitive(true);
            headers.insert(name, value);
        }
        let sent = self
            .client
            .request(request.method.clone(), url)
            .headers(headers)
            .body(request.body.to_vec())
            .send()
            .await
            .map_err(no_answer)?;
        let (status, headers) = (sent.status().as_u16(), sent.headers().clone());
        let body = Zeroizing::new(sent.bytes().await.map_err(no_answer)?.to_vec());
        Ok(Answer { name: request.name.clone(), status, headers, body })
    }
}

/// An error and what caused it: reqwest's own text says only that sending failed.
fn chain(error: &reqwest::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text = format!("{text}: {cause}");
        source = cause.source();
    }
    text
}

/// The URL of `segments` under `base`, with `query`. Each segment is escaped whole, so a name with
/// a `/` or a `?` in it cannot reach another path. An error does not quote `base`, which may hold a
/// password: the caller says where it came from.
pub fn url(base: &str, segments: &[&str], query: &[(&str, &str)]) -> Result<String, String> {
    let mut url = Url::parse(base).map_err(|e| format!("the address is not a URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("the address is not an http or https URL".into());
    }
    if segments.iter().any(|s| matches!(*s, "" | "." | "..")) {
        return Err("a path cannot have an empty, \".\" or \"..\" segment".into());
    }
    match url.path_segments_mut() {
        Ok(mut path) => path.pop_if_empty().extend(segments),
        Err(()) => return Err("the address is not one a path can follow".into()),
    };
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(query);
    }
    Ok(url.into())
}

/// `pairs` as an `application/x-www-form-urlencoded` body.
pub fn form(pairs: &[(&str, &str)]) -> String {
    // A URL's query is encoded as a form is.
    let Ok(mut url) = Url::parse("form:") else { return String::new() };
    url.query_pairs_mut().extend_pairs(pairs);
    url.query().unwrap_or_default().to_owned()
}

/// One request.
#[derive(Clone)]
pub struct Request {
    method: Method,
    url: String,
    headers: Vec<(String, String)>,
    body: Zeroizing<Vec<u8>>,
    name: String,
}

impl Request {
    pub fn get(url: impl Into<String>) -> Self {
        Self::new(Method::GET, url.into(), Vec::new())
    }

    pub fn post(url: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        Self::new(Method::POST, url.into(), body.into())
    }

    fn new(method: Method, url: String, body: Vec<u8>) -> Self {
        let path = Url::parse(&url).map(|u| u.path().to_owned()).unwrap_or_default();
        let name = format!("{method} {path}");
        Self { method, url, headers: Vec::new(), body: Zeroizing::new(body), name }
    }

    /// Set a header. Its value never appears in an error.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// `Authorization: Bearer {token}`.
    pub fn bearer(self, token: &str) -> Self {
        self.header("authorization", &format!("Bearer {token}"))
    }

    /// What errors call it, instead of its method and path.
    pub fn named(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }
}

/// What a service answered.
pub struct Answer {
    name: String,
    status: u16,
    headers: HeaderMap,
    body: Zeroizing<Vec<u8>>,
}

impl Answer {
    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)?.to_str().ok()
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The body read as JSON. The error never says more than that it could not be: serde's own
    /// text can quote a value.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, String> {
        serde_json::from_slice(&self.body)
            .map_err(|_| format!("the answer to {} is not the expected JSON", self.name))
    }

    /// An error for this answer, with the service's own `message` on one line: at most
    /// [`MAX_MESSAGE_CHARS`] of it, with every secret the run has read hidden.
    pub fn error(&self, message: &str) -> String {
        let status = reqwest::StatusCode::from_u16(self.status).ok();
        let reason = status.and_then(|s| s.canonical_reason()).unwrap_or_default();
        // Hidden first: half a secret at the cut would not be found.
        let message = redact(message);
        let message = message.split_whitespace().collect::<Vec<_>>().join(" ");
        let message: String = message.chars().take(MAX_MESSAGE_CHARS).collect();
        let message = if message.is_empty() { "no message".into() } else { message };
        format!("{} answered {} {reason}: {message}", self.name, self.status)
    }
}

/// A credential a run signed in for. It is kept until a service refuses it, and then obtained
/// again once: nothing has to know how long it lasts.
pub struct SignIn<T> {
    kept: RefCell<Option<T>>,
}

impl<T> Default for SignIn<T> {
    fn default() -> Self {
        Self { kept: RefCell::new(None) }
    }
}

impl<T: Clone> SignIn<T> {
    /// What `call` answers with the credential kept, or with one `obtain` gets. If the answer
    /// `refused` it, another is obtained and `call` is made once more, for good. If no other can be
    /// had, the error says what refused the first: a login may work only once.
    pub async fn call(
        &self,
        obtain: impl AsyncFn() -> Result<T, String>,
        call: impl AsyncFn(&T) -> Result<Answer, String>,
        refused: impl Fn(&Answer) -> bool,
    ) -> Result<Answer, String> {
        let kept = self.kept.borrow().clone();
        let credential = match kept {
            Some(credential) => credential,
            None => self.keep(obtain().await?),
        };
        let answer = call(&credential).await?;
        if !refused(&answer) {
            return Ok(answer);
        }
        self.kept.replace(None);
        let again = obtain().await.map_err(|why| {
            let (name, status) = (&answer.name, answer.status);
            format!("{name} answered {status}, and signing in again failed: {why}")
        })?;
        call(&self.keep(again)).await
    }

    fn keep(&self, credential: T) -> T {
        self.kept.replace(Some(credential.clone()));
        credential
    }
}
