//! The OIDC token a CI platform gives a job, to trade for a short-lived credential.
//!
//! ```ignore
//! let wanted = Wanted::new("VAULT_JWT").file("VAULT_JWT_FILE");
//! let oidc = Oidc::find(secrets, &wanted).ok_or("no OIDC token")?;
//! let token = oidc.token(&http).await?;
//! ```
//!
//! GitLab's `id_tokens`, CircleCI and Bitbucket put the token in a variable. GitHub Actions gives
//! a job an address to ask, when its workflow has `permissions: id-token: write`.

use serde::Deserialize;

use crate::http::{Http, Request};
use crate::secrets::{hide, setting};

/// The address GitHub Actions gives a job to ask for a token.
const GITHUB_URL: &str = "ACTIONS_ID_TOKEN_REQUEST_URL";
/// What a job sends that address to be let in.
const GITHUB_TOKEN: &str = "ACTIONS_ID_TOKEN_REQUEST_TOKEN";

/// Where a service looks for the token, in order: `token`, `file`, then GitHub Actions.
///
/// ```
/// use gesta_iac::oidc::{Oidc, Wanted};
///
/// let wanted = Wanted::new("AWS_WEB_IDENTITY_TOKEN")
///     .file("AWS_WEB_IDENTITY_TOKEN_FILE")
///     .audience("sts.amazonaws.com".to_owned());
/// assert!(Oidc::find(&|_| None, &wanted).is_none());
/// ```
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct Wanted<'a> {
    /// The variable holding the token itself: `INFISICAL_JWT`.
    pub token: &'a str,
    /// The variable naming a file that holds it: `AWS_WEB_IDENTITY_TOKEN_FILE`.
    pub file: Option<&'a str>,
    /// The audience to ask GitHub Actions for. `None` asks for GitHub's default, the address of
    /// the repository's owner.
    pub audience: Option<String>,
}

impl<'a> Wanted<'a> {
    /// The token in the variable `token`, or from GitHub Actions for its default audience.
    pub fn new(token: &'a str) -> Self {
        Self { token, file: None, audience: None }
    }

    /// Also look for a file, which the variable `variable` names.
    #[must_use]
    pub fn file(mut self, variable: &'a str) -> Self {
        self.file = Some(variable);
        self
    }

    /// Ask GitHub Actions for this audience.
    #[must_use]
    pub fn audience(mut self, audience: impl Into<Option<String>>) -> Self {
        self.audience = audience.into();
        self
    }
}

/// Where this run gets the token.
#[derive(Clone)]
pub struct Oidc(Source);

#[derive(Clone)]
enum Source {
    Token(String),
    File { var: String, path: String },
    GitHubActions { url: String, bearer: String, audience: Option<String> },
}

impl Oidc {
    /// Read the variables, and nothing else.
    pub fn find(secrets: &dyn Fn(&str) -> Option<String>, wanted: &Wanted<'_>) -> Option<Self> {
        if let Some(token) = secrets(wanted.token) {
            hide(&token);
            return Some(Self(Source::Token(token)));
        }
        if let Some(var) = wanted.file
            && let Some(path) = setting(secrets, var)
        {
            return Some(Self(Source::File { var: var.to_owned(), path }));
        }
        let (url, bearer) = (setting(secrets, GITHUB_URL)?, secrets(GITHUB_TOKEN)?);
        hide(&bearer);
        Some(Self(Source::GitHubActions { url, bearer, audience: wanted.audience.clone() }))
    }

    /// The token now. A file is read again and GitHub is asked again at every call, since a token
    /// lasts minutes.
    pub async fn token(&self, http: &Http) -> Result<String, String> {
        let token = match &self.0 {
            Source::Token(token) => token.clone(),
            Source::File { var, path } => std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read {path}, which {var} names: {e}"))?,
            Source::GitHubActions { url, bearer, audience } => {
                #[derive(Deserialize)]
                struct Token {
                    value: String,
                }
                let url = match audience {
                    Some(audience) => crate::http::url(url, &[], &[("audience", audience)])
                        .map_err(|e| format!("{GITHUB_URL}: {e}"))?,
                    None => url.clone(),
                };
                let request = Request::get(url).bearer(bearer).named("GitHub's OIDC token request");
                let transient = |status| status == 429 || status >= 500;
                let answer = http.send(&request, |a| transient(a.status())).await?;
                if !answer.is_success() {
                    let text = String::from_utf8_lossy(answer.body()).into_owned();
                    return Err(answer.error(&text));
                }
                answer.json::<Token>()?.value
            }
        };
        let token = token.trim().to_owned();
        if token.is_empty() {
            return Err("the OIDC token is empty".into());
        }
        hide(&token);
        Ok(token)
    }
}
