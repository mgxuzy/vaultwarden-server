use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Uri, body::Incoming, header::LOCATION,
};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fmt,
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::Mutex, time::timeout};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub const GOOGLE_API_ORIGIN: &str = "https://www.googleapis.com";
pub const GOOGLE_OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const METADATA_HDR: (&str, &str) = ("metadata-flavor", "Google");

pub struct HttpError {
    pub status: u16,
    pub msg: String,
}
impl HttpError {
    pub fn from_status(status: StatusCode, body: &[u8]) -> Self {
        Self { status: status.as_u16(), msg: String::from_utf8_lossy(body).into_owned() }
    }
}
impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HTTP {}: {}", self.status, self.msg)
    }
}
impl fmt::Debug for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
impl std::error::Error for HttpError {}

pub fn err500(e: impl fmt::Display) -> HttpError {
    HttpError { status: 500, msg: e.to_string() }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthCreds {
    pub client_id: String,
    pub client_secret: String,
    pub refresh_token: String,
}

#[derive(Deserialize)]
struct TokenRes {
    access_token: String,
    #[serde(default = "default_token_ttl")]
    expires_in: u64,
}
fn default_token_ttl() -> u64 {
    3600
}

/// Shared Bearer token cache reused by both Metadata Server and Google OAuth 2.0 refresh flows.
#[derive(Default)]
pub struct TokenCache(Mutex<Option<(Arc<str>, Instant)>>);

impl TokenCache {
    #[inline]
    pub async fn get_or_refresh<F, Fut>(&self, refresh: F) -> Result<Arc<str>, HttpError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(String, u64), HttpError>>,
    {
        let mut g = self.0.lock().await;
        if let Some((hdr, exp)) = g.as_ref()
            && Instant::now().checked_duration_since(*exp).is_none()
        {
            return Ok(Arc::clone(hdr));
        }
        let (tok, expires_in) = refresh().await?;
        let hdr: Arc<str> = Arc::from(format!("Bearer {tok}"));
        *g = Some((
            Arc::clone(&hdr),
            Instant::now() + Duration::from_secs(expires_in.saturating_sub(60)),
        ));
        Ok(hdr)
    }
}

/// Unified Bearer authentication provider shared across Firestore and Google Drive clients.
pub enum BearerAuth {
    Static(Arc<str>),
    Metadata { url: String, cache: TokenCache },
    OAuth { token_url: String, creds: OAuthCreds, cache: TokenCache },
}

impl BearerAuth {
    pub fn static_token(token: &str) -> Self {
        Self::Static(Arc::from(format!("Bearer {token}")))
    }

    pub fn metadata(url: impl Into<String>) -> Self {
        Self::Metadata { url: url.into(), cache: TokenCache::default() }
    }

    pub fn oauth(token_url: impl Into<String>, creds: OAuthCreds) -> Self {
        Self::OAuth { token_url: token_url.into(), creds, cache: TokenCache::default() }
    }

    pub fn metadata_url(&self) -> Option<&str> {
        match self {
            Self::Metadata { url, .. } => Some(url),
            _ => None,
        }
    }

    #[inline]
    pub async fn header(&self, http: &HttpClient) -> Result<Arc<str>, HttpError> {
        match self {
            Self::Static(t) => Ok(Arc::clone(t)),
            Self::Metadata { url, cache } => {
                cache
                    .get_or_refresh(|| async {
                        let tr: TokenRes = http.get_json(url, &[METADATA_HDR]).await?;
                        Ok((tr.access_token, tr.expires_in))
                    })
                    .await
            }
            Self::OAuth { token_url, creds, cache } => {
                cache
                    .get_or_refresh(|| async {
                        let body = form_encode(&[
                            ("grant_type", "refresh_token"),
                            ("client_id", &creds.client_id),
                            ("client_secret", &creds.client_secret),
                            ("refresh_token", &creds.refresh_token),
                        ]);
                        let tr: TokenRes = http
                            .post_json(
                                token_url,
                                &[("content-type", "application/x-www-form-urlencoded")],
                                Bytes::from(body),
                            )
                            .await?;
                        Ok((tr.access_token, tr.expires_in))
                    })
                    .await
            }
        }
    }
}

/// RFC 3986 query percent-encoding directly into `out` without intermediate allocations.
#[optimize(speed)]
pub fn percent_encode(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
}

/// Encodes `(key, value)` pairs as an RFC 3986 query string / `application/x-www-form-urlencoded` body.
pub fn form_encode(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (i, &(k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        percent_encode(&mut out, k);
        out.push('=');
        percent_encode(&mut out, v);
    }
    out
}

#[derive(Clone)]
pub struct HttpClient {
    inner: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    timeout: Option<Duration>,
}

impl HttpClient {
    pub fn new(timeout: Option<Duration>) -> Self {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_nodelay(true);
        let https = HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(rustls_graviola::default_provider())
            .expect("rustls graviola provider")
            .https_or_http()
            .enable_all_versions()
            .wrap_connector(http);
        Self { inner: Client::builder(TokioExecutor::new()).build(https), timeout }
    }

    #[inline]
    async fn timed<T, E: fmt::Display>(
        &self,
        fut: impl Future<Output = Result<T, E>>,
    ) -> Result<T, HttpError> {
        match self.timeout {
            Some(d) => timeout(d, fut)
                .await
                .map_err(|_| HttpError { status: 504, msg: "timeout".into() })?
                .map_err(err500),
            None => fut.await.map_err(err500),
        }
    }

    #[inline]
    async fn send_once(
        &self,
        method: Method,
        url: &str,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> Result<Response<Incoming>, HttpError> {
        let mut b = Request::builder().method(method).uri(url);
        for &(k, v) in headers {
            b = b.header(k, v);
        }
        let req = b.body(Full::new(body)).map_err(err500)?;
        self.timed(self.inner.request(req)).await
    }

    pub async fn send_raw(
        &self,
        method: Method,
        url: &str,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> Result<(StatusCode, HeaderMap, Bytes), HttpError> {
        let res = self.send_once(method, url, headers, body).await?;
        let (parts, incoming) = res.into_parts();
        let collected = self.timed(incoming.collect()).await?;
        Ok((parts.status, parts.headers, collected.to_bytes()))
    }

    pub async fn send_status(
        &self,
        method: Method,
        url: &str,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> Result<(StatusCode, Bytes), HttpError> {
        let (status, _, body) = self.send_raw(method, url, headers, body).await?;
        Ok((status, body))
    }

    /// Streams a GET response, following one 3xx redirect (stripping `Authorization` across hosts).
    pub async fn get_stream(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<Incoming, HttpError> {
        let mut res = self.send_once(Method::GET, url, headers, Bytes::new()).await?;
        if res.status().is_redirection()
            && let Some(loc) = res.headers().get(LOCATION).and_then(|v| v.to_str().ok())
        {
            let same_host = url.parse::<Uri>().ok().and_then(|u| u.authority().cloned())
                == loc.parse::<Uri>().ok().and_then(|u| u.authority().cloned());
            let fwd: Vec<_> = headers
                .iter()
                .copied()
                .filter(|(k, _)| same_host || !k.eq_ignore_ascii_case("authorization"))
                .collect();
            res = self.send_once(Method::GET, loc, &fwd, Bytes::new()).await?;
        }
        let status = res.status();
        if !status.is_success() {
            let raw = self
                .timed(res.into_body().collect())
                .await
                .map(|c| c.to_bytes())
                .unwrap_or_default();
            return Err(HttpError::from_status(status, &raw));
        }
        Ok(res.into_body())
    }

    pub async fn get_bytes(&self, url: &str, headers: &[(&str, &str)]) -> Result<Bytes, HttpError> {
        let body = self.get_stream(url, headers).await?;
        Ok(self.timed(body.collect()).await?.to_bytes())
    }

    pub async fn get_json<T: DeserializeOwned>(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<T, HttpError> {
        let raw = self.get_bytes(url, headers).await?;
        serde_json::from_slice(&raw).map_err(err500)
    }

    pub async fn post_json<T: DeserializeOwned>(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> Result<T, HttpError> {
        let (status, raw) = self.send_status(Method::POST, url, headers, body).await?;
        if !status.is_success() {
            return Err(HttpError::from_status(status, &raw));
        }
        serde_json::from_slice(&raw).map_err(err500)
    }
}
