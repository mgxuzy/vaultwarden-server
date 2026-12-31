use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response, StatusCode, Uri, body::Incoming, header::LOCATION};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use serde::de::DeserializeOwned;
use std::{fmt, future::Future, time::Duration};
use tokio::time::timeout;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub struct HttpError {
    pub status: u16,
    pub msg: String,
}
impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "HTTP {}: {}", self.status, self.msg) }
}
impl fmt::Debug for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
}
impl std::error::Error for HttpError {}

pub fn err500(e: impl fmt::Display) -> HttpError { HttpError { status: 500, msg: e.to_string() } }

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
    async fn timed<T, E: fmt::Display>(&self, fut: impl Future<Output = Result<T, E>>) -> Result<T, HttpError> {
        match self.timeout {
            Some(d) => timeout(d, fut).await.map_err(|_| HttpError { status: 504, msg: "timeout".into() })?.map_err(err500),
            None => fut.await.map_err(err500),
        }
    }

    #[inline]
    async fn send_once(&self, method: Method, url: &str, headers: &[(&str, &str)], body: Bytes) -> Result<Response<Incoming>, HttpError> {
        let mut b = Request::builder().method(method).uri(url);
        for &(k, v) in headers { b = b.header(k, v); }
        let req = b.body(Full::new(body)).map_err(err500)?;
        self.timed(self.inner.request(req)).await
    }

    pub async fn send_status(&self, method: Method, url: &str, headers: &[(&str, &str)], body: Bytes) -> Result<(StatusCode, Bytes), HttpError> {
        let res = self.send_once(method, url, headers, body).await?;
        let status = res.status();
        let collected = self.timed(res.into_body().collect()).await?;
        Ok((status, collected.to_bytes()))
    }

    /// Streams a GET response, following one 3xx redirect (stripping `Authorization` across hosts).
    pub async fn get_stream(&self, url: &str, headers: &[(&str, &str)]) -> Result<Incoming, HttpError> {
        let mut res = self.send_once(Method::GET, url, headers, Bytes::new()).await?;
        if res.status().is_redirection()
            && let Some(loc) = res.headers().get(LOCATION).and_then(|v| v.to_str().ok())
        {
            let same_host = url.parse::<Uri>().ok().and_then(|u| u.authority().cloned())
                == loc.parse::<Uri>().ok().and_then(|u| u.authority().cloned());
            let fwd: Vec<_> = headers.iter().copied()
                .filter(|(k, _)| same_host || !k.eq_ignore_ascii_case("authorization"))
                .collect();
            res = self.send_once(Method::GET, loc, &fwd, Bytes::new()).await?;
        }
        let status = res.status();
        if !status.is_success() {
            let msg = self.timed(res.into_body().collect()).await
                .map(|c| String::from_utf8_lossy(&c.to_bytes()).into_owned())
                .unwrap_or_default();
            return Err(HttpError { status: status.as_u16(), msg });
        }
        Ok(res.into_body())
    }

    pub async fn get_bytes(&self, url: &str, headers: &[(&str, &str)]) -> Result<Bytes, HttpError> {
        let body = self.get_stream(url, headers).await?;
        Ok(self.timed(body.collect()).await?.to_bytes())
    }

    pub async fn get_json<T: DeserializeOwned>(&self, url: &str, headers: &[(&str, &str)]) -> Result<T, HttpError> {
        let raw = self.get_bytes(url, headers).await?;
        serde_json::from_slice(&raw).map_err(err500)
    }

    pub async fn post_json<T: DeserializeOwned>(&self, url: &str, headers: &[(&str, &str)], body: Bytes) -> Result<T, HttpError> {
        let (status, raw) = self.send_status(Method::POST, url, headers, body).await?;
        if !status.is_success() {
            return Err(HttpError { status: status.as_u16(), msg: String::from_utf8_lossy(&raw).into_owned() });
        }
        serde_json::from_slice(&raw).map_err(err500)
    }
}
