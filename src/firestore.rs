use crate::http::{BoxError, HttpClient, HttpError, percent_encode};
use bytes::Bytes;
use serde::Deserialize;
use std::{env, sync::Arc, time::{Duration, Instant}};
use tokio::sync::Mutex;

const DEFAULT_META_HOST: &str = "metadata.google.internal";
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Deserialize)] pub struct IntVal { #[serde(rename = "integerValue")] pub v: String }
#[derive(Deserialize)] pub struct BoolVal { #[serde(rename = "booleanValue")] pub v: bool }
#[derive(Deserialize)] pub struct BytesVal { #[serde(rename = "bytesValue")] pub v: String }
#[derive(Deserialize, Default)] pub struct ReadFields { pub n: Option<IntVal>, pub l: Option<BoolVal>, pub b: Option<BytesVal> }
#[derive(Deserialize)] pub struct FsDoc { pub name: String, #[serde(default)] pub fields: ReadFields, #[serde(rename = "updateTime", default)] pub update_time: String }
#[derive(Deserialize)] struct TokenRes { access_token: String, expires_in: u64 }
#[derive(Deserialize)] struct ListRes { #[serde(default)] documents: Vec<FsDoc>, #[serde(rename = "nextPageToken", default)] next_page_token: String }
#[derive(Deserialize)] pub struct WriteResult { #[serde(rename = "updateTime", default)] pub update_time: String }
#[derive(Deserialize)] pub struct CommitRes { #[serde(rename = "writeResults", default)] pub write_results: Vec<WriteResult> }

enum Auth {
    Metadata { url: String, cache: Mutex<Option<(Arc<str>, Instant)>> },
    Static(Arc<str>),
}

pub struct Firestore {
    http: HttpClient,
    root: String,
    base: String,
    commit_url: String,
    auth: Auth,
}

impl Firestore {
    pub async fn connect(database_id: &str) -> Result<Self, BoxError> {
        Self::connect_with_env(database_id, |k| env::var(k).ok()).await
    }

    pub async fn connect_with_env(database_id: &str, get: impl Fn(&str) -> Option<String>) -> Result<Self, BoxError> {
        if let Some(host) = get("FIRESTORE_EMULATOR_HOST").filter(|s| !s.is_empty()) {
            let project = get("GOOGLE_CLOUD_PROJECT").unwrap_or_else(|| "local".into());
            return Ok(Self::for_endpoint(&format!("http://{host}"), &project, database_id));
        }
        let meta_host = get("GCE_METADATA_HOST").filter(|s| !s.is_empty()).unwrap_or_else(|| DEFAULT_META_HOST.into());
        Self::connect_meta(database_id, &format!("http://{meta_host}/computeMetadata/v1"), None).await
    }

    pub async fn connect_meta(database_id: &str, meta_base: &str, origin_override: Option<&str>) -> Result<Self, BoxError> {
        let http = HttpClient::new(Some(HTTP_TIMEOUT));
        let hdrs = [("metadata-flavor", "Google")];
        let (p_url, r_url) = (format!("{meta_base}/project/project-id"), format!("{meta_base}/instance/region"));
        let (p_raw, r_raw) = tokio::try_join!(http.get_bytes(&p_url, &hdrs), http.get_bytes(&r_url, &hdrs))?;
        let project = std::str::from_utf8(&p_raw)?.trim();
        let region = std::str::from_utf8(&r_raw)?.trim().rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or("us-east1");
        let dynamic_origin = format!("https://{region}-firestore.googleapis.com");
        Ok(Self::from_endpoint(
            http,
            origin_override.unwrap_or(&dynamic_origin),
            project,
            database_id,
            Auth::Metadata { url: format!("{meta_base}/instance/service-accounts/default/token"), cache: Mutex::new(None) },
        ))
    }

    pub fn for_endpoint(origin: &str, project: &str, database_id: &str) -> Self {
        Self::from_endpoint(HttpClient::new(Some(HTTP_TIMEOUT)), origin, project, database_id, Auth::Static(Arc::from("Bearer owner")))
    }

    fn from_endpoint(http: HttpClient, origin: &str, project: &str, database_id: &str, auth: Auth) -> Self {
        let root = format!("projects/{project}/databases/{database_id}/documents");
        let base = format!("{origin}/v1/{root}");
        let commit_url = format!("{base}:commit");
        Self { http, root, base, commit_url, auth }
    }

    pub fn root(&self) -> &str { &self.root }
    pub fn commit_url(&self) -> &str { &self.commit_url }

    #[inline]
    async fn auth_header(&self) -> Result<Arc<str>, HttpError> {
        match &self.auth {
            Auth::Static(t) => Ok(Arc::clone(t)),
            Auth::Metadata { url, cache } => {
                let mut g = cache.lock().await;
                if let Some((hdr, exp)) = g.as_ref()
                    && Instant::now().checked_duration_since(*exp).is_none()
                {
                    return Ok(Arc::clone(hdr));
                }
                let tr: TokenRes = self.http.get_json(url, &[("metadata-flavor", "Google")]).await?;
                let hdr: Arc<str> = Arc::from(format!("Bearer {}", tr.access_token));
                *g = Some((Arc::clone(&hdr), Instant::now() + Duration::from_secs(tr.expires_in.saturating_sub(60))));
                Ok(hdr)
            }
        }
    }

    /// Streams Firestore documents page-by-page without buffering all base64 payloads in memory.
    pub async fn list_each(&self, col: &str, mut on_doc: impl FnMut(FsDoc) -> Result<(), BoxError>) -> Result<(), BoxError> {
        let mut url = format!("{}/{col}?pageSize=300", self.base);
        let base_len = url.len();
        let mut page_token = String::new();
        loop {
            let auth = self.auth_header().await?;
            url.truncate(base_len);
            if !page_token.is_empty() {
                url.push_str("&pageToken=");
                percent_encode(&mut url, &page_token);
            }
            let page: ListRes = self.http.get_json(&url, &[("authorization", &auth)]).await?;
            for d in page.documents {
                on_doc(d)?;
            }
            if page.next_page_token.is_empty() { return Ok(()); }
            if page.next_page_token == page_token {
                return Err(Box::new(HttpError { status: 500, msg: "pagination loop".into() }));
            }
            page_token = page.next_page_token;
        }
    }

    pub async fn commit_raw(&self, body: Bytes) -> Result<CommitRes, HttpError> {
        let auth = self.auth_header().await?;
        self.http.post_json(&self.commit_url, &[("authorization", &auth), ("content-type", "application/json")], body).await
    }
}
