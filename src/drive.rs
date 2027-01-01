use crate::{
    crypto::random_bytes,
    http::{
        BearerAuth, GOOGLE_API_ORIGIN, GOOGLE_OAUTH_TOKEN_URL, HttpClient, HttpError, OAuthCreds,
        err500, percent_encode,
    },
};
use base64::engine::{Engine, general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use hyper::{Method, StatusCode, header::LOCATION};
use serde::Deserialize;
use std::io::Write as IoWrite;
use vw_core::{DEFAULT_RESUMABLE_CHUNK, MULTIPART_MAX_BYTES, resumable_chunk_end};

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct DriveFile {
    pub id: String,
    #[serde(rename = "createdTime", default)]
    pub created_time: String,
}

#[derive(Deserialize)]
struct IdRes {
    id: String,
}

#[derive(Deserialize)]
struct ListRes {
    #[serde(default)]
    files: Vec<DriveFile>,
    #[serde(rename = "nextPageToken", default)]
    next_page_token: String,
}

pub struct Drive {
    http: HttpClient,
    api_origin: String,
    parent: String,
    shared_drive: bool,
    multipart_limit: usize,
    resumable_chunk: usize,
    auth: BearerAuth,
}

impl Drive {
    fn new(
        http: HttpClient,
        api_origin: &str,
        parent: &str,
        shared_drive: bool,
        auth: BearerAuth,
    ) -> Self {
        Self {
            http,
            api_origin: api_origin.to_owned(),
            parent: parent.to_owned(),
            shared_drive,
            multipart_limit: MULTIPART_MAX_BYTES,
            resumable_chunk: DEFAULT_RESUMABLE_CHUNK,
            auth,
        }
    }

    /// Personal 15 GiB Google Drive `appDataFolder` via OAuth 2.0 refresh token.
    pub fn from_oauth(http: HttpClient, creds: OAuthCreds) -> Self {
        Self::from_oauth_endpoints(http, GOOGLE_API_ORIGIN, GOOGLE_OAUTH_TOKEN_URL, creds)
    }

    pub fn from_oauth_endpoints(
        http: HttpClient,
        api_origin: &str,
        token_url: &str,
        creds: OAuthCreds,
    ) -> Self {
        Self::new(http, api_origin, "appDataFolder", false, BearerAuth::oauth(token_url, creds))
    }

    /// Keyless Google Workspace Shared Drive via GCE Metadata Server token.
    pub fn from_shared_drive(http: HttpClient, meta_token_url: &str, folder_id: &str) -> Self {
        Self::from_shared_drive_origin(http, GOOGLE_API_ORIGIN, meta_token_url, folder_id)
    }

    pub fn from_shared_drive_origin(
        http: HttpClient,
        api_origin: &str,
        meta_token_url: &str,
        folder_id: &str,
    ) -> Self {
        Self::new(http, api_origin, folder_id, true, BearerAuth::metadata(meta_token_url))
    }

    /// Static-bearer constructor for local tests and mock Drive endpoints.
    pub fn for_endpoint(http: HttpClient, api_origin: &str, parent: &str, shared_drive: bool) -> Self {
        Self::new(http, api_origin, parent, shared_drive, BearerAuth::static_token("mock-drive"))
    }

    pub fn with_upload_limits(mut self, multipart_limit: usize, resumable_chunk: usize) -> Self {
        self.multipart_limit = multipart_limit;
        self.resumable_chunk = resumable_chunk;
        self
    }

    fn sd_amp(&self) -> &'static str {
        if self.shared_drive { "&supportsAllDrives=true" } else { "" }
    }

    fn upload_url(&self, kind: &str) -> String {
        format!(
            "{}/upload/drive/v3/files?uploadType={kind}&fields=id{}",
            self.api_origin,
            self.sd_amp()
        )
    }

    fn file_url(&self, file_id: &str, query: Option<&str>) -> String {
        let mut url = format!("{}/drive/v3/files/", self.api_origin);
        percent_encode(&mut url, file_id);
        if let Some(q) = query {
            url.push('?');
            url.push_str(q);
            url.push_str(self.sd_amp());
        } else if self.shared_drive {
            url.push_str("?supportsAllDrives=true");
        }
        url
    }

    /// Uploads an immutable encrypted blob (`multipart` <= `multipart_limit`, `resumable` above).
    pub async fn upload(&self, name: &str, data: &[u8]) -> Result<String, HttpError> {
        let meta = serde_json::json!({ "name": name, "parents": [&self.parent] }).to_string();
        if data.len() <= self.multipart_limit {
            self.upload_multipart(&meta, data).await
        } else {
            self.upload_resumable(&meta, data).await
        }
    }

    async fn upload_multipart(&self, meta: &str, data: &[u8]) -> Result<String, HttpError> {
        let boundary = URL_SAFE_NO_PAD.encode(random_bytes::<16>()?);
        let mut body = Vec::with_capacity(meta.len() + data.len() + 192);
        let _ = IoWrite::write_fmt(
            &mut body,
            format_args!(
                "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{meta}\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n"
            ),
        );
        body.extend_from_slice(data);
        let _ = IoWrite::write_fmt(&mut body, format_args!("\r\n--{boundary}--"));

        let url = self.upload_url("multipart");
        let ct = format!("multipart/related; boundary={boundary}");
        let auth = self.auth.header(&self.http).await?;
        let res: IdRes = self
            .http
            .post_json(&url, &[("authorization", &auth), ("content-type", &ct)], Bytes::from(body))
            .await?;
        Ok(res.id)
    }

    async fn upload_resumable(&self, meta: &str, data: &[u8]) -> Result<String, HttpError> {
        let init_url = self.upload_url("resumable");
        let total = data.len();
        let len_str = total.to_string();
        let auth = self.auth.header(&self.http).await?;
        let (status, headers, raw) = self
            .http
            .send_raw(
                Method::POST,
                &init_url,
                &[
                    ("authorization", &auth),
                    ("content-type", "application/json; charset=UTF-8"),
                    ("x-upload-content-type", "application/octet-stream"),
                    ("x-upload-content-length", &len_str),
                ],
                Bytes::from(meta.to_owned()),
            )
            .await?;
        if !status.is_success() {
            return Err(HttpError::from_status(status, &raw));
        }
        let session = headers
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| err500("missing resumable Location"))?
            .to_owned();

        let mut offset = 0usize;
        while let Some(end) = resumable_chunk_end(offset, total, self.resumable_chunk) {
            let range = format!("bytes {offset}-{}/{total}", end - 1);
            let (st, _, resp) = self
                .http
                .send_raw(
                    Method::PUT,
                    &session,
                    &[("content-range", &range), ("content-type", "application/octet-stream")],
                    Bytes::copy_from_slice(&data[offset..end]),
                )
                .await?;
            if end == total {
                if !st.is_success() {
                    return Err(HttpError::from_status(st, &resp));
                }
                let id_res: IdRes = serde_json::from_slice(&resp).map_err(err500)?;
                return Ok(id_res.id);
            }
            if st != StatusCode::PERMANENT_REDIRECT {
                return Err(HttpError::from_status(st, &resp));
            }
            offset = end;
        }
        Err(err500("resumable upload ended early"))
    }

    pub async fn download(&self, file_id: &str) -> Result<Bytes, HttpError> {
        let url = self.file_url(file_id, Some("alt=media"));
        let auth = self.auth.header(&self.http).await?;
        self.http.get_bytes(&url, &[("authorization", &auth)]).await
    }

    pub async fn delete(&self, file_id: &str) -> Result<(), HttpError> {
        let url = self.file_url(file_id, None);
        let auth = self.auth.header(&self.http).await?;
        let (st, raw) = self
            .http
            .send_status(Method::DELETE, &url, &[("authorization", &auth)], Bytes::new())
            .await?;
        if st.is_success() || st == StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(HttpError::from_status(st, &raw))
        }
    }

    /// Lists file IDs + creation times for periodic orphan GC (`should_sweep_orphans`).
    pub async fn list_files(&self) -> Result<Vec<DriveFile>, HttpError> {
        let mut base = format!(
            "{}/drive/v3/files?fields=nextPageToken,files(id,createdTime)&pageSize=1000",
            self.api_origin
        );
        if self.shared_drive {
            base.push_str("&supportsAllDrives=true&includeItemsFromAllDrives=true&q=");
            percent_encode(&mut base, &format!("'{}' in parents and trashed=false", self.parent));
        } else {
            base.push_str("&spaces=appDataFolder");
        }
        let mut out = Vec::new();
        let mut token = String::new();
        loop {
            let mut url = base.clone();
            if !token.is_empty() {
                url.push_str("&pageToken=");
                percent_encode(&mut url, &token);
            }
            let auth = self.auth.header(&self.http).await?;
            let page: ListRes = self.http.get_json(&url, &[("authorization", &auth)]).await?;
            out.extend(page.files);
            if page.next_page_token.is_empty() {
                return Ok(out);
            }
            if page.next_page_token == token {
                return Err(err500("drive pagination loop"));
            }
            token = page.next_page_token;
        }
    }
}
