use crate::http::{BearerAuth, BoxError, HttpClient, HttpError, METADATA_HDR};
use bytes::Bytes;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{env, time::Duration};

const DEFAULT_META_HOST: &str = "metadata.google.internal";
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

pub fn regional_origin(region: &str) -> String {
    format!("https://{region}-firestore.googleapis.com")
}

#[derive(Deserialize)]
struct StringVal {
    #[serde(rename = "stringValue")]
    v: String,
}
#[derive(Deserialize, Default)]
struct JsonFields {
    j: Option<StringVal>,
}
#[derive(Deserialize)]
struct FsDoc {
    name: String,
    #[serde(default)]
    fields: JsonFields,
    #[serde(rename = "updateTime", default)]
    update_time: String,
}
#[derive(Deserialize)]
struct BatchItem {
    found: Option<FsDoc>,
}
#[derive(Deserialize)]
struct WriteResult {
    #[serde(rename = "updateTime", default)]
    update_time: String,
}
#[derive(Deserialize)]
struct CommitRes {
    #[serde(rename = "writeResults", default)]
    write_results: Vec<WriteResult>,
}

#[derive(Serialize)]
struct BatchGetReq<'a> {
    documents: &'a [String],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocJson {
    pub json: String,
    pub update_time: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precond<'a> {
    None,
    MustNotExist,
    UpdateTime(&'a str),
}

pub struct Firestore {
    http: HttpClient,
    root: String,
    batch_get_url: String,
    commit_url: String,
    auth: BearerAuth,
}

impl Firestore {
    pub async fn connect(database_id: &str) -> Result<Self, BoxError> {
        Self::connect_with_env(database_id, |k| env::var(k).ok()).await
    }

    pub async fn connect_with_env(
        database_id: &str,
        get: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, BoxError> {
        if let Some(host) = get("FIRESTORE_EMULATOR_HOST").filter(|s| !s.is_empty()) {
            let project = get("GOOGLE_CLOUD_PROJECT").unwrap_or_else(|| "local".into());
            return Ok(Self::for_endpoint(&format!("http://{host}"), &project, database_id));
        }
        let meta_host = get("GCE_METADATA_HOST")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_META_HOST.into());
        Self::connect_meta(database_id, &format!("http://{meta_host}/computeMetadata/v1"), None).await
    }

    pub async fn connect_meta(
        database_id: &str,
        meta_base: &str,
        origin_override: Option<&str>,
    ) -> Result<Self, BoxError> {
        let http = HttpClient::new(Some(HTTP_TIMEOUT));
        let (p_url, r_url) = (
            format!("{meta_base}/project/project-id"),
            format!("{meta_base}/instance/region"),
        );
        let (p_raw, r_raw) = tokio::try_join!(
            http.get_bytes(&p_url, &[METADATA_HDR]),
            http.get_bytes(&r_url, &[METADATA_HDR]),
        )?;
        let project = std::str::from_utf8(&p_raw)?.trim();
        let region = std::str::from_utf8(&r_raw)?
            .trim()
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("us-east1");
        let dynamic_origin = regional_origin(region);
        let auth = BearerAuth::metadata(format!("{meta_base}/instance/service-accounts/default/token"));
        Ok(Self::from_endpoint(
            http,
            origin_override.unwrap_or(&dynamic_origin),
            project,
            database_id,
            auth,
        ))
    }

    pub fn for_endpoint(origin: &str, project: &str, database_id: &str) -> Self {
        Self::with_bearer(origin, project, database_id, "owner")
    }

    pub fn with_bearer(origin: &str, project: &str, database_id: &str, token: &str) -> Self {
        Self::from_endpoint(
            HttpClient::new(Some(HTTP_TIMEOUT)),
            origin,
            project,
            database_id,
            BearerAuth::static_token(token),
        )
    }

    fn from_endpoint(
        http: HttpClient,
        origin: &str,
        project: &str,
        database_id: &str,
        auth: BearerAuth,
    ) -> Self {
        let root = format!("projects/{project}/databases/{database_id}/documents");
        let base = format!("{origin}/v1/{root}");
        Self {
            http,
            root,
            batch_get_url: format!("{base}:batchGet"),
            commit_url: format!("{base}:commit"),
            auth,
        }
    }

    pub fn root(&self) -> &str {
        &self.root
    }

    pub fn commit_url(&self) -> &str {
        &self.commit_url
    }

    pub fn meta_token_url(&self) -> Option<&str> {
        self.auth.metadata_url()
    }

    pub fn http(&self) -> &HttpClient {
        &self.http
    }

    async fn rpc<Req: Serialize, Res: DeserializeOwned>(
        &self,
        url: &str,
        req: &Req,
    ) -> Result<Res, HttpError> {
        let body = Bytes::from(serde_json::to_vec(req).expect("json"));
        let auth = self.auth.header(&self.http).await?;
        self.http
            .post_json(url, &[("authorization", &auth), ("content-type", "application/json")], body)
            .await
    }

    /// Fetches multiple documents by relative path (e.g. `["vw/auth", "vw/head"]`) in 1 single RPC,
    /// returning results in the exact requested order.
    pub async fn batch_get(&self, paths: &[&str]) -> Result<Vec<Option<DocJson>>, HttpError> {
        let names: Vec<String> = paths.iter().map(|p| format!("{}/{p}", self.root)).collect();
        let items: Vec<BatchItem> =
            self.rpc(&self.batch_get_url, &BatchGetReq { documents: &names }).await?;
        let mut out: Vec<Option<DocJson>> = vec![None; paths.len()];
        for item in items {
            if let Some(doc) = item.found
                && let Some(idx) = names.iter().position(|n| n == &doc.name)
                && let Some(sv) = doc.fields.j
            {
                out[idx] = Some(DocJson { json: sv.v, update_time: doc.update_time });
            }
        }
        Ok(out)
    }

    /// Atomically writes a JSON string field `j` to `path` guarded by `precond`, returning the new `updateTime`.
    pub async fn commit_doc(
        &self,
        path: &str,
        precond: Precond<'_>,
        json_val: &str,
    ) -> Result<String, HttpError> {
        let name = format!("{}/{path}", self.root);
        let mut write = serde_json::json!({
            "update": {
                "name": name,
                "fields": { "j": { "stringValue": json_val } }
            }
        });
        match precond {
            Precond::None => {}
            Precond::MustNotExist => {
                write["currentDocument"] = serde_json::json!({ "exists": false });
            }
            Precond::UpdateTime(ut) => {
                write["currentDocument"] = serde_json::json!({ "updateTime": ut });
            }
        }
        let res: CommitRes =
            self.rpc(&self.commit_url, &serde_json::json!({ "writes": [write] })).await?;
        Ok(res.write_results.into_iter().next().map(|w| w.update_time).unwrap_or_default())
    }
}
