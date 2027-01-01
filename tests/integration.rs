use base64::engine::{Engine, general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn,
};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Mutex, oneshot},
    time::sleep,
};
use vw_core::{FLAG_LZ4, FLAG_RAW, FRAME_HDR_LEN, FRAME_MIN_LEN, MAX_PREV_DBS, RESUMABLE_CHUNK_ALIGN};
use vw_run::{
    crypto,
    drive::Drive,
    firestore::{Firestore, Precond},
    http::{HttpClient, HttpError, OAuthCreds, TokenCache, err500, form_encode, percent_encode},
    proxy::{Config, State, serve_until},
    store::{AUTH_DOC, HEAD_DOC, Head, Store, utc_rfc3339},
};

const DOC_ROOT: &str = "projects/proj/databases/db/documents/";

#[derive(Clone)]
struct MockDoc {
    json: String,
    update_time: String,
}

struct MockFs {
    docs: BTreeMap<String, MockDoc>,
    commits: u64,
    batch_gets: u64,
    reverse_batch_order: bool,
    last_auth: String,
    fail_commit_status: Option<u16>,
    tick: AtomicU64,
}

impl MockFs {
    fn new() -> Self {
        Self {
            docs: BTreeMap::new(),
            commits: 0,
            batch_gets: 0,
            reverse_batch_order: false,
            last_auth: String::new(),
            fail_commit_status: None,
            tick: AtomicU64::new(1),
        }
    }

    fn next_time(&self) -> String {
        let n = self.tick.fetch_add(1, Ordering::Relaxed);
        format!("2026-12-31T12:00:{:02}.{:06}Z", (n / 1_000_000) % 60, n % 1_000_000)
    }
}

async fn start_mock_firestore() -> (String, Arc<Mutex<MockFs>>) {
    let db = Arc::new(Mutex::new(MockFs::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let db_srv = Arc::clone(&db);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let db = Arc::clone(&db_srv);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |r| mock_fs_handler(r, Arc::clone(&db))),
                    )
                    .await;
            });
        }
    });
    (format!("http://{addr}"), db)
}

fn json_res(status: StatusCode, val: Value) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(serde_json::to_vec(&val).unwrap())));
    *r.status_mut() = status;
    r
}

async fn mock_fs_handler(req: Request<Incoming>, db: Arc<Mutex<MockFs>>) -> Result<Response<Full<Bytes>>, !> {
    let path = req.uri().path().to_string();
    let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let method = req.method().clone();
    let body = req.into_body().collect().await.unwrap().to_bytes();

    let mut st = db.lock().await;
    st.last_auth = auth;

    if method == Method::POST && path.ends_with(":batchGet") {
        st.batch_gets += 1;
        let payload: Value = serde_json::from_slice(&body).unwrap();
        let req_docs = payload["documents"].as_array().unwrap();
        let mut items: Vec<Value> = req_docs
            .iter()
            .map(|d| {
                let name = d.as_str().unwrap();
                if let Some(doc) = st.docs.get(name) {
                    json!({
                        "found": {
                            "name": name,
                            "fields": { "j": { "stringValue": doc.json } },
                            "updateTime": doc.update_time
                        }
                    })
                } else {
                    json!({ "missing": name })
                }
            })
            .collect();
        if st.reverse_batch_order {
            items.reverse();
        }
        return Ok(json_res(StatusCode::OK, Value::Array(items)));
    }

    if method == Method::POST && path.ends_with(":commit") {
        if let Some(code) = st.fail_commit_status {
            return Ok(json_res(StatusCode::from_u16(code).unwrap(), json!({ "error": "injected" })));
        }
        let payload: Value = serde_json::from_slice(&body).unwrap();
        let writes = payload["writes"].as_array().unwrap();
        for w in writes {
            let name = w["update"]["name"].as_str().unwrap();
            if !name.starts_with(DOC_ROOT) {
                return Ok(json_res(StatusCode::BAD_REQUEST, json!({ "error": "bad root" })));
            }
            if let Some(pc) = w.get("currentDocument") {
                let existing = st.docs.get(name);
                if let Some(exists) = pc.get("exists").and_then(Value::as_bool)
                    && existing.is_some() != exists
                {
                    return Ok(json_res(StatusCode::BAD_REQUEST, json!({ "error": "FAILED_PRECONDITION" })));
                }
                if let Some(ut) = pc.get("updateTime").and_then(Value::as_str)
                    && existing.map(|d| d.update_time.as_str()) != Some(ut)
                {
                    return Ok(json_res(StatusCode::BAD_REQUEST, json!({ "error": "FAILED_PRECONDITION" })));
                }
            }
        }
        let mut results = Vec::with_capacity(writes.len());
        for w in writes {
            let upd = &w["update"];
            let name = upd["name"].as_str().unwrap().to_string();
            let j = upd["fields"]["j"]["stringValue"].as_str().unwrap().to_string();
            let ut = st.next_time();
            st.docs.insert(name, MockDoc { json: j, update_time: ut.clone() });
            results.push(json!({ "updateTime": ut }));
        }
        st.commits += 1;
        return Ok(json_res(StatusCode::OK, json!({ "writeResults": results })));
    }

    Ok(json_res(StatusCode::NOT_FOUND, json!({ "error": "not found" })))
}

#[derive(Clone)]
struct MockDriveFile {
    name: String,
    parent: String,
    data: Vec<u8>,
    created_time: String,
}

struct ResumableSession {
    name: String,
    parent: String,
    total: usize,
    buf: Vec<u8>,
}

struct MockDrive {
    files: BTreeMap<String, MockDriveFile>,
    sessions: HashMap<String, ResumableSession>,
    seq: u64,
    uploads: u64,
    downloads: u64,
    deletes: u64,
    lists: u64,
    last_auth: String,
    last_query: String,
    page_limit: usize,
    loop_pagination: bool,
    fail_upload_status: Option<u16>,
    fail_download_status: Option<u16>,
    fail_delete_status: Option<u16>,
    omit_resumable_location: bool,
    fail_resumable_chunk: Option<usize>,
    chunk_count: usize,
    origin: String,
}

impl MockDrive {
    fn new(origin: String) -> Self {
        Self {
            files: BTreeMap::new(),
            sessions: HashMap::new(),
            seq: 1,
            uploads: 0,
            downloads: 0,
            deletes: 0,
            lists: 0,
            last_auth: String::new(),
            last_query: String::new(),
            page_limit: 1000,
            loop_pagination: false,
            fail_upload_status: None,
            fail_download_status: None,
            fail_delete_status: None,
            omit_resumable_location: false,
            fail_resumable_chunk: None,
            chunk_count: 0,
            origin,
        }
    }

    fn insert_raw(&mut self, id: &str, data: Vec<u8>, created_time: &str) {
        self.files.insert(
            id.to_owned(),
            MockDriveFile {
                name: id.to_owned(),
                parent: "appDataFolder".into(),
                data,
                created_time: created_time.to_owned(),
            },
        );
    }
}

async fn start_mock_drive() -> (String, Arc<Mutex<MockDrive>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");
    let md = Arc::new(Mutex::new(MockDrive::new(origin.clone())));
    let md_srv = Arc::clone(&md);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let md = Arc::clone(&md_srv);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |r| mock_drive_handler(r, Arc::clone(&md))),
                    )
                    .await;
            });
        }
    });
    (origin, md)
}

fn parse_multipart(ct: &str, body: &[u8]) -> (Value, Vec<u8>) {
    let boundary = ct.split("boundary=").nth(1).unwrap().trim();
    assert_eq!(boundary.len(), 22, "expected 16-byte URL_SAFE_NO_PAD boundary");
    assert!(boundary.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    let delim = format!("--{boundary}").into_bytes();
    let pos1 = body.windows(delim.len()).position(|w| w == delim).unwrap() + delim.len();
    let rest1 = &body[pos1..];
    let sep1 = rest1.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let rest2 = &rest1[sep1 + 4..];
    let pos2 = rest2.windows(delim.len()).position(|w| w == delim).unwrap();
    let meta_raw = &rest2[..pos2 - 2];
    let meta: Value = serde_json::from_slice(meta_raw).unwrap();
    let rest3 = &rest2[pos2 + delim.len()..];
    let sep2 = rest3.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let rest4 = &rest3[sep2 + 4..];
    let end_delim = format!("\r\n--{boundary}--").into_bytes();
    let end = rest4.windows(end_delim.len()).position(|w| w == end_delim).unwrap();
    (meta, rest4[..end].to_vec())
}

async fn mock_drive_handler(req: Request<Incoming>, md: Arc<Mutex<MockDrive>>) -> Result<Response<Full<Bytes>>, !> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let ct = req.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let upload_len = req
        .headers()
        .get("x-upload-content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok());
    let content_range = req
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = req.into_body().collect().await.unwrap().to_bytes();

    let mut st = md.lock().await;
    if !auth.is_empty() {
        st.last_auth = auth;
    }
    st.last_query = query.clone();

    // Multipart upload
    if method == Method::POST && path == "/upload/drive/v3/files" && query.contains("uploadType=multipart") {
        if let Some(code) = st.fail_upload_status {
            return Ok(json_res(StatusCode::from_u16(code).unwrap(), json!({ "error": "upload failed" })));
        }
        let (meta, data) = parse_multipart(&ct, &body);
        let id = format!("drv-{}", st.seq);
        st.seq += 1;
        st.uploads += 1;
        let now = utc_rfc3339(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs());
        st.files.insert(
            id.clone(),
            MockDriveFile {
                name: meta["name"].as_str().unwrap_or("").to_owned(),
                parent: meta["parents"][0].as_str().unwrap_or("").to_owned(),
                data,
                created_time: now,
            },
        );
        return Ok(json_res(StatusCode::OK, json!({ "id": id })));
    }

    // Resumable upload initiation
    if method == Method::POST && path == "/upload/drive/v3/files" && query.contains("uploadType=resumable") {
        if let Some(code) = st.fail_upload_status {
            return Ok(json_res(StatusCode::from_u16(code).unwrap(), json!({ "error": "init failed" })));
        }
        let meta: Value = serde_json::from_slice(&body).unwrap();
        let sid = format!("sess-{}", st.seq);
        st.seq += 1;
        st.chunk_count = 0;
        st.sessions.insert(
            sid.clone(),
            ResumableSession {
                name: meta["name"].as_str().unwrap_or("").to_owned(),
                parent: meta["parents"][0].as_str().unwrap_or("").to_owned(),
                total: upload_len.unwrap(),
                buf: Vec::new(),
            },
        );
        let mut resp = Response::new(Full::new(Bytes::new()));
        if !st.omit_resumable_location {
            resp.headers_mut()
                .insert("location", format!("{}/resumable/{sid}", st.origin).parse().unwrap());
        }
        return Ok(resp);
    }

    // Resumable upload chunk PUT
    if method == Method::PUT && let Some(sid) = path.strip_prefix("/resumable/") {
        st.chunk_count += 1;
        let cnum = st.chunk_count;
        if st.fail_resumable_chunk == Some(cnum) {
            return Ok(json_res(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": "chunk failed" })));
        }
        let cr = content_range.unwrap();
        let range_part = cr.strip_prefix("bytes ").unwrap();
        let (span, total_s) = range_part.split_once('/').unwrap();
        let (start_s, end_s) = span.split_once('-').unwrap();
        let start: usize = start_s.parse().unwrap();
        let end: usize = end_s.parse().unwrap();
        let total: usize = total_s.parse().unwrap();
        assert_eq!(body.len(), end - start + 1);
        if end + 1 < total {
            assert_eq!(body.len() % RESUMABLE_CHUNK_ALIGN, 0, "non-final chunk must be 256 KiB aligned");
        }
        let sess = st.sessions.get_mut(sid).unwrap();
        assert_eq!(sess.buf.len(), start);
        assert_eq!(sess.total, total);
        sess.buf.extend_from_slice(&body);
        if sess.buf.len() < total {
            let mut r = Response::new(Full::new(Bytes::new()));
            *r.status_mut() = StatusCode::PERMANENT_REDIRECT;
            return Ok(r);
        }
        let done = st.sessions.remove(sid).unwrap();
        let id = format!("drv-{}", st.seq);
        st.seq += 1;
        st.uploads += 1;
        let now = utc_rfc3339(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs());
        st.files.insert(
            id.clone(),
            MockDriveFile { name: done.name, parent: done.parent, data: done.buf, created_time: now },
        );
        return Ok(json_res(StatusCode::OK, json!({ "id": id })));
    }

    // List files
    if method == Method::GET && path == "/drive/v3/files" {
        st.lists += 1;
        if st.loop_pagination {
            return Ok(json_res(StatusCode::OK, json!({ "files": [], "nextPageToken": "loop" })));
        }
        let mut start = 0usize;
        for kv in query.split('&') {
            if let Some(v) = kv.strip_prefix("pageToken=") {
                start = v.strip_prefix("p%2B").unwrap_or(v).parse().unwrap_or(0);
            }
        }
        let all: Vec<Value> = st
            .files
            .iter()
            .map(|(id, f)| json!({ "id": id, "createdTime": f.created_time }))
            .collect();
        let end = (start + st.page_limit).min(all.len());
        let mut resp = json!({ "files": &all[start.min(all.len())..end] });
        if end < all.len() {
            resp["nextPageToken"] = json!(format!("p+{end}"));
        }
        return Ok(json_res(StatusCode::OK, resp));
    }

    // Download or Delete single file
    if let Some(fid) = path.strip_prefix("/drive/v3/files/") {
        if method == Method::GET {
            if !query.split('&').any(|kv| kv == "alt=media") {
                return Ok(json_res(StatusCode::BAD_REQUEST, json!({ "error": "missing alt=media" })));
            }
            if let Some(code) = st.fail_download_status {
                return Ok(json_res(StatusCode::from_u16(code).unwrap(), json!({ "error": "dl failed" })));
            }
            st.downloads += 1;
            return Ok(match st.files.get(fid) {
                Some(f) => Response::new(Full::new(Bytes::from(f.data.clone()))),
                None => json_res(StatusCode::NOT_FOUND, json!({ "error": "not found" })),
            });
        }
        if method == Method::DELETE {
            if let Some(code) = st.fail_delete_status {
                return Ok(json_res(StatusCode::from_u16(code).unwrap(), json!({ "error": "del failed" })));
            }
            st.deletes += 1;
            return Ok(match st.files.remove(fid) {
                Some(_) => {
                    let mut r = Response::new(Full::new(Bytes::new()));
                    *r.status_mut() = StatusCode::NO_CONTENT;
                    r
                }
                None => json_res(StatusCode::NOT_FOUND, json!({ "error": "not found" })),
            });
        }
    }

    Ok(json_res(StatusCode::NOT_FOUND, json!({ "error": "unknown drive route" })))
}

struct TempDir(PathBuf);
impl std::ops::Deref for TempDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}
impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}
impl From<&TempDir> for PathBuf {
    fn from(d: &TempDir) -> Self {
        d.0.clone()
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(name: &str) -> TempDir {
    let p = std::env::temp_dir().join(format!("vw_run_v3_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    TempDir(p)
}

async fn pick_free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port()
}

fn test_config(
    vw_bin: PathBuf,
    data_dir: PathBuf,
    upstream_port: u16,
    signups_override: Option<bool>,
    fatal_code: Arc<AtomicI32>,
) -> Config {
    Config {
        vw_bin,
        web_vault: data_dir.join("empty-web-vault"),
        data_dir,
        upstream_port,
        signups_override,
        disable_web_vault: true,
        ip_header: Some("X-Forwarded-For".into()),
        on_fatal: Arc::new(move |code| {
            fatal_code.store(code, Ordering::SeqCst);
        }),
    }
}

async fn send_json(
    http: &HttpClient,
    method: Method,
    url: &str,
    extra: &[(&str, &str)],
    val: Value,
) -> (StatusCode, Bytes) {
    let mut hdrs = vec![("content-type", "application/json")];
    hdrs.extend_from_slice(extra);
    http.send_status(method, url, &hdrs, Bytes::from(serde_json::to_vec(&val).unwrap()))
        .await
        .unwrap()
}

#[test]
fn crypto_aead_compression_tampering_and_utc_formatter() {
    let k1 = crypto::random_bytes::<32>().unwrap();
    let k2 = crypto::random_bytes::<32>().unwrap();
    assert_ne!(k1, k2);
    assert_ne!(k1, [0u8; 32]);

    // Known SHA-256 vectors
    assert_eq!(
        crypto::sha256(b""),
        [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
            0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
        ]
    );
    assert_eq!(
        crypto::sha256(b"abc"),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
            0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
        ]
    );

    // Compressible payload with compress=true uses FLAG_LZ4 and strictly shrinks
    let big = vec![b'A'; 4096];
    let f_lz4 = crypto::seal(&k1, 7, 2, &big, true);
    assert_eq!(f_lz4[4], FLAG_LZ4);
    assert!(f_lz4.len() < 200);
    assert_eq!(crypto::open(&k1, &f_lz4).unwrap(), big);

    // Compressible payload with compress=false keeps FLAG_RAW
    let f_raw = crypto::seal(&k1, 7, 3, &big, false);
    assert_eq!(f_raw[4], FLAG_RAW);
    assert_eq!(f_raw.len(), big.len() + FRAME_MIN_LEN);
    assert_eq!(crypto::open(&k1, &f_raw).unwrap(), big);

    // Incompressible tiny payload with compress=true falls back to FLAG_RAW (zero expansion)
    let tiny = b"hi!";
    let f_tiny = crypto::seal(&k1, 7, 4, tiny, true);
    assert_eq!(f_tiny[4], FLAG_RAW);
    assert_eq!(crypto::open(&k1, &f_tiny).unwrap(), tiny);

    // Empty payload roundtrip
    let f_empty = crypto::seal(&k1, 1, 0, &[], true);
    assert_eq!(f_empty.len(), FRAME_MIN_LEN);
    assert_eq!(crypto::open(&k1, &f_empty).unwrap(), b"");

    // Tamper checks: wrong key, truncated, flipped header AAD, flipped ciphertext, flipped tag
    assert!(crypto::open(&k2, &f_lz4).is_err());
    assert!(crypto::open(&k1, &f_lz4[..FRAME_MIN_LEN - 1]).is_err());
    for pos in [0, 4, 5, FRAME_HDR_LEN, f_lz4.len() - 1] {
        let mut bad = f_lz4.clone();
        bad[pos] ^= 0x01;
        assert!(crypto::open(&k1, &bad).is_err(), "tamper at byte {pos} must fail");
    }

    // Corrupt LZ4 stream inside valid AEAD frame fails decompression
    let mut bad_lz4 = Vec::with_capacity(FRAME_HDR_LEN + 6 + 16);
    let hdr = vw_core::encode_header(FLAG_LZ4, 9, 1).unwrap();
    let nonce = vw_core::make_nonce(9, 1);
    bad_lz4.extend_from_slice(&hdr);
    bad_lz4.extend_from_slice(&[0xff, 0xff, 0xff, 0x00, 0x00, 0x00]); // bad size/stream
    let mut tag = [0u8; 16];
    graviola::aead::AesGcm::new(&k1).encrypt(&nonce, &hdr, &mut bad_lz4[FRAME_HDR_LEN..], &mut tag);
    bad_lz4.extend_from_slice(&tag);
    assert!(crypto::open(&k1, &bad_lz4).is_err());

    // utc_rfc3339 known dates (epoch, 400y leap, century non-leap, leap day, year boundary)
    assert_eq!(utc_rfc3339(0), "1970-01-01T00:00:00Z");
    assert_eq!(utc_rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    assert_eq!(utc_rfc3339(1_709_210_096), "2024-02-29T12:34:56Z");
    assert_eq!(utc_rfc3339(1_798_761_599), "2026-12-31T23:59:59Z");
    assert_eq!(utc_rfc3339(1_798_761_600), "2027-01-01T00:00:00Z");
    assert_eq!(utc_rfc3339(1_709_251_199), "2024-02-29T23:59:59Z");
    assert_eq!(utc_rfc3339(1_709_251_200), "2024-03-01T00:00:00Z");
    assert_eq!(utc_rfc3339(4_107_542_400), "2100-03-01T00:00:00Z");
    assert_eq!(utc_rfc3339(13_574_563_200), "2400-02-29T00:00:00Z");
}

#[tokio::test]
async fn http_client_token_cache_redirects_timeouts_and_errors() {
    let err = HttpError::from_status(StatusCode::CONFLICT, b"conflict");
    assert_eq!(format!("{err}"), "HTTP 409: conflict");
    assert_eq!(format!("{err:?}"), "HTTP 409: conflict");
    let e5 = err500("boom");
    assert_eq!(e5.status, 500);
    assert_eq!(e5.msg, "boom");

    let mut enc = String::new();
    percent_encode(&mut enc, "Az09-_.~ +/=%?");
    assert_eq!(enc, "Az09-_.~%20%2B%2F%3D%25%3F");
    assert_eq!(form_encode(&[]), "");
    assert_eq!(form_encode(&[("k", "v")]), "k=v");
    assert_eq!(form_encode(&[("a+b", "1/2"), ("c", "d=e")]), "a%2Bb=1%2F2&c=d%3De");

    // TokenCache: caches valid token, refreshes on ttl=0, propagates errors
    let cache = TokenCache::default();
    let hits = AtomicUsize::new(0);
    let t1 = cache.get_or_refresh(|| async { Ok((format!("a-{}", hits.fetch_add(1, Ordering::SeqCst)), 3600)) }).await.unwrap();
    let t2 = cache.get_or_refresh(|| async { Ok((format!("a-{}", hits.fetch_add(1, Ordering::SeqCst)), 3600)) }).await.unwrap();
    assert_eq!(&*t1, "Bearer a-0");
    assert_eq!(t1, t2);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let short = TokenCache::default();
    let s1 = short.get_or_refresh(|| async { Ok(("x1".into(), 0)) }).await.unwrap();
    let s2 = short.get_or_refresh(|| async { Ok(("x2".into(), 0)) }).await.unwrap();
    assert_eq!(&*s1, "Bearer x1");
    assert_eq!(&*s2, "Bearer x2");
    assert!(short.get_or_refresh(|| async { Err(HttpError { status: 401, msg: "bad".into() }) }).await.is_err());

    // Redirects, headers, timeouts, error status
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = l1.local_addr().unwrap();
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = l2.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l1.accept().await else { break };
            tokio::spawn(async move {
                let _ = http1::Builder::new().serve_connection(TokioIo::new(s), service_fn(move |req: Request<Incoming>| async move {
                    let resp = match req.uri().path() {
                        "/same-redir" => Response::builder()
                            .status(StatusCode::TEMPORARY_REDIRECT)
                            .header("location", format!("http://{a1}/echo"))
                            .body(Full::new(Bytes::new())).unwrap(),
                        "/cross-redir" => Response::builder()
                            .status(StatusCode::TEMPORARY_REDIRECT)
                            .header("location", format!("http://{a2}/echo"))
                            .body(Full::new(Bytes::new())).unwrap(),
                        "/echo" => {
                            let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("none");
                            let x = req.headers().get("x-keep").and_then(|v| v.to_str().ok()).unwrap_or("none");
                            Response::builder().header("x-resp", "ok").body(Full::new(Bytes::from(format!("auth={auth};x={x}")))).unwrap()
                        }
                        "/slow" => {
                            sleep(Duration::from_millis(200)).await;
                            Response::new(Full::new(Bytes::from_static(b"late")))
                        }
                        _ => Response::builder().status(StatusCode::FORBIDDEN).body(Full::new(Bytes::from_static(b"denied"))).unwrap(),
                    };
                    Ok::<_, !>(resp)
                })).await;
            });
        }
    });
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l2.accept().await else { break };
            tokio::spawn(async move {
                let _ = http1::Builder::new().serve_connection(TokioIo::new(s), service_fn(move |req: Request<Incoming>| async move {
                    let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("none");
                    let x = req.headers().get("x-keep").and_then(|v| v.to_str().ok()).unwrap_or("none");
                    Ok::<_, !>(Response::new(Full::new(Bytes::from(format!("auth={auth};x={x}")))))
                })).await;
            });
        }
    });

    let c = HttpClient::new(None);
    let hdrs = [("Authorization", "Bearer secret"), ("x-keep", "yes")];
    assert_eq!(c.get_bytes(&format!("http://{a1}/same-redir"), &hdrs).await.unwrap(), Bytes::from_static(b"auth=Bearer secret;x=yes"));
    assert_eq!(c.get_bytes(&format!("http://{a1}/cross-redir"), &hdrs).await.unwrap(), Bytes::from_static(b"auth=none;x=yes"));

    let (st, rh, rb) = c.send_raw(Method::GET, &format!("http://{a1}/echo"), &hdrs, Bytes::new()).await.unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rh.get("x-resp").unwrap(), "ok");
    assert_eq!(rb, Bytes::from_static(b"auth=Bearer secret;x=yes"));

    let e403 = c.get_bytes(&format!("http://{a1}/forbidden"), &[]).await.unwrap_err();
    assert_eq!(e403.status, 403);
    assert_eq!(e403.msg, "denied");

    let fast_timeout = HttpClient::new(Some(Duration::from_millis(30)));
    assert_eq!(fast_timeout.get_bytes(&format!("http://{a1}/slow"), &[]).await.unwrap_err().status, 504);
}

#[tokio::test]
async fn firestore_metadata_discovery_batch_get_and_cas_preconditions() {
    let token_hits = Arc::new(AtomicUsize::new(0));
    let region_resp = Arc::new(Mutex::new("projects/12345/regions/europe-west1".to_string()));
    let expires_in = Arc::new(AtomicU64::new(3600));

    let meta_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let meta_addr = meta_listener.local_addr().unwrap();
    let th = Arc::clone(&token_hits);
    let rr = Arc::clone(&region_resp);
    let exp = Arc::clone(&expires_in);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = meta_listener.accept().await else { break };
            let th = Arc::clone(&th);
            let rr = Arc::clone(&rr);
            let exp = Arc::clone(&exp);
            tokio::spawn(async move {
                let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service_fn(move |req: Request<Incoming>| {
                    let th = Arc::clone(&th);
                    let rr = Arc::clone(&rr);
                    let exp = Arc::clone(&exp);
                    async move {
                        assert_eq!(req.headers().get("Metadata-Flavor").and_then(|v| v.to_str().ok()), Some("Google"));
                        let path = req.uri().path();
                        let resp = if path.ends_with("/project/project-id") {
                            Response::new(Full::new(Bytes::from_static(b"my-proj")))
                        } else if path.ends_with("/instance/region") {
                            Response::new(Full::new(Bytes::from(rr.lock().await.clone())))
                        } else if path.ends_with("/token") {
                            let n = th.fetch_add(1, Ordering::SeqCst) + 1;
                            let ttl = exp.load(Ordering::SeqCst);
                            json_res(StatusCode::OK, json!({ "access_token": format!("tok-{n}"), "expires_in": ttl }))
                        } else {
                            json_res(StatusCode::NOT_FOUND, json!({}))
                        };
                        Ok::<_, !>(resp)
                    }
                })).await;
            });
        }
    });

    let emu_fs = Firestore::connect_with_env("db1", |k| match k {
        "FIRESTORE_EMULATOR_HOST" => Some("127.0.0.1:8080".into()),
        "GOOGLE_CLOUD_PROJECT" => Some("emu-proj".into()),
        _ => None,
    }).await.unwrap();
    assert_eq!(emu_fs.root(), "projects/emu-proj/databases/db1/documents");
    assert_eq!(emu_fs.commit_url(), "http://127.0.0.1:8080/v1/projects/emu-proj/databases/db1/documents:commit");
    assert_eq!(emu_fs.meta_token_url(), None);

    let meta_fs = Firestore::connect_with_env("db2", |k| match k {
        "FIRESTORE_EMULATOR_HOST" => Some(String::new()),
        "GCE_METADATA_HOST" => Some(meta_addr.to_string()),
        _ => None,
    }).await.unwrap();
    assert_eq!(meta_fs.root(), "projects/my-proj/databases/db2/documents");
    assert_eq!(meta_fs.commit_url(), "https://europe-west1-firestore.googleapis.com/v1/projects/my-proj/databases/db2/documents:commit");
    assert!(meta_fs.meta_token_url().unwrap().ends_with("/instance/service-accounts/default/token"));

    *region_resp.lock().await = String::new();
    let fallback_fs = Firestore::connect_meta("db2", &format!("http://{meta_addr}/computeMetadata/v1"), None).await.unwrap();
    assert_eq!(fallback_fs.commit_url(), "https://us-east1-firestore.googleapis.com/v1/projects/my-proj/databases/db2/documents:commit");

    // Token caching + out-of-order batch_get + Precond::None / MustNotExist / UpdateTime
    let (fs_origin, mock) = start_mock_firestore().await;
    let cached_fs = Firestore::connect_meta("db", &format!("http://{meta_addr}/computeMetadata/v1"), Some(&fs_origin)).await.unwrap();
    let docs = cached_fs.batch_get(&[AUTH_DOC, HEAD_DOC]).await.unwrap();
    assert_eq!(docs, vec![None, None]);
    assert_eq!(mock.lock().await.last_auth, "Bearer tok-1");
    cached_fs.batch_get(&[HEAD_DOC]).await.unwrap();
    assert_eq!(token_hits.load(Ordering::SeqCst), 1);

    // Expiring token refreshes
    expires_in.store(0, Ordering::SeqCst);
    let exp_fs = Firestore::connect_meta("db", &format!("http://{meta_addr}/computeMetadata/v1"), Some(&fs_origin)).await.unwrap();
    exp_fs.batch_get(&[HEAD_DOC]).await.unwrap();
    assert_eq!(mock.lock().await.last_auth, "Bearer tok-2");
    exp_fs.batch_get(&[HEAD_DOC]).await.unwrap();
    assert_eq!(mock.lock().await.last_auth, "Bearer tok-3");

    // Preconditions + reversed batchGet response ordering
    let fs = Firestore::for_endpoint(&fs_origin, "proj", "db");
    let ut_auth = fs.commit_doc(AUTH_DOC, Precond::None, r#"{"k":"v1"}"#).await.unwrap();
    assert!(!ut_auth.is_empty());
    let _ = fs.commit_doc(AUTH_DOC, Precond::None, r#"{"k":"v2"}"#).await.unwrap();
    let ut1 = fs.commit_doc(HEAD_DOC, Precond::MustNotExist, r#"{"epoch":1}"#).await.unwrap();
    assert_eq!(fs.commit_doc(HEAD_DOC, Precond::MustNotExist, r#"{"epoch":2}"#).await.unwrap_err().status, 400);
    let ut2 = fs.commit_doc(HEAD_DOC, Precond::UpdateTime(&ut1), r#"{"epoch":2}"#).await.unwrap();
    assert_ne!(ut1, ut2);
    assert_eq!(fs.commit_doc(HEAD_DOC, Precond::UpdateTime(&ut1), r#"{"epoch":3}"#).await.unwrap_err().status, 400);

    mock.lock().await.reverse_batch_order = true;
    let got = fs.batch_get(&[AUTH_DOC, HEAD_DOC]).await.unwrap();
    assert_eq!(got[0].as_ref().unwrap().json, r#"{"k":"v2"}"#);
    assert_eq!(got[1].as_ref().unwrap().json, r#"{"epoch":2}"#);
    assert_eq!(got[1].as_ref().unwrap().update_time, ut2);
}

#[tokio::test]
async fn drive_oauth_shared_drive_multipart_resumable_delete_and_list() {
    let (drive_origin, md) = start_mock_drive().await;

    // Mock OAuth token server + GCE metadata server
    let oauth_hits = Arc::new(AtomicUsize::new(0));
    let meta_hits = Arc::new(AtomicUsize::new(0));
    let auth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_addr = auth_listener.local_addr().unwrap();
    let oh = Arc::clone(&oauth_hits);
    let mh = Arc::clone(&meta_hits);
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = auth_listener.accept().await else { break };
            let oh = Arc::clone(&oh);
            let mh = Arc::clone(&mh);
            tokio::spawn(async move {
                let _ = http1::Builder::new().serve_connection(TokioIo::new(s), service_fn(move |req: Request<Incoming>| {
                    let oh = Arc::clone(&oh);
                    let mh = Arc::clone(&mh);
                    async move {
                        let path = req.uri().path().to_string();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let resp = if path == "/oauth/token" {
                            let s = std::str::from_utf8(&body).unwrap();
                            assert!(s.contains("grant_type=refresh_token"));
                            assert!(s.contains("client_id=cid%2B1"));
                            assert!(s.contains("client_secret=sec%2F2"));
                            assert!(s.contains("refresh_token=ref%3D3"));
                            let n = oh.fetch_add(1, Ordering::SeqCst) + 1;
                            json_res(StatusCode::OK, json!({ "access_token": format!("oa-{n}"), "expires_in": 3600 }))
                        } else if path == "/meta/token" {
                            let n = mh.fetch_add(1, Ordering::SeqCst) + 1;
                            json_res(StatusCode::OK, json!({ "access_token": format!("md-{n}") }))
                        } else {
                            json_res(StatusCode::NOT_FOUND, json!({}))
                        };
                        Ok::<_, !>(resp)
                    }
                })).await;
            });
        }
    });

    // 1. OAuth appDataFolder: multipart + resumable + download + delete + 404 delete + error paths
    let drv = Drive::from_oauth_endpoints(
        HttpClient::new(None),
        &drive_origin,
        &format!("http://{auth_addr}/oauth/token"),
        OAuthCreds { client_id: "cid+1".into(), client_secret: "sec/2".into(), refresh_token: "ref=3".into() },
    ).with_upload_limits(1024, RESUMABLE_CHUNK_ALIGN);

    let small = b"small-multipart-payload";
    let id1 = drv.upload("small.vwd", small).await.unwrap();
    assert_eq!(md.lock().await.last_auth, "Bearer oa-1");
    assert_eq!(md.lock().await.files[&id1].parent, "appDataFolder");
    assert_eq!(md.lock().await.files[&id1].name, "small.vwd");
    assert_eq!(&drv.download(&id1).await.unwrap()[..], small);
    assert_eq!(oauth_hits.load(Ordering::SeqCst), 1, "OAuth token must be cached");

    // Resumable upload across 3 chunks (2 * 256 KiB + trailing 75 KiB)
    let large: Vec<u8> = (0..(2 * RESUMABLE_CHUNK_ALIGN + 75_000)).map(|i| (i * 31 % 251) as u8).collect();
    let id2 = drv.upload("large.vwd", &large).await.unwrap();
    assert_eq!(md.lock().await.chunk_count, 3);
    assert_eq!(&drv.download(&id2).await.unwrap()[..], &large[..]);

    // Delete existing + idempotent 404 + error 500
    drv.delete(&id1).await.unwrap();
    assert!(!md.lock().await.last_query.contains("supportsAllDrives"));
    drv.delete(&id1).await.unwrap(); // 404 is Ok(())
    md.lock().await.fail_delete_status = Some(500);
    assert_eq!(drv.delete(&id2).await.unwrap_err().status, 500);
    md.lock().await.fail_delete_status = None;

    // Resumable error paths: init failure, missing Location, mid-chunk failure, final-chunk failure
    md.lock().await.fail_upload_status = Some(503);
    assert_eq!(drv.upload("f.vwd", &large).await.unwrap_err().status, 503);
    md.lock().await.fail_upload_status = None;

    md.lock().await.omit_resumable_location = true;
    assert_eq!(drv.upload("f.vwd", &large).await.unwrap_err().status, 500);
    md.lock().await.omit_resumable_location = false;

    md.lock().await.fail_resumable_chunk = Some(1);
    assert_eq!(drv.upload("f.vwd", &large).await.unwrap_err().status, 500);
    assert_eq!(md.lock().await.chunk_count, 1, "chunk 1 error must abort before sending chunk 2");
    md.lock().await.fail_resumable_chunk = Some(3);
    assert_eq!(drv.upload("f.vwd", &large).await.unwrap_err().status, 500);
    md.lock().await.fail_resumable_chunk = None;

    // Paginated list_files + loop guard
    let id3 = drv.upload("third.vwd", b"3").await.unwrap();
    let id4 = drv.upload("fourth.vwd", b"4").await.unwrap();
    md.lock().await.page_limit = 1;
    let listed = drv.list_files().await.unwrap();
    assert_eq!(listed.len(), 3); // id2, id3, id4
    assert!(md.lock().await.last_query.contains("spaces=appDataFolder"));

    md.lock().await.loop_pagination = true;
    assert!(drv.list_files().await.unwrap_err().msg.contains("pagination loop"));
    md.lock().await.loop_pagination = false;
    md.lock().await.page_limit = 1000;

    // 2. Keyless Shared Drive mode (Metadata token + supportsAllDrives=true)
    let sd = Drive::from_shared_drive_origin(
        HttpClient::new(None),
        &drive_origin,
        &format!("http://{auth_addr}/meta/token"),
        "folder-xyz",
    );
    let sd_id = sd.upload("sd.vwd", b"shared-data").await.unwrap();
    assert_eq!(md.lock().await.last_auth, "Bearer md-1");
    assert!(md.lock().await.last_query.contains("supportsAllDrives=true"));
    assert_eq!(md.lock().await.files[&sd_id].parent, "folder-xyz");
    assert_eq!(&sd.download(&sd_id).await.unwrap()[..], b"shared-data");
    assert!(md.lock().await.last_query.contains("supportsAllDrives=true"));
    let _ = sd.list_files().await.unwrap();
    assert!(md.lock().await.last_query.contains("includeItemsFromAllDrives=true"));
    sd.delete(&sd_id).await.unwrap();
    assert!(md.lock().await.last_query.contains("supportsAllDrives=true"));
    assert_eq!(meta_hits.load(Ordering::SeqCst), 1);
    let _ = (id3, id4);
}

#[tokio::test]
async fn store_lifecycle_encryption_backups_stubs_hydration_rollback_and_orphans() {
    let (fs_origin, mfs) = start_mock_firestore().await;
    let (drv_origin, mdrv) = start_mock_drive().await;

    // connect_and_hydrate_endpoints: error paths + OAuth happy path + Shared Drive happy path
    let d_err = temp_dir("conn_err");
    assert!(Store::connect_and_hydrate_endpoints(Firestore::for_endpoint(&fs_origin, "proj", "db"), &d_err, None, &drv_origin, "http://127.0.0.1:1/tok").await.is_err());
    assert!(Store::connect_and_hydrate_endpoints(Firestore::for_endpoint(&fs_origin, "proj", "db"), &d_err, Some("folder-1"), &drv_origin, "http://127.0.0.1:1/tok").await.is_err());

    // Store vw/auth + test OAuth bootstrap happy path via connect_and_hydrate_endpoints
    let auth_tok_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_tok_addr = auth_tok_srv.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = auth_tok_srv.accept().await else { break };
            tokio::spawn(async move {
                let _ = http1::Builder::new().serve_connection(TokioIo::new(s), service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let _ = req.into_body().collect().await;
                    let r = if path.ends_with("/project/project-id") {
                        Response::new(Full::new(Bytes::from_static(b"proj")))
                    } else if path.ends_with("/instance/region") {
                        Response::new(Full::new(Bytes::from_static(b"projects/1/regions/us-east1")))
                    } else {
                        json_res(StatusCode::OK, json!({ "access_token": "boot-tok", "expires_in": 3600 }))
                    };
                    Ok::<_, !>(r)
                })).await;
            });
        }
    });
    let fs_seed = Firestore::for_endpoint(&fs_origin, "proj", "db");
    let creds = OAuthCreds { client_id: "c".into(), client_secret: "s".into(), refresh_token: "r".into() };
    fs_seed.commit_doc(AUTH_DOC, Precond::None, &serde_json::to_string(&creds).unwrap()).await.unwrap();
    let mut s_oauth = Store::connect_and_hydrate_endpoints(
        Firestore::for_endpoint(&fs_origin, "proj", "db"),
        &d_err,
        Some(""), // empty shared_folder_id must fall through to vw/auth OAuth path
        &drv_origin,
        &format!("http://{auth_tok_addr}/oauth/token"),
    ).await.unwrap();
    assert!(!s_oauth.locked());
    fs::write(d_err.join("db.sqlite3"), b"oauth-boot-db").unwrap();
    s_oauth.sync(false, false).await.unwrap();
    assert_eq!(mdrv.lock().await.last_auth, "Bearer boot-tok");

    // Keyless Shared Drive bootstrap via connect_and_hydrate_endpoints
    let d_sd = temp_dir("conn_sd");
    let fs_meta = Firestore::connect_meta("db", &format!("http://{auth_tok_addr}/computeMetadata/v1"), Some(&fs_origin)).await.unwrap();
    let mut s_sd = Store::connect_and_hydrate_endpoints(
        fs_meta,
        &d_sd,
        Some("shared-folder-99"),
        &drv_origin,
        "http://127.0.0.1:1/unused",
    ).await.unwrap();
    assert_eq!(fs::read(d_sd.join("db.sqlite3")).unwrap(), b"oauth-boot-db");
    fs::write(d_sd.join("db.sqlite3"), b"shared-boot-db").unwrap();
    s_sd.sync(false, false).await.unwrap();
    assert_eq!(mdrv.lock().await.files[&s_sd.head().db_id].parent, "shared-folder-99");
    drop((d_err, d_sd));
    mfs.lock().await.docs.clear();
    mfs.lock().await.commits = 0;
    mdrv.lock().await.files.clear();
    mdrv.lock().await.uploads = 0;
    mdrv.lock().await.downloads = 0;

    // 1. Fresh boot + sync DB, RSA, config.json
    let d1 = temp_dir("store1");
    let fs1 = Firestore::for_endpoint(&fs_origin, "proj", "db");
    let drv1 = Drive::for_endpoint(HttpClient::new(None), &drv_origin, "appDataFolder", false);
    let mut s1 = Store::new(fs1, drv1, &d1);
    s1.hydrate().await.unwrap();
    assert!(!s1.locked());
    assert_eq!(fs::metadata(&d1).unwrap().permissions().mode() & 0o777, 0o700);
    // Sync before any files exist, and when db.sqlite3 is 0 bytes -> 0 uploads, 0 commits
    assert!(!s1.sync(false, false).await.unwrap());
    fs::write(d1.join("db.sqlite3"), b"").unwrap();
    assert!(!s1.sync(false, false).await.unwrap());
    assert_eq!(mfs.lock().await.commits, 0);
    fs::remove_file(d1.join("db.sqlite3")).unwrap();

    // Non-NotFound read error on db.sqlite3 (directory EISDIR) must propagate Err(500)
    fs::create_dir(d1.join("db.sqlite3")).unwrap();
    assert_eq!(s1.sync(false, false).await.unwrap_err().status, 500);
    fs::remove_dir(d1.join("db.sqlite3")).unwrap();

    let mut db1 = vec![0x42u8; 8192];
    db1[..16].copy_from_slice(b"SQLite format 3\0");
    fs::write(d1.join("db.sqlite3"), &db1).unwrap();
    fs::write(d1.join("rsa_key.pem"), b"RSA-PRIVATE-PEM").unwrap();
    fs::write(d1.join("config.json"), b"{\"domain\":\"https://v.test\"}").unwrap();
    assert!(!s1.sync(false, false).await.unwrap());
    assert_eq!(s1.head().epoch, 1);
    assert!(!s1.locked());
    assert_eq!(mfs.lock().await.commits, 1);
    assert_eq!(mdrv.lock().await.uploads, 1);

    // Verify Google Drive holds ONLY AEAD ciphertext (no plaintext SQLite magic!)
    let drv_db_bytes = mdrv.lock().await.files[&s1.head().db_id].data.clone();
    assert!(!drv_db_bytes.windows(15).any(|w| w == b"SQLite format 3"));
    assert_eq!(&drv_db_bytes[..4], b"VWD1");

    // No-op sync skips Drive & Firestore and does NOT lock
    assert!(!s1.sync(true, false).await.unwrap());
    assert!(!s1.locked());
    assert_eq!(mfs.lock().await.commits, 1);
    assert_eq!(mdrv.lock().await.uploads, 1);

    // 2. Four DB mutations -> first locks & respawns, and 4th prunes oldest backup beyond MAX_PREV_DBS=3
    let first_db_id = s1.head().db_id.clone();
    for i in 2u8..=5 {
        let mut next = db1.clone();
        next[100] = i;
        fs::write(d1.join("db.sqlite3"), &next).unwrap();
        let respawn = s1.sync(true, false).await.unwrap();
        assert_eq!(respawn, i == 2, "only first write transitions unlocked -> locked");
        assert!(s1.locked());
    }
    assert_eq!(s1.head().prev_db_ids.len(), MAX_PREV_DBS);
    assert!(!mdrv.lock().await.files.contains_key(&first_db_id), "oldest backup beyond 3 must be deleted from Drive");

    // 3. Upload attachment & Send files + verify .vwhyd. temp files and subdirs are ignored by scanner
    fs::create_dir_all(d1.join("attachments/cid-1/nested_dir")).unwrap();
    fs::create_dir_all(d1.join("sends/sid-1")).unwrap();
    fs::write(d1.join("attachments/cid-1/att_1.bin"), b"SECRET-ATTACHMENT-BYTES").unwrap();
    fs::write(d1.join("attachments/cid-1/att_1.bin.vwhyd.99"), b"IGNORE-ME").unwrap();
    fs::write(d1.join("sends/sid-1/file_1"), b"SECRET-SEND-BYTES").unwrap();
    fs::write(d1.join("config.json"), b"{\"domain\":\"https://v2.test\"}").unwrap();
    s1.sync(true, false).await.unwrap();
    assert_eq!(s1.head().blobs.len(), 2);
    assert_eq!(s1.head().cfg_json, "{\"domain\":\"https://v2.test\"}");
    assert_eq!(fs::metadata(d1.join("attachments/cid-1/att_1.bin")).unwrap().len(), 0, "local file must become 0-byte stub");
    assert_eq!(fs::metadata(d1.join("sends/sid-1/file_1")).unwrap().len(), 0);

    // 4. Concurrent lazy hydration via BlobHydrator: 2 simultaneous readers = 1 Drive GET, re-stubs when both drop
    let hyd = s1.hydrator();
    assert!(hyd.acquire("attachments/unknown/missing").await.unwrap().is_none());
    let dl_before = mdrv.lock().await.downloads;
    let l1 = hyd.acquire("attachments/cid-1/att_1.bin").await.unwrap().unwrap();
    let l2 = hyd.acquire("attachments/cid-1/att_1.bin").await.unwrap().unwrap();
    assert_eq!(mdrv.lock().await.downloads, dl_before + 1, "concurrent readers must coalesce into 1 Drive GET");
    assert_eq!(fs::read(d1.join("attachments/cid-1/att_1.bin")).unwrap(), b"SECRET-ATTACHMENT-BYTES");
    drop(l1);
    assert_eq!(fs::read(d1.join("attachments/cid-1/att_1.bin")).unwrap(), b"SECRET-ATTACHMENT-BYTES", "must stay hydrated while 2nd lease is live");
    drop(l2);
    assert_eq!(fs::metadata(d1.join("attachments/cid-1/att_1.bin")).unwrap().len(), 0, "must return to 0-byte stub once last lease drops");

    // 5. Cold start into empty d2 -> exact DB, RSA, config.json, 0-byte stubs, 0 Drive uploads on boot sync
    let d2 = temp_dir("store2");
    let mut s2 = Store::new(
        Firestore::for_endpoint(&fs_origin, "proj", "db"),
        Drive::for_endpoint(HttpClient::new(None), &drv_origin, "appDataFolder", false),
        &d2,
    );
    let dl_before_cold = mdrv.lock().await.downloads;
    s2.hydrate().await.unwrap();
    assert_eq!(mdrv.lock().await.downloads, dl_before_cold + 1, "cold start must download ONLY db.sqlite3");
    assert!(s2.locked());
    assert_eq!(fs::read(d2.join("db.sqlite3")).unwrap(), fs::read(d1.join("db.sqlite3")).unwrap());
    assert_eq!(fs::read(d2.join("rsa_key.pem")).unwrap(), b"RSA-PRIVATE-PEM");
    assert_eq!(fs::read(d2.join("config.json")).unwrap(), b"{\"domain\":\"https://v2.test\"}");
    assert_eq!(fs::metadata(d2.join("rsa_key.pem")).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(d2.join("attachments/cid-1/att_1.bin")).unwrap().len(), 0);
    assert_eq!(fs::metadata(d2.join("sends/sid-1/file_1")).unwrap().len(), 0);
    assert!(!s2.sync(false, false).await.unwrap());

    // 6. CAS 400 rollback deletes newly uploaded unreferenced Drive files!
    let mut win_db = db1.clone();
    win_db[100] = 99;
    fs::write(d1.join("db.sqlite3"), &win_db).unwrap();
    s1.sync(true, false).await.unwrap(); // s1 advances head_time

    let files_before_conflict = mdrv.lock().await.files.len();
    let mut stale_db = db1.clone();
    stale_db[100] = 77;
    fs::write(d2.join("db.sqlite3"), &stale_db).unwrap();
    fs::write(d2.join("attachments/cid-1/conflict_att"), b"ORPHAN-ME").unwrap();
    assert_eq!(s2.sync(true, false).await.unwrap_err().status, 400);
    assert_eq!(mdrv.lock().await.files.len(), files_before_conflict, "failed CAS must delete newly uploaded Drive files");

    // 7. Native stub deletion removes Drive blob
    let send_fid = s1.head().blobs["sends/sid-1/file_1"].clone();
    fs::remove_file(d1.join("sends/sid-1/file_1")).unwrap();
    s1.sync(true, false).await.unwrap();
    assert!(!s1.head().blobs.contains_key("sends/sid-1/file_1"));
    assert!(!mdrv.lock().await.files.contains_key(&send_fid));

    // 8. Automatic epoch-64 orphan sweep inside sync(): deletes >1h old orphan, spares recent & live
    let mut ep63 = s1.head().clone();
    ep63.epoch = 63;
    Firestore::for_endpoint(&fs_origin, "proj", "db")
        .commit_doc(HEAD_DOC, Precond::None, &serde_json::to_string(&ep63).unwrap())
        .await
        .unwrap();
    s1.hydrate().await.unwrap();
    {
        let mut st = mdrv.lock().await;
        st.insert_raw("orphan-old", b"old".to_vec(), "2020-01-01T00:00:00Z");
        st.insert_raw("orphan-empty-ts", b"old2".to_vec(), "");
        let future = utc_rfc3339(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 60);
        st.insert_raw("orphan-fresh", b"new".to_vec(), &future);
    }
    fs::write(d1.join("config.json"), b"{\"sweep\":true}").unwrap();
    s1.sync(true, false).await.unwrap(); // epoch 63 -> 64 triggers automatic sweep_orphans()!
    assert_eq!(s1.head().epoch, 64);
    {
        let st = mdrv.lock().await;
        assert!(!st.files.contains_key("orphan-old"));
        assert!(!st.files.contains_key("orphan-empty-ts"));
        assert!(st.files.contains_key("orphan-fresh"), "recent orphan <1h old must be spared");
        assert!(st.files.contains_key(&s1.head().db_id));
    }
    // Exact boundary: created_time == cutoff is spared, created_time < cutoff is deleted
    {
        let mut st = mdrv.lock().await;
        st.insert_raw("orphan-eq", b"eq".to_vec(), "2026-06-01T00:00:00Z");
        st.insert_raw("orphan-lt", b"lt".to_vec(), "2026-05-31T23:59:59Z");
    }
    s1.sweep_orphans_before("2026-06-01T00:00:00Z").await;
    {
        let st = mdrv.lock().await;
        assert!(st.files.contains_key("orphan-eq"), "created_time == cutoff must be spared");
        assert!(!st.files.contains_key("orphan-lt"), "created_time < cutoff must be deleted");
    }

    // 9. Path traversal key in Firestore vw/head must be rejected on hydrate
    let bad_head = Head {
        epoch: 1,
        dek: STANDARD.encode([7u8; 32]),
        blobs: BTreeMap::from([("attachments/../escape".into(), "drv-x".into())]),
        ..Head::default()
    };
    let fs_bad = Firestore::for_endpoint(&fs_origin, "proj", "db");
    fs_bad.commit_doc(HEAD_DOC, Precond::None, &serde_json::to_string(&bad_head).unwrap()).await.unwrap();
    let d_bad = temp_dir("store_bad");
    let mut s_bad = Store::new(
        Firestore::for_endpoint(&fs_origin, "proj", "db"),
        Drive::for_endpoint(HttpClient::new(None), &drv_origin, "appDataFolder", false),
        &d_bad,
    );
    assert!(s_bad.hydrate().await.is_err());
}

#[tokio::test]
async fn proxy_config_lazy_blob_streaming_errors_fatal_hooks_and_shutdown() {
    let d_wv = temp_dir("cfg_wv");
    fs::create_dir_all(&d_wv).unwrap();
    let c_def = Config::from_getter(|_| None);
    assert_eq!(c_def.upstream_port, 8081);
    assert_eq!(c_def.signups_override, None);
    assert!(c_def.disable_web_vault);
    assert_eq!(c_def.ip_header.as_deref(), Some("X-Forwarded-For"));

    let mut env_map: HashMap<&str, String> = HashMap::from([
        ("SIGNUPS_ALLOWED", "true".into()),
        ("VW_PORT", "9090".into()),
        ("WEB_VAULT_FOLDER", d_wv.to_string_lossy().into_owned()),
        ("IP_HEADER", "X-Real-IP".into()),
    ]);
    let c_true = Config::from_getter(|k| env_map.get(k).cloned());
    assert_eq!(c_true.upstream_port, 9090);
    assert_eq!(c_true.signups_override, Some(true));
    assert!(!c_true.disable_web_vault);
    assert_eq!(c_true.ip_header, None);

    env_map.insert("SIGNUPS_ALLOWED", "false".into());
    env_map.insert("WEB_VAULT_FOLDER", "/nonexistent_web_vault_xyz".into());
    env_map.insert("WEB_VAULT_ENABLED", "true".into());
    let c_false = Config::from_getter(|k| env_map.get(k).cloned());
    assert_eq!(c_false.signups_override, Some(false));
    assert!(!c_false.disable_web_vault);

    let (fs_origin, mfs) = start_mock_firestore().await;
    let (drv_origin, mdrv) = start_mock_drive().await;
    let d1 = temp_dir("proxy_err_1");
    let mut s1 = Store::new(
        Firestore::for_endpoint(&fs_origin, "proj", "db"),
        Drive::for_endpoint(HttpClient::new(None), &drv_origin, "appDataFolder", false),
        &d1,
    );
    s1.hydrate().await.unwrap();
    fs::write(d1.join("db.sqlite3"), b"initial-db").unwrap();
    fs::create_dir_all(d1.join("attachments/c1")).unwrap();
    fs::write(d1.join("attachments/c1/a1"), b"STREAMED-BLOB-DATA").unwrap();
    s1.sync(false, false).await.unwrap();
    assert_eq!(fs::metadata(d1.join("attachments/c1/a1")).unwrap().len(), 0);

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let d_up = d1.to_path_buf();
    let ctr = Arc::new(AtomicU64::new(1));
    let up_conns: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let up_conns_srv = Arc::clone(&up_conns);
    let up_jh = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream_listener.accept().await else { break };
            let d_up = d_up.clone();
            let ctr = Arc::clone(&ctr);
            let h = tokio::spawn(async move {
                let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service_fn(move |req: Request<Incoming>| {
                    let d_up = d_up.clone();
                    let ctr = Arc::clone(&ctr);
                    async move {
                        if req.uri().path() == "/attachments/c1/a1" {
                            let bytes = fs::read(d_up.join("attachments/c1/a1")).unwrap();
                            return Ok::<_, !>(Response::new(Full::new(Bytes::from(bytes))));
                        }
                        if *req.method() == Method::POST {
                            let c = ctr.fetch_add(1, Ordering::SeqCst);
                            fs::write(d_up.join("db.sqlite3"), format!("db-rev-{c}")).unwrap();
                        }
                        Ok::<_, !>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }
                })).await;
            });
            up_conns_srv.lock().await.push(h);
        }
    });

    let fatal_code = Arc::new(AtomicI32::new(0));
    let st = State::new(
        test_config(PathBuf::from("/nonexistent_vw_bin"), d1.to_path_buf(), upstream_port, None, Arc::clone(&fatal_code)),
        s1,
    );
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel();
    let st_srv = Arc::clone(&st);
    let p_jh = tokio::spawn(async move {
        let _ = serve_until(proxy_listener, st_srv, async move { let _ = stop_rx.await; }).await;
    });

    let http = HttpClient::new(None);
    // 1. Lazy blob GET hydrates on demand, serves full bytes, and re-stubs afterward!
    let (code, body) = http.send_status(Method::GET, &format!("http://{proxy_addr}/attachments/c1/a1?token=ok"), &[], Bytes::new()).await.unwrap();
    assert_eq!(code, StatusCode::OK);
    assert_eq!(&body[..], b"STREAMED-BLOB-DATA");
    sleep(Duration::from_millis(20)).await;
    assert_eq!(fs::metadata(d1.join("attachments/c1/a1")).unwrap().len(), 0);

    // 1b. Drive download failure on blob GET returns 503
    mdrv.lock().await.fail_download_status = Some(502);
    assert_eq!(
        http.send_status(Method::GET, &format!("http://{proxy_addr}/attachments/c1/a1?token=ok"), &[], Bytes::new()).await.unwrap().0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    mdrv.lock().await.fail_download_status = None;

    // 2a. Transient Firestore 500 -> returns 503, no fatal exit
    mfs.lock().await.fail_commit_status = Some(500);
    assert_eq!(http.send_status(Method::POST, &format!("http://{proxy_addr}/mutate"), &[], Bytes::new()).await.unwrap().0, StatusCode::SERVICE_UNAVAILABLE);
    sleep(Duration::from_millis(80)).await;
    assert_eq!(fatal_code.load(Ordering::SeqCst), 0);
    mfs.lock().await.fail_commit_status = None;

    // 2b. Unlocked -> locked respawn of /nonexistent_vw_bin triggers on_fatal(1)
    assert_eq!(http.send_status(Method::POST, &format!("http://{proxy_addr}/mutate"), &[], Bytes::new()).await.unwrap().0, StatusCode::OK);
    assert_eq!(fatal_code.load(Ordering::SeqCst), 1);

    // 2c. Stale head_time -> Firestore 400 -> 503 + on_fatal(1)
    fatal_code.store(0, Ordering::SeqCst);
    let d2 = temp_dir("proxy_err_2");
    let mut s2 = Store::new(
        Firestore::for_endpoint(&fs_origin, "proj", "db"),
        Drive::for_endpoint(HttpClient::new(None), &drv_origin, "appDataFolder", false),
        &d2,
    );
    s2.hydrate().await.unwrap();
    fs::write(d2.join("db.sqlite3"), b"external-winner").unwrap();
    s2.sync(true, false).await.unwrap();
    assert_eq!(http.send_status(Method::POST, &format!("http://{proxy_addr}/mutate"), &[], Bytes::new()).await.unwrap().0, StatusCode::SERVICE_UNAVAILABLE);
    sleep(Duration::from_millis(80)).await;
    assert_eq!(fatal_code.load(Ordering::SeqCst), 1);

    // 2d. Stop upstream -> GET & POST return 502
    up_jh.abort();
    for h in up_conns.lock().await.drain(..) { h.abort(); }
    sleep(Duration::from_millis(20)).await;
    assert_eq!(http.send_status(Method::GET, &format!("http://{proxy_addr}/ping"), &[], Bytes::new()).await.unwrap().0, StatusCode::BAD_GATEWAY);
    assert_eq!(http.send_status(Method::POST, &format!("http://{proxy_addr}/mutate"), &[], Bytes::new()).await.unwrap().0, StatusCode::BAD_GATEWAY);

    // 2e. Graceful shutdown flushes pending changes cleanly
    st.store.lock().await.hydrate().await.unwrap();
    fs::write(d1.join("config.json"), b"{\"shutdown_flush\":true}").unwrap();
    let commits_before_stop = mfs.lock().await.commits;
    let _ = stop_tx.send(());
    p_jh.await.unwrap();
    assert_eq!(mfs.lock().await.commits, commits_before_stop + 1, "shutdown must flush pending changes");
}

fn multipart_file_body(boundary: &str, data: &[u8]) -> Bytes {
    let mut out = Vec::new();
    out.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"data\"; filename=\"blob\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Bytes::from(out)
}

async fn boot_proxy(
    fs_origin: &str,
    drv_origin: &str,
    vw_bin: &Path,
    data_dir: &Path,
    upstream_port: u16,
) -> (String, Arc<State>, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let mut store = Store::new(
        Firestore::for_endpoint(fs_origin, "proj", "db"),
        Drive::for_endpoint(HttpClient::new(None), drv_origin, "appDataFolder", false),
        data_dir,
    );
    store.hydrate().await.unwrap();
    let allow = !store.locked();
    let fatal = Arc::new(AtomicI32::new(0));
    let st = State::new(
        test_config(vw_bin.to_path_buf(), data_dir.to_path_buf(), upstream_port, None, fatal),
        store,
    );
    st.start_vw(allow).await.unwrap();
    st.store.lock().await.sync(false, false).await.unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel();
    let st_srv = Arc::clone(&st);
    let jh = tokio::spawn(async move {
        let _ = serve_until(listener, st_srv, async move { let _ = stop_rx.await; }).await;
    });
    (format!("http://{addr}"), st, stop_tx, jh)
}

#[tokio::test]
async fn e2e_real_vaultwarden_full_vault_attachments_sends_and_cold_restart() {
    let vw_bin = std::env::var_os("VW_TEST_BIN")
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .expect("VW_TEST_BIN must point to vaultwarden binary (run via `nix develop` or `nix flake check`)");
    let (fs_origin, mfs) = start_mock_firestore().await;
    let (drv_origin, mdrv) = start_mock_drive().await;
    let http = HttpClient::new(None);

    // --- Boot 1: Fresh real Vaultwarden 1.38.0 ---
    let d1 = temp_dir("e2e_1");
    let up1 = pick_free_port().await;
    let (url1, st1, stop1, jh1) = boot_proxy(&fs_origin, &drv_origin, &vw_bin, &d1, up1).await;
    assert_eq!(mfs.lock().await.commits, 1);
    assert_eq!(mdrv.lock().await.uploads, 1);

    // Concurrent GET /alive + WebSocket disabled check
    let mut gets = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let c = http.clone();
        let u = format!("{url1}/alive");
        gets.spawn(async move {
            c.send_status(Method::GET, &u, &[("x-forwarded-for", "203.0.113.42")], Bytes::new()).await.unwrap().0
        });
    }
    while let Some(res) = gets.join_next().await {
        assert_eq!(res.unwrap(), StatusCode::OK);
    }
    let (ws_st, _) = http
        .send_status(Method::GET, &format!("{url1}/notifications/hub"), &[("upgrade", "websocket"), ("connection", "Upgrade")], Bytes::new())
        .await.unwrap();
    assert_ne!(ws_st, StatusCode::SWITCHING_PROTOCOLS);

    // Read-only pre-registration POST does 0 commits and stays unlocked
    let (st_code, raw) = send_json(&http, Method::POST, &format!("{url1}/identity/accounts/register/send-verification-email"), &[], json!({ "email": "alice@example.com", "name": "Alice" })).await;
    assert!(st_code.is_success(), "send-verification-email failed: {st_code}");
    let token = String::from_utf8(raw.to_vec()).unwrap();
    assert_eq!(mfs.lock().await.commits, 1);
    assert!(!st1.store.lock().await.locked());

    // Register Alice -> commits + auto-locks Vaultwarden
    let (st_code, raw) = send_json(
        &http, Method::POST, &format!("{url1}/identity/accounts/register/finish"), &[],
        json!({
            "email": "alice@example.com",
            "name": "Alice",
            "masterPasswordHash": "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY=",
            "masterPasswordHint": "",
            "userSymmetricKey": "2.AAAA|BBBB",
            "userAsymmetricKeys": { "publicKey": "PUBKEY", "encryptedPrivateKey": "2.CCCC|DDDD" },
            "kdf": 0, "kdfIterations": 600000,
            "emailVerificationToken": token
        }),
    ).await;
    assert!(st_code.is_success(), "register/finish failed: {st_code} {}", String::from_utf8_lossy(&raw));
    assert!(st1.store.lock().await.locked());

    // User #2 blocked after auto-lock
    let (st_code, _) = send_json(&http, Method::POST, &format!("{url1}/identity/accounts/register/send-verification-email"), &[], json!({ "email": "bob@example.com", "name": "Bob" })).await;
    assert_eq!(st_code, StatusCode::BAD_REQUEST);

    // Login Alice
    let (st_code, raw) = http.send_status(
        Method::POST,
        &format!("{url1}/identity/connect/token"),
        &[("content-type", "application/x-www-form-urlencoded"), ("bitwarden-client-version", "2026.1.0")],
        Bytes::from_static(b"grant_type=password&username=alice%40example.com&password=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY%3D&scope=api%20offline_access&client_id=web&deviceType=9&deviceIdentifier=dev1&deviceName=test"),
    ).await.unwrap();
    assert!(st_code.is_success(), "login failed: {st_code}");
    let bearer = format!("Bearer {}", serde_json::from_slice::<Value>(&raw).unwrap()["access_token"].as_str().unwrap());

    // Create & update cipher
    let (st_code, raw) = send_json(&http, Method::POST, &format!("{url1}/api/ciphers"), &[("authorization", &bearer)], json!({
        "type": 1, "name": "2.SITE|MAC", "login": { "username": "2.USER|MAC", "password": "2.PASS|MAC" }
    })).await;
    assert!(st_code.is_success());
    let cipher_id = serde_json::from_slice::<Value>(&raw).unwrap()["id"].as_str().unwrap().to_string();

    let (st_code, _) = send_json(&http, Method::PUT, &format!("{url1}/api/ciphers/{cipher_id}"), &[("authorization", &bearer)], json!({
        "type": 1, "name": "2.UPDATED_SITE|MAC", "login": { "username": "2.USER|MAC", "password": "2.PASS2|MAC" }
    })).await;
    assert!(st_code.is_success());

    // Upload a real Bitwarden attachment (v2 two-step flow)
    let att_payload = b"ENCRYPTED-ATTACHMENT-PAYLOAD-1234567890";
    let (st_code, raw) = send_json(
        &http, Method::POST, &format!("{url1}/api/ciphers/{cipher_id}/attachment/v2"), &[("authorization", &bearer)],
        json!({ "fileName": "2.FILE_NAME|MAC", "fileSize": att_payload.len(), "key": "2.ATT_KEY|MAC" }),
    ).await;
    assert!(st_code.is_success(), "attachment/v2 init failed: {st_code} {}", String::from_utf8_lossy(&raw));
    let att_id = serde_json::from_slice::<Value>(&raw).unwrap()["attachmentId"].as_str().unwrap().to_string();

    let (st_code, raw) = http.send_status(
        Method::POST,
        &format!("{url1}/api/ciphers/{cipher_id}/attachment/{att_id}"),
        &[("authorization", &bearer), ("content-type", "multipart/form-data; boundary=vwatt")],
        multipart_file_body("vwatt", att_payload),
    ).await.unwrap();
    assert!(st_code.is_success(), "attachment upload failed: {st_code} {}", String::from_utf8_lossy(&raw));

    let att_key = format!("attachments/{cipher_id}/{att_id}");
    assert!(st1.store.lock().await.head().blobs.contains_key(&att_key), "attachment must be indexed in vw/head.blobs");
    assert_eq!(fs::metadata(d1.join(&att_key)).unwrap().len(), 0, "attachment on disk must be 0-byte stub");

    // Upload a real Bitwarden File Send (v2 two-step flow)
    let send_payload = b"ENCRYPTED-FILE-SEND-PAYLOAD-ABCDEF";
    let send_del = utc_rfc3339(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 7 * 86_400);
    let (st_code, raw) = send_json(
        &http, Method::POST, &format!("{url1}/api/sends/file/v2"), &[("authorization", &bearer)],
        json!({
            "type": 1, "authType": 2, "name": "2.SEND_NAME|MAC", "key": "2.SEND_KEY|MAC",
            "deletionDate": send_del, "disabled": false,
            "file": { "fileName": "blob" }, "fileLength": send_payload.len()
        }),
    ).await;
    assert!(st_code.is_success(), "sends/file/v2 init failed: {st_code} {}", String::from_utf8_lossy(&raw));
    let send_init: Value = serde_json::from_slice(&raw).unwrap();
    let send_id = send_init["sendResponse"]["id"].as_str().unwrap().to_string();
    let send_access_id = send_init["sendResponse"]["accessId"].as_str().unwrap().to_string();
    let send_file_id = send_init["sendResponse"]["file"]["id"].as_str().unwrap().to_string();

    let (st_code, raw) = http.send_status(
        Method::POST,
        &format!("{url1}/api/sends/{send_id}/file/{send_file_id}"),
        &[("authorization", &bearer), ("content-type", "multipart/form-data; boundary=vwsend")],
        multipart_file_body("vwsend", send_payload),
    ).await.unwrap();
    assert!(st_code.is_success(), "send file upload failed: {st_code} {}", String::from_utf8_lossy(&raw));

    let send_key = format!("sends/{send_id}/{send_file_id}");
    assert!(st1.store.lock().await.head().blobs.contains_key(&send_key), "file Send must be indexed in vw/head.blobs");
    assert_eq!(fs::metadata(d1.join(&send_key)).unwrap().len(), 0, "file Send on disk must be 0-byte stub");

    // Shut down Boot 1 and completely wipe d1
    let _ = stop1.send(());
    jh1.await.unwrap();
    assert!(TcpStream::connect(("127.0.0.1", up1)).await.is_err());
    fs::remove_dir_all(&d1).unwrap();
    let commits_before_cold = mfs.lock().await.commits;
    let dls_before_cold = mdrv.lock().await.downloads;

    // --- Boot 2: Cold start into empty d2 purely from Firestore vw/head + Google Drive ---
    let d2 = temp_dir("e2e_2");
    let up2 = pick_free_port().await;
    let (url2, st2, stop2, jh2) = boot_proxy(&fs_origin, &drv_origin, &vw_bin, &d2, up2).await;
    assert_eq!(mfs.lock().await.commits, commits_before_cold, "cold start boot must not commit");
    assert_eq!(mdrv.lock().await.downloads, dls_before_cold + 1, "cold start must fetch ONLY db.sqlite3 (blobs stay lazy)");
    assert!(st2.store.lock().await.locked());
    assert_eq!(fs::metadata(d2.join(&att_key)).unwrap().len(), 0);
    assert_eq!(fs::metadata(d2.join(&send_key)).unwrap().len(), 0);

    // Sync verifies cipher, attachment, and Send survived cold restart
    let sync_json: Value = http
        .get_json(&format!("{url2}/api/sync"), &[("authorization", &bearer), ("bitwarden-client-version", "2026.1.0")])
        .await.unwrap();
    assert_eq!(sync_json["ciphers"][0]["name"], "2.UPDATED_SITE|MAC");
    assert_eq!(sync_json["ciphers"][0]["attachments"][0]["id"], att_id);
    assert_eq!(sync_json["sends"][0]["id"], send_id);

    // Download attachment via Vaultwarden's native signed URL -> lazy hydration -> exact bytes -> returns to 0-byte stub!
    let att_meta: Value = http
        .get_json(&format!("{url2}/api/ciphers/{cipher_id}/attachment/{att_id}"), &[("authorization", &bearer)])
        .await.unwrap();
    let att_url_path = att_meta["url"].as_str().unwrap();
    let att_dl_url = if att_url_path.starts_with("http") {
        let u: hyper::Uri = att_url_path.parse().unwrap();
        format!("{url2}{}", u.path_and_query().unwrap())
    } else {
        format!("{url2}{att_url_path}")
    };
    let downloaded_att = http.get_bytes(&att_dl_url, &[]).await.unwrap();
    assert_eq!(&downloaded_att[..], att_payload);
    sleep(Duration::from_millis(20)).await;
    assert_eq!(fs::metadata(d2.join(&att_key)).unwrap().len(), 0, "attachment must re-stub after download");

    // Download File Send via Vaultwarden 1.38.0's native Send token flow -> lazy hydration -> exact bytes -> re-stubs!
    let (st_code, raw) = http.send_status(
        Method::POST,
        &format!("{url2}/identity/connect/token"),
        &[("content-type", "application/x-www-form-urlencoded")],
        Bytes::from(format!("client_id=send&grant_type=send_access&scope=api.send.access&send_id={send_access_id}")),
    ).await.unwrap();
    assert!(st_code.is_success(), "send token failed: {st_code} {}", String::from_utf8_lossy(&raw));
    let send_bearer = format!("Bearer {}", serde_json::from_slice::<Value>(&raw).unwrap()["access_token"].as_str().unwrap());
    let (st_code, raw) = send_json(
        &http, Method::POST, &format!("{url2}/api/sends/access/file/{send_file_id}"), &[("authorization", &send_bearer)], json!({}),
    ).await;
    assert!(st_code.is_success(), "send file download token failed: {st_code} {}", String::from_utf8_lossy(&raw));
    let send_url_path = serde_json::from_slice::<Value>(&raw).unwrap()["url"].as_str().unwrap().to_string();
    let send_dl_url = if send_url_path.starts_with("http") {
        let u: hyper::Uri = send_url_path.parse().unwrap();
        format!("{url2}{}", u.path_and_query().unwrap())
    } else {
        format!("{url2}{send_url_path}")
    };
    let downloaded_send = http.get_bytes(&send_dl_url, &[]).await.unwrap();
    assert_eq!(&downloaded_send[..], send_payload);
    sleep(Duration::from_millis(20)).await;
    assert_eq!(fs::metadata(d2.join(&send_key)).unwrap().len(), 0, "file Send must re-stub after download");

    // Delete attachment via Vaultwarden API -> Vaultwarden unlinks stub -> sync deletes encrypted blob from Drive!
    let att_drive_id = st2.store.lock().await.head().blobs[&att_key].clone();
    let (st_code, _) = http
        .send_status(Method::DELETE, &format!("{url2}/api/ciphers/{cipher_id}/attachment/{att_id}"), &[("authorization", &bearer)], Bytes::new())
        .await.unwrap();
    assert!(st_code.is_success());
    assert!(!st2.store.lock().await.head().blobs.contains_key(&att_key));
    assert!(!mdrv.lock().await.files.contains_key(&att_drive_id), "deleted attachment must be purged from Drive");

    let _ = stop2.send(());
    jh2.await.unwrap();
    assert!(TcpStream::connect(("127.0.0.1", up2)).await.is_err());
}
