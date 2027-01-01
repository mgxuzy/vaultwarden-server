use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    process::Command,
    sync::{Mutex, oneshot},
    time::sleep,
};
use vw_run::{
    firestore::Firestore,
    http::{HttpClient, HttpError, percent_encode},
    proxy::{Config, State, serve_until},
    store::{Store, ensure_64k_sqlite},
};

const DOC_ROOT: &str = "projects/proj/databases/db/documents/vw/";

#[derive(Clone)]
struct MockDoc {
    fields: Value,
    update_time: String,
}

struct MockDb {
    docs: BTreeMap<String, MockDoc>,
    commits: u64,
    last_write_count: usize,
    last_auth: String,
    page_limit: usize,
    fail_commit_status: Option<u16>,
    loop_pagination: bool,
    tick: AtomicU64,
}

impl MockDb {
    fn new(page_limit: usize) -> Self {
        Self {
            docs: BTreeMap::new(),
            commits: 0,
            last_write_count: 0,
            last_auth: String::new(),
            page_limit,
            fail_commit_status: None,
            loop_pagination: false,
            tick: AtomicU64::new(1),
        }
    }

    fn next_time(&self) -> String {
        let n = self.tick.fetch_add(1, Ordering::Relaxed);
        format!("2026-12-31T12:00:{:02}.{:06}Z", (n / 1_000_000) % 60, n % 1_000_000)
    }
}

async fn start_mock_firestore(page_limit: usize) -> (String, Arc<Mutex<MockDb>>) {
    let db = Arc::new(Mutex::new(MockDb::new(page_limit)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let db_srv = Arc::clone(&db);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let db = Arc::clone(&db_srv);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service_fn(move |r| mock_fs_handler(r, Arc::clone(&db))))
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

async fn mock_fs_handler(req: Request<Incoming>, db: Arc<Mutex<MockDb>>) -> Result<Response<Full<Bytes>>, !> {
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let auth = req.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let method = req.method().clone();
    let body = req.into_body().collect().await.unwrap().to_bytes();

    let mut st = db.lock().await;
    st.last_auth = auth;
    if method == Method::GET && path.ends_with("/vw") {
        if st.loop_pagination {
            return Ok(json_res(StatusCode::OK, json!({ "documents": [], "nextPageToken": "stuck" })));
        }
        let mut start = 0usize;
        for kv in query.split('&') {
            if let Some(v) = kv.strip_prefix("pageToken=") {
                // Verify percent-encoding of '+' -> "%2B" in pagination tokens
                let raw = v.strip_prefix("p%2B").unwrap_or(v);
                start = raw.parse().unwrap_or(0);
            }
        }
        let all: Vec<Value> = st
            .docs
            .iter()
            .map(|(name, d)| json!({ "name": name, "fields": d.fields, "updateTime": d.update_time }))
            .collect();
        let end = (start + st.page_limit).min(all.len());
        let slice = &all[start.min(all.len())..end];
        let mut resp = json!({ "documents": slice });
        if end < all.len() {
            resp["nextPageToken"] = json!(format!("p+{end}"));
        }
        return Ok(json_res(StatusCode::OK, resp));
    }

    if method == Method::POST && path.ends_with(":commit") {
        if let Some(code) = st.fail_commit_status {
            return Ok(json_res(StatusCode::from_u16(code).unwrap(), json!({ "error": "injected" })));
        }
        let payload: Value = serde_json::from_slice(&body).unwrap();
        let writes = payload["writes"].as_array().unwrap();
        for w in writes {
            let name = w["update"]["name"].as_str().or_else(|| w["delete"].as_str()).unwrap();
            if !name.starts_with(DOC_ROOT) {
                return Ok(json_res(StatusCode::BAD_REQUEST, json!({ "error": format!("invalid doc root: {name}") })));
            }
            if let Some(pc) = w.get("currentDocument") {
                let existing = st.docs.get(name);
                if let Some(exists) = pc.get("exists").and_then(Value::as_bool)
                    && existing.is_some() != exists
                {
                    return Ok(json_res(StatusCode::BAD_REQUEST, json!({ "error": { "status": "FAILED_PRECONDITION" } })));
                }
                if let Some(ut) = pc.get("updateTime").and_then(Value::as_str)
                    && existing.map(|d| d.update_time.as_str()) != Some(ut)
                {
                    return Ok(json_res(StatusCode::BAD_REQUEST, json!({ "error": { "status": "FAILED_PRECONDITION" } })));
                }
            }
        }
        let mut results = Vec::with_capacity(writes.len());
        for w in writes {
            if let Some(upd) = w.get("update") {
                let name = upd["name"].as_str().unwrap().to_string();
                let ut = st.next_time();
                st.docs.insert(name, MockDoc { fields: upd["fields"].clone(), update_time: ut.clone() });
                results.push(json!({ "updateTime": ut }));
            } else if let Some(del) = w.get("delete").and_then(Value::as_str) {
                st.docs.remove(del);
                results.push(json!({}));
            }
        }
        st.commits += 1;
        st.last_write_count = writes.len();
        return Ok(json_res(StatusCode::OK, json!({ "writeResults": results })));
    }

    Ok(json_res(StatusCode::NOT_FOUND, json!({ "error": "not found" })))
}

fn make_fake_sqlite(pages: usize, counter: u32, fill: u8) -> Vec<u8> {
    let mut buf = vec![fill; pages * 65536];
    buf[0..16].copy_from_slice(b"SQLite format 3\0");
    buf[16..18].copy_from_slice(&1u16.to_be_bytes());
    buf[24..28].copy_from_slice(&counter.to_be_bytes());
    buf
}

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("vw_run_test_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    p
}

async fn pick_free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port()
}

fn test_config(vw_bin: PathBuf, data_dir: PathBuf, upstream_port: u16, signups_override: Option<bool>, fatal_code: Arc<AtomicI32>) -> Config {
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

#[tokio::test]
async fn http_client_percent_encode_redirects_timeouts_and_errors() {
    let err = HttpError { status: 409, msg: "conflict".into() };
    assert_eq!(format!("{err}"), "HTTP 409: conflict");
    assert_eq!(format!("{err:?}"), "HTTP 409: conflict");

    let mut enc = String::new();
    percent_encode(&mut enc, "Az09-_.~ +/=%?");
    assert_eq!(enc, "Az09-_.~%20%2B%2F%3D%25%3F");

    // Two distinct authorities (ports) to test same-host vs cross-host Authorization handling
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
                            Response::new(Full::new(Bytes::from(format!("auth={auth};x={x}"))))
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

    let e403 = c.get_bytes(&format!("http://{a1}/forbidden"), &[]).await.unwrap_err();
    assert_eq!(e403.status, 403);
    assert_eq!(e403.msg, "denied");

    let fast_timeout = HttpClient::new(Some(Duration::from_millis(30)));
    let e504 = fast_timeout.get_bytes(&format!("http://{a1}/slow"), &[]).await.unwrap_err();
    assert_eq!(e504.status, 504);
}

#[tokio::test]
async fn firestore_metadata_discovery_token_cache_and_errors() {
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
                let _ = http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |req: Request<Incoming>| {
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
                        }),
                    )
                    .await;
            });
        }
    });

    // 1. connect_with_env: FIRESTORE_EMULATOR_HOST branch (non-empty vs empty fallback to GCE_METADATA_HOST)
    let emu_fs = Firestore::connect_with_env("db1", |k| match k {
        "FIRESTORE_EMULATOR_HOST" => Some("127.0.0.1:8080".into()),
        "GOOGLE_CLOUD_PROJECT" => Some("emu-proj".into()),
        _ => None,
    })
    .await
    .unwrap();
    assert_eq!(emu_fs.root(), "projects/emu-proj/databases/db1/documents");
    assert_eq!(emu_fs.commit_url(), "http://127.0.0.1:8080/v1/projects/emu-proj/databases/db1/documents:commit");

    let meta_fs = Firestore::connect_with_env("db2", |k| match k {
        "FIRESTORE_EMULATOR_HOST" => Some(String::new()),
        "GCE_METADATA_HOST" => Some(meta_addr.to_string()),
        _ => None,
    })
    .await
    .unwrap();
    assert_eq!(meta_fs.root(), "projects/my-proj/databases/db2/documents");
    assert_eq!(meta_fs.commit_url(), "https://europe-west1-firestore.googleapis.com/v1/projects/my-proj/databases/db2/documents:commit");

    // Empty region fallback -> us-east1
    *region_resp.lock().await = String::new();
    let fallback_fs = Firestore::connect_meta("db2", &format!("http://{meta_addr}/computeMetadata/v1"), None).await.unwrap();
    assert_eq!(fallback_fs.commit_url(), "https://us-east1-firestore.googleapis.com/v1/projects/my-proj/databases/db2/documents:commit");

    // 2. Token caching hit (expires_in=3600 -> 2 list_each calls, 1 token HTTP hit)
    let (fs_origin, mock) = start_mock_firestore(300).await;
    let cached_fs = Firestore::connect_meta("db", &format!("http://{meta_addr}/computeMetadata/v1"), Some(&fs_origin))
        .await
        .unwrap();
    cached_fs.list_each("vw", |_| Ok(())).await.unwrap();
    assert_eq!(mock.lock().await.last_auth, "Bearer tok-1");
    cached_fs.list_each("vw", |_| Ok(())).await.unwrap();
    assert_eq!(mock.lock().await.last_auth, "Bearer tok-1");
    assert_eq!(token_hits.load(Ordering::SeqCst), 1, "second call should use cached token");

    // 3. Expired token refreshes immediately (expires_in=0 -> every call fetches fresh token)
    expires_in.store(0, Ordering::SeqCst);
    let expiring_fs = Firestore::connect_meta("db", &format!("http://{meta_addr}/computeMetadata/v1"), Some(&fs_origin))
        .await
        .unwrap();
    expiring_fs.list_each("vw", |_| Ok(())).await.unwrap();
    assert_eq!(mock.lock().await.last_auth, "Bearer tok-2");
    expiring_fs.list_each("vw", |_| Ok(())).await.unwrap();
    assert_eq!(mock.lock().await.last_auth, "Bearer tok-3");
    assert_eq!(token_hits.load(Ordering::SeqCst), 3, "expired token must refresh on each call");

    // 4. Pagination loop guard returns error immediately instead of hanging
    mock.lock().await.loop_pagination = true;
    let err = expiring_fs.list_each("vw", |_| Ok(())).await.unwrap_err();
    assert!(err.to_string().contains("pagination loop"));
}

#[tokio::test]
async fn store_lifecycle_simd_diff_shrink_and_rehydrate() {
    let (origin, mock) = start_mock_firestore(300).await;
    let d1 = temp_dir("life1");
    let mut s1 = Store::new(Firestore::for_endpoint(&origin, "proj", "db"), &d1);
    s1.hydrate().await.unwrap();
    assert!(!s1.locked);
    assert_eq!(fs::metadata(&d1).unwrap().permissions().mode() & 0o777, 0o700);

    // Initial boot writes 3 pages + rsa_key.pem
    let db_bytes = make_fake_sqlite(3, 1, 0xAA);
    fs::write(d1.join("db.sqlite3"), &db_bytes).unwrap();
    fs::write(d1.join("rsa_key.pem"), b"PRIVATE-RSA-KEY-DATA").unwrap();
    assert!(!s1.sync(false, false).await.unwrap());
    assert!(!s1.locked);
    {
        let st = mock.lock().await;
        assert_eq!(st.commits, 1);
        assert_eq!(st.last_write_count, 5); // head + rsa + p0 + p1 + p2
    }

    // No-op write (unchanged changeCounter) must skip Firestore and NOT lock
    assert!(!s1.sync(true, false).await.unwrap());
    assert!(!s1.locked);
    assert_eq!(mock.lock().await.commits, 1);

    // Mutate ONLY page 2 + counter (page 0 also changes due to counter at offset 24..28)
    let mut db2 = db_bytes.clone();
    db2[24..28].copy_from_slice(&2u32.to_be_bytes());
    db2[2 * 65536 + 100] = 0x55;
    fs::write(d1.join("db.sqlite3"), &db2).unwrap();
    assert!(s1.sync(true, false).await.unwrap()); // transitioned unlocked -> locked
    assert!(s1.locked);
    {
        let st = mock.lock().await;
        assert_eq!(st.commits, 2);
        assert_eq!(st.last_write_count, 3); // head + p0 + p2 (p1 & rsa untouched!)
    }

    // Shrink DB from 3 pages -> 2 pages (must delete p2)
    let mut db3 = db2[..2 * 65536].to_vec();
    db3[24..28].copy_from_slice(&3u32.to_be_bytes());
    fs::write(d1.join("db.sqlite3"), &db3).unwrap();
    assert!(!s1.sync(true, false).await.unwrap()); // already locked
    {
        let st = mock.lock().await;
        assert_eq!(st.commits, 3);
        assert!(!st.docs.keys().any(|k| k.ends_with("/p2")));
    }

    // Cold-start into brand-new directory: must restore exact bytes, perms, locked=true, 0 commits on boot sync
    let d2 = temp_dir("life2");
    let mut s2 = Store::new(Firestore::for_endpoint(&origin, "proj", "db"), &d2);
    s2.hydrate().await.unwrap();
    assert!(s2.locked);
    assert_eq!(fs::read(d2.join("db.sqlite3")).unwrap(), db3);
    assert_eq!(fs::read(d2.join("rsa_key.pem")).unwrap(), b"PRIVATE-RSA-KEY-DATA");
    assert_eq!(fs::metadata(d2.join("rsa_key.pem")).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!s2.sync(false, false).await.unwrap());
    assert_eq!(mock.lock().await.commits, 3);

    // Re-hydrating against an empty backend must reset stale store state (locked, head_time, has_rsa)
    mock.lock().await.docs.clear();
    s2.hydrate().await.unwrap();
    assert!(!s2.locked);
    assert!(!s2.sync(false, false).await.unwrap());
    assert_eq!(mock.lock().await.commits, 4);

    let _ = fs::remove_dir_all(&d1);
    let _ = fs::remove_dir_all(&d2);
}

#[tokio::test]
async fn store_edge_cases_seed_err_rsa_only_empty_head_and_shrink_without_dirty() {
    assert!(ensure_64k_sqlite(Path::new("/nonexistent_vw_dir_xyz/db.sqlite3")).is_err());

    let (origin, mock) = start_mock_firestore(300).await;

    // 1. Hydrate with head n=0 and empty page blob -> should not create db.sqlite3
    {
        let mut st = mock.lock().await;
        let t1 = st.next_time();
        let t2 = st.next_time();
        st.docs.insert(
            format!("{DOC_ROOT}head"),
            MockDoc { fields: json!({ "n": { "integerValue": "0" }, "l": { "booleanValue": false } }), update_time: t1 },
        );
        st.docs.insert(
            format!("{DOC_ROOT}p0"),
            MockDoc { fields: json!({ "b": { "bytesValue": "" } }), update_time: t2 },
        );
    }
    let d0 = temp_dir("edge0");
    let mut s0 = Store::new(Firestore::for_endpoint(&origin, "proj", "db"), &d0);
    s0.hydrate().await.unwrap();
    assert!(!d0.join("db.sqlite3").exists());

    // 1b. Oversized page (p1 larger than p0 page_size) must return Err instead of silently skipping
    {
        let mut st = mock.lock().await;
        st.docs.clear();
        let t0 = st.next_time();
        let t1 = st.next_time();
        st.docs.insert(format!("{DOC_ROOT}p0"), MockDoc { fields: json!({ "b": { "bytesValue": "AAAA" } }), update_time: t0 });
        st.docs.insert(format!("{DOC_ROOT}p1"), MockDoc { fields: json!({ "b": { "bytesValue": "AAAAAAAA" } }), update_time: t1 });
    }
    let mut s_bad = Store::new(Firestore::for_endpoint(&origin, "proj", "db"), &d0);
    assert!(s_bad.hydrate().await.is_err());
    mock.lock().await.docs.clear();

    // 2. Sync without rsa_key.pem: 1st commits pages, 2nd skips, 3rd adds rsa_key.pem only
    let d1 = temp_dir("edge1");
    let mut s1 = Store::new(Firestore::for_endpoint(&origin, "proj", "db"), &d1);
    s1.hydrate().await.unwrap();
    assert!(!s1.sync(false, false).await.unwrap());
    fs::write(d1.join("db.sqlite3"), b"tiny").unwrap();
    assert!(!s1.sync(false, false).await.unwrap());

    let db3 = make_fake_sqlite(3, 1, 0xCC);
    fs::write(d1.join("db.sqlite3"), &db3).unwrap();
    s1.sync(false, false).await.unwrap();
    assert_eq!(mock.lock().await.commits, 1);

    s1.sync(false, false).await.unwrap();
    assert_eq!(mock.lock().await.commits, 1);

    fs::write(d1.join("rsa_key.pem"), b"DELAYED-RSA").unwrap();
    s1.sync(false, false).await.unwrap();
    assert_eq!(mock.lock().await.commits, 2);
    assert_eq!(mock.lock().await.last_write_count, 2);

    // Truncate DB from 3 -> 2 pages keeping pages 0..1 identical -> must delete p2!
    fs::write(d1.join("db.sqlite3"), &db3[..2 * 65536]).unwrap();
    s1.sync(false, false).await.unwrap();
    assert_eq!(mock.lock().await.commits, 3);
    assert!(!mock.lock().await.docs.contains_key(&format!("{DOC_ROOT}p2")));

    let _ = fs::remove_dir_all(&d0);
    let _ = fs::remove_dir_all(&d1);
}

#[tokio::test]
async fn optimistic_lock_rejects_stale_writer_and_preserves_state() {
    let (origin, mock) = start_mock_firestore(300).await;
    let d1 = temp_dir("opt1");
    let d2 = temp_dir("opt2");
    let mut a = Store::new(Firestore::for_endpoint(&origin, "proj", "db"), &d1);
    a.hydrate().await.unwrap();
    fs::write(d1.join("db.sqlite3"), make_fake_sqlite(2, 1, 0x11)).unwrap();
    fs::write(d1.join("rsa_key.pem"), b"RSA").unwrap();
    a.sync(false, false).await.unwrap();

    let mut b = Store::new(Firestore::for_endpoint(&origin, "proj", "db"), &d2);
    b.hydrate().await.unwrap();

    let win = make_fake_sqlite(2, 2, 0x22);
    fs::write(d1.join("db.sqlite3"), &win).unwrap();
    a.sync(true, false).await.unwrap();

    fs::write(d2.join("db.sqlite3"), make_fake_sqlite(2, 2, 0x99)).unwrap();
    let err = b.sync(true, false).await.unwrap_err();
    assert_eq!(err.status, 400);
    assert_eq!(mock.lock().await.commits, 2);

    let d3 = temp_dir("opt3");
    let mut c = Store::new(Firestore::for_endpoint(&origin, "proj", "db"), &d3);
    c.hydrate().await.unwrap();
    assert_eq!(fs::read(d3.join("db.sqlite3")).unwrap(), win);

    let _ = fs::remove_dir_all(&d1);
    let _ = fs::remove_dir_all(&d2);
    let _ = fs::remove_dir_all(&d3);
}

#[tokio::test]
async fn paginated_hydration_reconstructs_all_pages() {
    let (origin, _) = start_mock_firestore(2).await;
    let d1 = temp_dir("pag1");
    let mut s1 = Store::new(Firestore::for_endpoint(&origin, "proj", "db"), &d1);
    s1.hydrate().await.unwrap();
    let mut orig = make_fake_sqlite(5, 7, 0x00);
    for p in 0..5 {
        orig[p * 65536 + 500] = (p + 10) as u8;
    }
    fs::write(d1.join("db.sqlite3"), &orig).unwrap();
    fs::write(d1.join("rsa_key.pem"), b"RSA-PAG").unwrap();
    s1.sync(false, false).await.unwrap();

    let d2 = temp_dir("pag2");
    let mut s2 = Store::new(Firestore::for_endpoint(&origin, "proj", "db"), &d2);
    s2.hydrate().await.unwrap();
    assert_eq!(fs::read(d2.join("db.sqlite3")).unwrap(), orig);

    let _ = fs::remove_dir_all(&d1);
    let _ = fs::remove_dir_all(&d2);
}

async fn ensure_real_vaultwarden_bin() -> PathBuf {
    if let Some(p) = std::env::var_os("VW_TEST_BIN").map(PathBuf::from).filter(|p| p.exists()) {
        return p;
    }
    let cache = std::env::temp_dir().join("vw_run_cached_vaultwarden");
    if cache.exists() {
        return cache;
    }
    let http = HttpClient::new(None);
    let tok: Value = http
        .get_json("https://ghcr.io/token?service=ghcr.io&scope=repository:dani-garcia/vaultwarden:pull", &[])
        .await.unwrap();
    let auth = format!("Bearer {}", tok["token"].as_str().unwrap());
    let idx: Value = http
        .get_json(
            "https://ghcr.io/v2/dani-garcia/vaultwarden/manifests/alpine",
            &[("authorization", &auth), ("accept", "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json")],
        ).await.unwrap();
    let digest = idx["manifests"].as_array().unwrap().iter()
        .find(|m| m["platform"]["os"] == "linux" && m["platform"]["architecture"] == "amd64")
        .unwrap()["digest"].as_str().unwrap();
    let mf: Value = http
        .get_json(
            &format!("https://ghcr.io/v2/dani-garcia/vaultwarden/manifests/{digest}"),
            &[("authorization", &auth), ("accept", "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")],
        ).await.unwrap();
    let cfg: Value = http
        .get_json(
            &format!("https://ghcr.io/v2/dani-garcia/vaultwarden/blobs/{}", mf["config"]["digest"].as_str().unwrap()),
            &[("authorization", &auth)],
        ).await.unwrap();
    let cmds: Vec<&str> = cfg["history"].as_array().unwrap().iter()
        .filter(|h| !h["empty_layer"].as_bool().unwrap_or(false))
        .map(|h| h["created_by"].as_str().unwrap_or("")).collect();
    let layer_idx = cmds.iter().position(|c| c.starts_with("COPY ") && c.contains("vaultwarden")).unwrap();
    let layer_digest = mf["layers"][layer_idx]["digest"].as_str().unwrap();

    let tmp_dir = temp_dir("vw_extract");
    fs::create_dir_all(&tmp_dir).unwrap();
    let mut body = http
        .get_stream(&format!("https://ghcr.io/v2/dani-garcia/vaultwarden/blobs/{layer_digest}"), &[("authorization", &auth)])
        .await.unwrap();
    let mut tar = Command::new("tar").args(["-xzf", "-", "-C"]).arg(&tmp_dir).stdin(Stdio::piped()).spawn().unwrap();
    let mut stdin = tar.stdin.take().unwrap();
    while let Some(frame) = body.frame().await {
        if let Some(data) = frame.unwrap().data_ref() {
            stdin.write_all(data).await.unwrap();
        }
    }
    drop(stdin);
    assert!(tar.wait().await.unwrap().success());
    fs::rename(tmp_dir.join("vaultwarden"), &cache).unwrap();
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o755)).unwrap();
    let _ = fs::remove_dir_all(&tmp_dir);
    cache
}

async fn boot_proxy(
    origin: &str,
    vw_bin: &Path,
    data_dir: &Path,
    upstream_port: u16,
) -> (String, Arc<State>, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let mut store = Store::new(Firestore::for_endpoint(origin, "proj", "db"), data_dir);
    store.hydrate().await.unwrap();
    let allow = !store.locked;
    let fatal = Arc::new(AtomicI32::new(0));
    let st = State::new(test_config(vw_bin.to_path_buf(), data_dir.to_path_buf(), upstream_port, None, fatal), store);
    st.start_vw(allow).await.unwrap();
    st.store.lock().await.sync(false, false).await.unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel();
    let st_srv = Arc::clone(&st);
    let jh = tokio::spawn(async move {
        let _ = serve_until(listener, st_srv, async move {
            let _ = stop_rx.await;
        })
        .await;
    });
    (format!("http://{addr}"), st, stop_tx, jh)
}

async fn send_json(http: &HttpClient, method: Method, url: &str, extra: &[(&str, &str)], val: Value) -> (StatusCode, Bytes) {
    let mut hdrs = vec![("content-type", "application/json")];
    hdrs.extend_from_slice(extra);
    http.send_status(method, url, &hdrs, Bytes::from(serde_json::to_vec(&val).unwrap())).await.unwrap()
}

#[tokio::test]
async fn proxy_config_errors_fatal_hooks_and_graceful_shutdown() {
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
    let _ = fs::remove_dir_all(&d_wv);

    let (origin, mock) = start_mock_firestore(300).await;
    let d1 = temp_dir("proxy_err_1");
    fs::create_dir_all(&d1).unwrap();
    let db_file = d1.join("db.sqlite3");

    ensure_64k_sqlite(&db_file).unwrap();
    assert_eq!(fs::metadata(&db_file).unwrap().len(), 65536);
    let custom = make_fake_sqlite(2, 1, 0x33);
    fs::write(&db_file, &custom).unwrap();
    ensure_64k_sqlite(&db_file).unwrap();
    assert_eq!(fs::read(&db_file).unwrap(), custom);

    let mut s1 = Store::new(Firestore::for_endpoint(&origin, "proj", "db"), &d1);
    s1.hydrate().await.unwrap();
    fs::write(&db_file, &custom).unwrap();
    fs::write(d1.join("rsa_key.pem"), b"RSA-KEY").unwrap();
    s1.sync(false, false).await.unwrap();

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let db_for_up = db_file.clone();
    let ctr = Arc::new(AtomicU64::new(10));
    let up_conns: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
    let up_conns_srv = Arc::clone(&up_conns);
    let up_jh = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = upstream_listener.accept().await else { break };
            let db_p = db_for_up.clone();
            let ctr = Arc::clone(&ctr);
            let h = tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(move |req: Request<Incoming>| {
                            let db_p = db_p.clone();
                            let ctr = Arc::clone(&ctr);
                            async move {
                                if *req.method() == Method::POST {
                                    let c = ctr.fetch_add(1, Ordering::SeqCst) as u32;
                                    fs::write(&db_p, make_fake_sqlite(2, c, (c & 0xFF) as u8)).unwrap();
                                }
                                Ok::<_, !>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                            }
                        }),
                    )
                    .await;
            });
            up_conns_srv.lock().await.push(h);
        }
    });

    let fatal_code = Arc::new(AtomicI32::new(0));
    let st = State::new(
        test_config(PathBuf::from("/nonexistent_vw_bin"), d1.clone(), upstream_port, None, Arc::clone(&fatal_code)),
        s1,
    );
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel();
    let st_srv = Arc::clone(&st);
    let p_jh = tokio::spawn(async move {
        let _ = serve_until(proxy_listener, st_srv, async move {
            let _ = stop_rx.await;
        })
        .await;
    });

    let http = HttpClient::new(None);
    assert_eq!(http.send_status(Method::GET, &format!("http://{proxy_addr}/ping"), &[], Bytes::new()).await.unwrap().0, StatusCode::OK);

    // 2a. Transient Firestore 500 -> returns 503 and does NOT trigger on_fatal
    mock.lock().await.fail_commit_status = Some(500);
    assert_eq!(http.send_status(Method::POST, &format!("http://{proxy_addr}/mutate"), &[], Bytes::new()).await.unwrap().0, StatusCode::SERVICE_UNAVAILABLE);
    sleep(Duration::from_millis(80)).await;
    assert_eq!(fatal_code.load(Ordering::SeqCst), 0, "transient 500 must not trigger fatal exit");
    mock.lock().await.fail_commit_status = None;

    // 2b. Successful commit transitioning unlocked->locked triggers respawn of /nonexistent_vw_bin -> fails and calls on_fatal(1)
    assert_eq!(http.send_status(Method::POST, &format!("http://{proxy_addr}/mutate"), &[], Bytes::new()).await.unwrap().0, StatusCode::OK);
    assert_eq!(fatal_code.load(Ordering::SeqCst), 1, "failed auto-lock respawn must trigger on_fatal(1)");

    // 2c. Stale head_time -> Firestore 400 -> returns 503 AND triggers on_fatal(1)
    fatal_code.store(0, Ordering::SeqCst);
    let d2 = temp_dir("proxy_err_2");
    let mut s2 = Store::new(Firestore::for_endpoint(&origin, "proj", "db"), &d2);
    s2.hydrate().await.unwrap();
    fs::write(d2.join("db.sqlite3"), make_fake_sqlite(2, 200, 0x44)).unwrap();
    s2.sync(true, false).await.unwrap();
    let commits_before = mock.lock().await.commits;
    assert_eq!(http.send_status(Method::POST, &format!("http://{proxy_addr}/mutate"), &[], Bytes::new()).await.unwrap().0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(mock.lock().await.commits, commits_before);
    sleep(Duration::from_millis(80)).await;
    assert_eq!(fatal_code.load(Ordering::SeqCst), 1, "Firestore 400 conflict must trigger on_fatal(1)");

    // 2d. Stop upstream -> both GET and POST return 502 Bad Gateway
    up_jh.abort();
    for h in up_conns.lock().await.drain(..) {
        h.abort();
    }
    sleep(Duration::from_millis(20)).await;
    assert_eq!(http.send_status(Method::GET, &format!("http://{proxy_addr}/ping"), &[], Bytes::new()).await.unwrap().0, StatusCode::BAD_GATEWAY);
    assert_eq!(http.send_status(Method::POST, &format!("http://{proxy_addr}/mutate"), &[], Bytes::new()).await.unwrap().0, StatusCode::BAD_GATEWAY);

    // 2e. Graceful shutdown via serve_until channel completes cleanly
    let _ = stop_tx.send(());
    p_jh.await.unwrap();
    let _ = fs::remove_dir_all(&d1);
    let _ = fs::remove_dir_all(&d2);
}

#[tokio::test]
async fn e2e_real_vaultwarden_signup_autolock_wipe_and_cold_restart() {
    let vw_bin = ensure_real_vaultwarden_bin().await;
    let (origin, mock) = start_mock_firestore(300).await;
    let http = HttpClient::new(None);

    // --- Boot 1: Fresh Vaultwarden ---
    let d1 = temp_dir("e2e_1");
    let up1 = pick_free_port().await;
    let (url1, st1, stop1, jh1) = boot_proxy(&origin, &vw_bin, &d1, up1).await;

    // 1. Streaming GET /alive works (including X-Forwarded-For & concurrent burst)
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

    let db_hdr = fs::read(d1.join("db.sqlite3")).unwrap();
    assert_eq!(u16::from_be_bytes([db_hdr[16], db_hdr[17]]), 1, "expected 64 KiB SQLite page size");
    let total_pages = db_hdr.len() / 65536;
    assert!(total_pages >= 2, "expected migrated Vaultwarden DB >= 2 pages");
    let initial_commits = mock.lock().await.commits;
    assert_eq!(initial_commits, 1);

    // Verify ENABLE_WEBSOCKET=false actually disables /notifications/hub in Vaultwarden 1.38.0
    let (ws_status, _) = http
        .send_status(Method::GET, &format!("{url1}/notifications/hub"), &[("upgrade", "websocket"), ("connection", "Upgrade")], Bytes::new())
        .await
        .unwrap();
    assert_ne!(ws_status, StatusCode::SWITCHING_PROTOCOLS, "WebSocket hub must be disabled");

    // 2. Pre-registration send-verification-email is read-only -> 0 Firestore writes, stays unlocked
    let (st_code, raw) = send_json(&http, Method::POST, &format!("{url1}/identity/accounts/register/send-verification-email"), &[], json!({ "email": "alice@example.com", "name": "Alice" })).await;
    assert!(st_code.is_success(), "send-verification-email failed: {st_code}");
    let token = String::from_utf8(raw.to_vec()).unwrap();
    assert_eq!(mock.lock().await.commits, initial_commits, "read-only POST should not commit");
    assert!(!st1.store.lock().await.locked);

    // 3. Finish registering user #1 -> commits to Firestore AND auto-locks Vaultwarden!
    let (st_code, raw) = send_json(
        &http,
        Method::POST,
        &format!("{url1}/identity/accounts/register/finish"),
        &[],
        json!({
            "email": "alice@example.com",
            "name": "Alice",
            "masterPasswordHash": "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY=",
            "masterPasswordHint": "",
            "userSymmetricKey": "2.AAAA|BBBB",
            "userAsymmetricKeys": { "publicKey": "PUBKEY", "encryptedPrivateKey": "2.CCCC|DDDD" },
            "kdf": 0,
            "kdfIterations": 600000,
            "emailVerificationToken": token
        }),
    ).await;
    assert!(st_code.is_success(), "register/finish failed: {st_code} {}", String::from_utf8_lossy(&raw));
    assert!(st1.store.lock().await.locked, "vault should auto-lock after first user");
    assert_eq!(mock.lock().await.commits, initial_commits + 1);

    // 4. User #2 registration MUST be rejected now that auto-lock restarted Vaultwarden!
    let (st_code, _) = send_json(&http, Method::POST, &format!("{url1}/identity/accounts/register/send-verification-email"), &[], json!({ "email": "bob@example.com", "name": "Bob" })).await;
    assert_eq!(st_code, StatusCode::BAD_REQUEST, "second signup should be blocked");

    // 5. Log in as Alice and save + update a cipher -> verify differential writes
    let (st_code, raw) = http.send_status(
        Method::POST,
        &format!("{url1}/identity/connect/token"),
        &[("content-type", "application/x-www-form-urlencoded"), ("bitwarden-client-version", "2026.1.0")],
        Bytes::from_static(b"grant_type=password&username=alice%40example.com&password=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY%3D&scope=api%20offline_access&client_id=web&deviceType=9&deviceIdentifier=dev1&deviceName=test"),
    ).await.unwrap();
    assert!(st_code.is_success(), "login failed: {st_code}");
    let access_token = serde_json::from_slice::<Value>(&raw).unwrap()["access_token"].as_str().unwrap().to_string();
    let bearer = format!("Bearer {access_token}");

    let (st_code, raw) = send_json(
        &http,
        Method::POST,
        &format!("{url1}/api/ciphers"),
        &[("authorization", &bearer)],
        json!({
            "type": 1,
            "name": "2.ENCRYPTED_SITE_NAME|MAC",
            "login": { "username": "2.USER|MAC", "password": "2.PASS|MAC" }
        }),
    ).await;
    assert!(st_code.is_success(), "create cipher failed: {st_code}");
    let cipher_id = serde_json::from_slice::<Value>(&raw).unwrap()["id"].as_str().unwrap().to_string();
    let cipher_writes = mock.lock().await.last_write_count;
    assert!(cipher_writes < total_pages / 2, "expected differential commit, got {cipher_writes} writes out of {total_pages} pages");

    let (st_code, _) = send_json(
        &http,
        Method::PUT,
        &format!("{url1}/api/ciphers/{cipher_id}"),
        &[("authorization", &bearer)],
        json!({
            "type": 1,
            "name": "2.UPDATED_SITE_NAME|MAC",
            "login": { "username": "2.USER|MAC", "password": "2.PASS2|MAC" }
        }),
    ).await;
    assert!(st_code.is_success(), "update cipher failed: {st_code}");
    let put_writes = mock.lock().await.last_write_count;
    assert!(put_writes < total_pages / 2, "expected differential PUT commit, got {put_writes} writes out of {total_pages} pages");

    let _ = stop1.send(());
    jh1.await.unwrap();
    assert!(TcpStream::connect(("127.0.0.1", up1)).await.is_err(), "shutdown must kill Vaultwarden child");
    fs::remove_dir_all(&d1).unwrap();
    let commits_before_cold_start = mock.lock().await.commits;

    // --- Boot 2: Cold start into empty dir purely from Firestore ---
    let d2 = temp_dir("e2e_2");
    let up2 = pick_free_port().await;
    let (url2, st2, stop2, jh2) = boot_proxy(&origin, &vw_bin, &d2, up2).await;

    assert_eq!(mock.lock().await.commits, commits_before_cold_start);
    assert!(st2.store.lock().await.locked);

    let sync_json: Value = http
        .get_json(&format!("{url2}/api/sync"), &[("authorization", &bearer), ("bitwarden-client-version", "2026.1.0")])
        .await.unwrap();
    let ciphers = sync_json["ciphers"].as_array().unwrap();
    assert_eq!(ciphers.len(), 1);
    assert_eq!(ciphers[0]["name"], "2.UPDATED_SITE_NAME|MAC");

    let _ = stop2.send(());
    jh2.await.unwrap();
    assert!(TcpStream::connect(("127.0.0.1", up2)).await.is_err(), "shutdown must kill Vaultwarden child");
    let _ = fs::remove_dir_all(&d2);
}
