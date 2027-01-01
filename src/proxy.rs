use crate::{
    http::{BoxError, HttpError},
    store::{BlobHydrator, BlobLease, Store},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Either, Full};
use hyper::{
    Method, Request, Response, StatusCode, Uri,
    body::{Body, Incoming},
    http::uri::{Authority, PathAndQuery, Scheme},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
};
use std::{env, future::Future, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::Command,
    signal::unix::{SignalKind, signal},
    sync::{Mutex, RwLock, oneshot},
    task::JoinHandle,
    time::sleep,
};
use vw_core::blob_key_from_path;

pub type FatalHook = Arc<dyn Fn(i32) + Send + Sync>;
type ChildSlot = Option<(oneshot::Sender<()>, JoinHandle<()>)>;

pub struct Config {
    pub vw_bin: PathBuf,
    pub web_vault: PathBuf,
    pub data_dir: PathBuf,
    pub upstream_port: u16,
    pub signups_override: Option<bool>,
    pub disable_web_vault: bool,
    pub ip_header: Option<String>,
    pub on_fatal: FatalHook,
}

impl Config {
    pub fn from_env() -> Self {
        Self::from_getter(|k| env::var(k).ok())
    }

    pub fn from_getter(get: impl Fn(&str) -> Option<String>) -> Self {
        let path_or = |k: &str, def: &str| get(k).map_or_else(|| PathBuf::from(def), PathBuf::from);
        let web_vault = path_or("WEB_VAULT_FOLDER", "./web-vault");
        let disable_web_vault = get("WEB_VAULT_ENABLED").is_none() && !web_vault.exists();
        Self {
            vw_bin: path_or("VW_BIN", "./vaultwarden"),
            data_dir: path_or("DATA_FOLDER", "/dev/shm/vw"),
            upstream_port: get("VW_PORT").and_then(|v| v.parse().ok()).unwrap_or(8081),
            signups_override: get("SIGNUPS_ALLOWED").map(|v| v == "true"),
            disable_web_vault,
            ip_header: get("IP_HEADER").is_none().then(|| "X-Forwarded-For".into()),
            web_vault,
            on_fatal: Arc::new(|code| std::process::exit(code)),
        }
    }
}

pub struct State {
    cfg: Config,
    authority: Authority,
    client: Client<HttpConnector, Incoming>,
    hydrator: Arc<BlobHydrator>,
    pub store: Mutex<Store>,
    vw: RwLock<ChildSlot>,
}

async fn stop_child(slot: &mut ChildSlot) {
    if let Some((tx, handle)) = slot.take() {
        let _ = tx.send(());
        let _ = handle.await;
    }
}

async fn wait_alive(upstream: &str, mut dead: oneshot::Receiver<i32>) -> Result<(), BoxError> {
    let mut buf = [0u8; 16];
    for _ in 0..600 {
        if let Ok(mut s) = TcpStream::connect(upstream).await {
            let _ = s.write_all(b"GET /alive HTTP/1.0\r\nHost: localhost\r\n\r\n").await;
            if s.read(&mut buf).await.is_ok_and(|n| buf[..n].get(9..12) == Some(b"200")) {
                return Ok(());
            }
        }
        tokio::select! {
            biased;
            code = &mut dead => return Err(format!("Vaultwarden exited during startup (code {})", code.unwrap_or(1)).into()),
            _ = sleep(Duration::from_millis(15)) => {}
        }
    }
    Err("Vaultwarden startup timeout".into())
}

impl State {
    pub fn new(cfg: Config, store: Store) -> Arc<Self> {
        let authority = format!("127.0.0.1:{}", cfg.upstream_port)
            .parse()
            .expect("valid upstream authority");
        let mut conn = HttpConnector::new();
        conn.set_nodelay(true);
        let hydrator = store.hydrator();
        Arc::new(Self {
            cfg,
            authority,
            client: Client::builder(TokioExecutor::new()).build(conn),
            hydrator,
            store: Mutex::new(store),
            vw: RwLock::new(None),
        })
    }

    pub async fn start_vw(&self, allow_signups: bool) -> Result<(), BoxError> {
        let mut slot = self.vw.write().await;
        stop_child(&mut slot).await;

        let port = self.cfg.upstream_port.to_string();
        let signups = allow_signups.to_string();
        let mut cmd = Command::new(&self.cfg.vw_bin);
        cmd.env("DATA_FOLDER", &self.cfg.data_dir)
            .env("WEB_VAULT_FOLDER", &self.cfg.web_vault)
            .envs([
                ("ROCKET_ADDRESS", "127.0.0.1"),
                ("ROCKET_PORT", &port),
                ("SIGNUPS_ALLOWED", &signups),
                ("ENABLE_DB_WAL", "false"),
                ("JOB_POLL_INTERVAL_MS", "0"),
                ("ENABLE_WEBSOCKET", "false"),
                ("DATABASE_CONN_INIT", "PRAGMA busy_timeout=5000; PRAGMA synchronous=OFF;"),
            ])
            .kill_on_drop(true);
        if let Some(hdr) = &self.cfg.ip_header {
            cmd.env("IP_HEADER", hdr);
        }
        if self.cfg.disable_web_vault {
            cmd.env("WEB_VAULT_ENABLED", "false");
        }
        let mut child = cmd.spawn()?;

        let (tx, rx) = oneshot::channel();
        let (dead_tx, dead_rx) = oneshot::channel();
        let on_fatal = Arc::clone(&self.cfg.on_fatal);
        *slot = Some((
            tx,
            tokio::spawn(async move {
                tokio::select! {
                    _ = rx => { let _ = child.kill().await; let _ = child.wait().await; }
                    s = child.wait() => {
                        let code = s.ok().and_then(|x| x.code()).unwrap_or(1);
                        if dead_tx.send(code).is_err() { on_fatal(code); }
                    }
                }
            }),
        ));
        wait_alive(self.authority.as_str(), dead_rx).await
    }

    pub async fn shutdown(&self) {
        let mut store = self.store.lock().await;
        stop_child(&mut *self.vw.write().await).await;
        let _ = store.sync(false, true).await;
    }

    async fn maybe_hydrate(&self, req: &Request<Incoming>) -> Result<Option<BlobLease>, HttpError> {
        if matches!(*req.method(), Method::GET | Method::HEAD)
            && req.uri().query().is_some()
            && let Some(key) = blob_key_from_path(req.uri().path().as_bytes())
            && let Ok(rel) = std::str::from_utf8(key)
        {
            return self.hydrator.acquire(rel).await;
        }
        Ok(None)
    }
}

fn err_res<B>(code: StatusCode, msg: &'static str) -> Response<Either<B, Full<Bytes>>> {
    let mut r = Response::new(Either::Right(Full::new(Bytes::from_static(msg.as_bytes()))));
    *r.status_mut() = code;
    r
}

#[optimize(speed)]
fn rewrite_uri(uri: &Uri, authority: &Authority) -> Option<Uri> {
    let mut parts = uri.clone().into_parts();
    parts.scheme = Some(Scheme::HTTP);
    parts.authority = Some(authority.clone());
    parts.path_and_query.get_or_insert_with(|| PathAndQuery::from_static("/"));
    Uri::from_parts(parts).ok()
}

#[optimize(speed)]
pub async fn handle(
    mut req: Request<Incoming>,
    st: Arc<State>,
) -> Result<Response<Either<impl Body<Data = Bytes, Error = hyper::Error>, Full<Bytes>>>, !> {
    let Some(uri) = rewrite_uri(req.uri(), &st.authority) else {
        return Ok(err_res(StatusCode::BAD_REQUEST, "bad uri"));
    };
    *req.uri_mut() = uri;

    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        let Ok(lease) = st.maybe_hydrate(&req).await else {
            return Ok(err_res(StatusCode::SERVICE_UNAVAILABLE, "blob fetch failed"));
        };
        let _g = st.vw.read().await;
        return Ok(match st.client.request(req).await {
            Ok(r) => r.map(|inner| Either::Left(inner.map_frame(move |f| { let _ = &lease; f }))),
            Err(_) => err_res(StatusCode::BAD_GATEWAY, "upstream error"),
        });
    }

    let mut store = st.store.lock().await;
    let Ok(r) = st.client.request(req).await else {
        return Ok(err_res(StatusCode::BAD_GATEWAY, "upstream error"));
    };
    let (mut parts, body) = r.into_parts();
    let Ok(collected) = body.collect().await else {
        return Ok(err_res(StatusCode::BAD_GATEWAY, "upstream body error"));
    };
    parts.headers.remove(hyper::header::TRANSFER_ENCODING);
    parts.headers.remove(hyper::header::CONNECTION);
    match store.sync(true, st.cfg.signups_override.is_some()).await {
        Ok(should_respawn) => {
            if should_respawn && st.start_vw(false).await.is_err() {
                (st.cfg.on_fatal)(1);
            }
            Ok(Response::from_parts(parts, Either::Right(Full::new(collected.to_bytes()))))
        }
        Err(e) => {
            if e.status == 400 {
                let on_fatal = Arc::clone(&st.cfg.on_fatal);
                tokio::spawn(async move {
                    sleep(Duration::from_millis(50)).await;
                    on_fatal(1);
                });
            }
            Ok(err_res(StatusCode::SERVICE_UNAVAILABLE, "sync failed; retry"))
        }
    }
}

pub async fn serve_until(
    listener: TcpListener,
    st: Arc<State>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), BoxError> {
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => { st.shutdown().await; return Ok(()); }
            res = listener.accept() => {
                let (stream, _) = res?;
                let _ = stream.set_nodelay(true);
                let st = Arc::clone(&st);
                tokio::spawn(async move {
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service_fn(move |r| handle(r, Arc::clone(&st))))
                        .await;
                });
            }
        }
    }
}

pub async fn serve(listener: TcpListener, st: Arc<State>) -> Result<(), BoxError> {
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    serve_until(listener, st, async move {
        tokio::select! { _ = sigterm.recv() => {} _ = sigint.recv() => {} }
    })
    .await
}
