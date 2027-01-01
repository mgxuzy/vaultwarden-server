use base64::engine::{Engine, general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::{env, fs, os::unix::fs::PermissionsExt, path::Path, process::Stdio};
use tokio::{io::AsyncWriteExt, net::TcpListener, process::Command, sync::oneshot, task::JoinSet};
use vw_run::{
    crypto::{random_bytes, sha256},
    firestore::{Firestore, Precond, regional_origin},
    http::{BoxError, GOOGLE_OAUTH_TOKEN_URL, HttpClient, OAuthCreds, form_encode},
    store::AUTH_DOC,
};

const IMAGE: &str = "dani-garcia/vaultwarden";
const GHCR_REPO: &str = "https://ghcr.io/v2/dani-garcia/vaultwarden";
const MUSL: &str = "x86_64-unknown-linux-musl";
const DRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive.appdata";
type Res<T = ()> = Result<T, BoxError>;

#[derive(Deserialize)] struct Tok { token: String }
#[derive(Deserialize)] struct Idx { manifests: Vec<IdxEntry> }
#[derive(Deserialize)] struct IdxEntry { digest: String, platform: Option<Plat> }
#[derive(Deserialize)] struct Plat { os: String, architecture: String }
#[derive(Deserialize)] struct Manifest { config: Digest, layers: Vec<Digest> }
#[derive(Deserialize)] struct Digest { digest: String }
#[derive(Deserialize)] struct Config { history: Vec<Hist> }
#[derive(Deserialize)] struct Hist { #[serde(default)] empty_layer: bool, #[serde(default)] created_by: String }
#[derive(Deserialize)] struct OAuthFile { installed: Option<ClientPair>, web: Option<ClientPair> }
#[derive(Deserialize)] struct ClientPair { client_id: String, client_secret: String }
#[derive(Deserialize)] struct OAuthTokRes { #[serde(default)] refresh_token: String }

struct Gcloud { project: String, bp: Option<String> }

impl Gcloud {
    async fn raw(args: &[&str], inherit: bool, quiet: bool) -> Res<String> {
        let mut cmd = Command::new("gcloud");
        cmd.env("CLOUDSDK_CORE_INTERACTIVE_UX_STYLE", "OFF").args(args);
        if quiet { cmd.arg("--quiet"); }
        if inherit {
            return if cmd.status().await?.success() { Ok(String::new()) } else { Err(format!("gcloud {} failed", args.join(" ")).into()) };
        }
        let o = cmd.output().await?;
        if !o.status.success() { return Err(String::from_utf8_lossy(&o.stderr).trim().into()); }
        Ok(String::from_utf8_lossy(&o.stdout).trim().into())
    }

    async fn run(&self, args: &[&str], inherit: bool) -> Res<String> {
        let pf = format!("--project={}", self.project);
        let mut a = args.to_vec();
        a.push(&pf);
        if let Some(bp) = &self.bp { a.push(bp); }
        Self::raw(&a, inherit, true).await
    }
}

async fn build_server() -> Res {
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let use_musl = Command::new(rustc).args(["--print", "target-libdir", "--target", MUSL]).output().await.ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| Path::new(String::from_utf8_lossy(&o.stdout).trim()).exists());
    if !use_musl && !(cfg!(target_os = "linux") && cfg!(target_arch = "x86_64")) {
        return Err(format!("Missing target {MUSL} (use `nix develop` or `rustup target add {MUSL}`)").into());
    }
    let mut cmd = Command::new(cargo);
    cmd.args(["build", "--release", "--bin", "server"]);
    if use_musl {
        cmd.args(["--target", MUSL])
            .env("CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS", "-C target-feature=+crt-static");
    }
    if !cmd.status().await?.success() { return Err("cargo build failed".into()); }
    fs::copy(if use_musl { format!("target/{MUSL}/release/server") } else { "target/release/server".into() }, "./server")?;
    fs::set_permissions("./server", fs::Permissions::from_mode(0o755))?;
    Ok(())
}

async fn extract_layer(http: HttpClient, auth: String, digest: String) -> Res {
    let mut body = http.get_stream(&format!("{GHCR_REPO}/blobs/{digest}"), &[("authorization", &auth)]).await?;
    let mut tar = Command::new("tar").args(["--exclude=*.map", "-xzf", "-", "-C", "."]).stdin(Stdio::piped()).spawn()?;
    let mut stdin = tar.stdin.take().unwrap();
    while let Some(frame) = body.frame().await {
        if let Some(data) = frame?.data_ref() { stdin.write_all(data).await?; }
    }
    drop(stdin);
    if !tar.wait().await?.success() { return Err(format!("tar extract failed for {digest}").into()); }
    Ok(())
}

async fn pull_vaultwarden(http: &HttpClient, tag: &str) -> Res {
    let tok: Tok = http.get_json(&format!("https://ghcr.io/token?service=ghcr.io&scope=repository:{IMAGE}:pull"), &[]).await?;
    let auth = format!("Bearer {}", tok.token);
    let idx: Idx = http.get_json(
        &format!("{GHCR_REPO}/manifests/{tag}"),
        &[("authorization", &auth), ("accept", "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json")],
    ).await?;
    let digest = idx.manifests.iter()
        .find(|m| m.platform.as_ref().is_some_and(|p| p.os == "linux" && p.architecture == "amd64"))
        .map(|m| m.digest.as_str()).ok_or("no linux/amd64 manifest")?;
    if Path::new("./vaultwarden").exists() && Path::new("./web-vault").exists() && fs::read_to_string(".vw-digest").ok().as_deref() == Some(digest) {
        return Ok(());
    }

    let mf: Manifest = http.get_json(
        &format!("{GHCR_REPO}/manifests/{digest}"),
        &[("authorization", &auth), ("accept", "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")],
    ).await?;
    let cfg: Config = http.get_json(&format!("{GHCR_REPO}/blobs/{}", mf.config.digest), &[("authorization", &auth)]).await?;
    let cmds: Vec<&str> = cfg.history.iter().filter(|h| !h.empty_layer).map(|h| h.created_by.as_str()).collect();

    let _ = fs::remove_file(".vw-digest");
    let _ = fs::remove_dir_all("./web-vault");
    let mut jobs = JoinSet::new();
    for (i, layer) in mf.layers.iter().enumerate() {
        if cmds.get(i).is_some_and(|c| c.starts_with("COPY ") && (c.contains("web-vault") || c.contains("vaultwarden"))) {
            jobs.spawn(extract_layer(http.clone(), auth.clone(), layer.digest.clone()));
        }
    }
    while let Some(r) = jobs.join_next().await { r??; }
    if !Path::new("./vaultwarden").exists() || !Path::new("./web-vault").exists() {
        return Err("missing vaultwarden or web-vault after extraction".into());
    }
    fs::set_permissions("./vaultwarden", fs::Permissions::from_mode(0o755))?;
    fs::write(".vw-digest", digest)?;
    Ok(())
}

async fn provision_firestore(gc: &Gcloud, region: &str, db: &str, is_starter: bool) -> Res {
    if gc.run(&["firestore", "databases", "describe", "--database", db], false).await.is_err() {
        let mut args = vec!["firestore", "databases", "create", "--database", db, "--location", region, "--edition=enterprise", "--enable-firestore-data-access", "--enable-realtime-updates"];
        if is_starter { args.push("--free-tier-limited"); }
        gc.run(&args, true).await?;
    }
    let target = format!("cloud.firestore/{db}");
    gc.run(&["alpha", "firebase", "security-rules", "release", &target, "--source=firestore.rules"], true).await?;
    Ok(())
}

fn load_oauth_client(oauth_json: Option<&str>) -> Res<(String, String)> {
    if let Some(path) = oauth_json.filter(|s| !s.is_empty()) {
        let parsed: OAuthFile = serde_json::from_str(&fs::read_to_string(path)?)?;
        let pair = parsed.installed.or(parsed.web).ok_or("OAuth JSON missing installed/web block")?;
        return Ok((pair.client_id, pair.client_secret));
    }
    if let (Ok(id), Ok(sec)) = (env::var("GOOGLE_OAUTH_CLIENT_ID"), env::var("GOOGLE_OAUTH_CLIENT_SECRET"))
        && !id.is_empty() && !sec.is_empty()
    {
        return Ok((id, sec));
    }
    Err("Google Drive OAuth client not configured.\n\
         1. Create a Desktop OAuth client in Google Cloud Console (publish Audience -> Production; drive.appdata is non-sensitive and needs no audit).\n\
         2. Re-run with `--oauth-json client_secret.json` (or GOOGLE_OAUTH_CLIENT_ID + GOOGLE_OAUTH_CLIENT_SECRET), OR set DRIVE_FOLDER_ID for keyless Workspace Shared Drives.".into())
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        if k != key { return None; }
        let mut out = Vec::with_capacity(v.len());
        let b = v.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' && i + 2 < b.len()
                && let Ok(hex) = std::str::from_utf8(&b[i + 1..i + 3])
                && let Ok(byte) = u8::from_str_radix(hex, 16)
            {
                out.push(byte);
                i += 3;
            } else {
                out.push(if b[i] == b'+' { b' ' } else { b[i] });
                i += 1;
            }
        }
        String::from_utf8(out).ok()
    })
}

async fn bootstrap_drive_auth(http: &HttpClient, region: &str, project: &str, db: &str, reauth: bool, oauth_json: Option<&str>) -> Res {
    let token = Gcloud::raw(&["auth", "print-access-token"], false, true).await?;
    let fs = Firestore::with_bearer(&regional_origin(region), project, db, &token);
    if !reauth && fs.batch_get(&[AUTH_DOC]).await?[0].is_some() {
        println!("Drive OAuth already stored in Firestore ({AUTH_DOC}); pass --reauth to rotate.");
        return Ok(());
    }

    let (client_id, client_secret) = load_oauth_client(oauth_json)?;
    let verifier = URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
    let challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
    let state = URL_SAFE_NO_PAD.encode(random_bytes::<16>()?);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let redirect_uri = format!("http://127.0.0.1:{}", listener.local_addr()?.port());

    let auth_url = format!(
        "https://accounts.google.com/o/oauth2/v2/auth?{}",
        form_encode(&[
            ("response_type", "code"),
            ("access_type", "offline"),
            ("prompt", "consent"),
            ("code_challenge_method", "S256"),
            ("client_id", &client_id),
            ("redirect_uri", &redirect_uri),
            ("scope", DRIVE_SCOPE),
            ("code_challenge", &challenge),
            ("state", &state),
        ])
    );
    println!("Open to link Google Drive (appDataFolder):\n  {auth_url}");

    let (tx, rx) = oneshot::channel::<Result<String, String>>();
    let tx = std::sync::Arc::new(tokio::sync::Mutex::new(Some(tx)));
    let exp_state = state.clone();
    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else { return };
        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service_fn(move |req: Request<Incoming>| {
            let tx = std::sync::Arc::clone(&tx);
            let exp_state = exp_state.clone();
            async move {
                let q = req.uri().query().unwrap_or("");
                let res = match (parse_query_param(q, "code"), parse_query_param(q, "state")) {
                    (Some(code), Some(st)) if st == exp_state => Ok(code),
                    _ => Err(parse_query_param(q, "error").unwrap_or_else(|| "invalid OAuth callback".into())),
                };
                let ok = res.is_ok();
                let body = if ok { "Drive linked! You can close this tab." } else { "Authorization failed." };
                if let Some(ch) = tx.lock().await.take() { let _ = ch.send(res); }
                let mut r = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
                if !ok { *r.status_mut() = StatusCode::BAD_REQUEST; }
                Ok::<_, !>(r)
            }
        })).await;
    });

    let code = rx.await.map_err(|_| "OAuth callback canceled")??;
    let form = form_encode(&[
        ("grant_type", "authorization_code"),
        ("client_id", &client_id),
        ("client_secret", &client_secret),
        ("code", &code),
        ("code_verifier", &verifier),
        ("redirect_uri", &redirect_uri),
    ]);
    let tok: OAuthTokRes = http.post_json(
        GOOGLE_OAUTH_TOKEN_URL,
        &[("content-type", "application/x-www-form-urlencoded")],
        Bytes::from(form),
    ).await?;
    if tok.refresh_token.is_empty() {
        return Err("Google did not return a refresh_token (revoke prior grant and retry)".into());
    }
    let creds = OAuthCreds { client_id, client_secret, refresh_token: tok.refresh_token };
    fs.commit_doc(AUTH_DOC, Precond::None, &serde_json::to_string(&creds)?).await?;
    println!("Stored Drive OAuth credentials in IAM-locked Firestore ({AUTH_DOC}).");
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Res {
    let service = env::var("SERVICE").unwrap_or_else(|_| "vaultwarden".into());
    let db = env::var("FIRESTORE_DB").unwrap_or_else(|_| format!("{service}-db"));
    let tag = env::var("VW_TAG").unwrap_or_else(|_| "alpine".into());
    let shared_folder = env::var("DRIVE_FOLDER_ID").ok().filter(|s| !s.is_empty());

    let mut req_domain = String::new();
    let mut reauth = false;
    let mut oauth_json = env::var("OAUTH_CLIENT_JSON").ok();
    let mut args = env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--reauth" => reauth = true,
            "--oauth-json" => oauth_json = args.next(),
            _ if !a.starts_with('-') && req_domain.is_empty() => req_domain = a,
            _ => return Err(format!("unknown argument: {a}").into()),
        }
    }

    let mut project = Gcloud::raw(&["config", "get", "project"], false, true).await.unwrap_or_default();
    if project.is_empty() || project == "(unset)" {
        Gcloud::raw(&["alpha", "express", "projects", "create", "--no-write-metadata"], true, false).await?;
        project = Gcloud::raw(&["config", "get", "project"], false, true).await?;
    }
    let bp = (env::var_os("CLOUDSDK_AUTH_ACCESS_TOKEN").is_some() || env::var_os("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE").is_some())
        .then(|| format!("--billing-project={project}"));
    let parent = format!("//cloudresourcemanager.googleapis.com/projects/{project}");
    let tag_args = ["resource-manager", "tags", "bindings", "list", "--parent", &parent, "--effective", "--format=value(namespacedTagValue)"];
    let tags = Gcloud::raw(&tag_args, false, true).await.unwrap_or_default();
    let is_starter = tags.lines().any(|t| t == "google/system:managedBy/GCP-SaaS");
    let region = env::var("REGION").ok().filter(|s| !s.is_empty())
        .or_else(|| tags.lines().find(|t| t.contains("preferred-region")).and_then(|t| t.rsplit('/').next()).filter(|s| !s.is_empty()).map(String::from))
        .unwrap_or_else(|| "us-east1".into());
    let gc = Gcloud { project: project.clone(), bp };

    for (f, s) in [
        ("Procfile", include_str!("../../Procfile")),
        ("firestore.rules", include_str!("../../firestore.rules")),
        (".gcloudignore", include_str!("../../.gcloudignore")),
    ] {
        if !Path::new(f).exists() { fs::write(f, s)?; }
    }

    let http = HttpClient::new(None);
    tokio::try_join!(build_server(), pull_vaultwarden(&http, &tag), provision_firestore(&gc, &region, &db, is_starter))?;
    if shared_folder.is_none() {
        bootstrap_drive_auth(&http, &region, &project, &db, reauth, oauth_json.as_deref()).await?;
    }

    let filter = format!("route_name={service}");
    let map_args = ["alpha", "run", "domain-mappings", "list", "--region", &region, "--filter", &filter, "--format=value(metadata.name)", "--limit=20"];
    let desc_args = ["run", "services", "describe", &service, "--region", &region, "--format=value(status.url)"];
    let (mapped_raw, existing_url) = tokio::join!(gc.run(&map_args, false), gc.run(&desc_args, false));
    let mapped: Vec<String> = mapped_raw.unwrap_or_default().lines().filter(|l| !l.is_empty()).map(String::from).collect();
    let domain = if !req_domain.is_empty() { req_domain } else { mapped.first().cloned().unwrap_or_default() };
    let domain_url = if !domain.is_empty() { format!("https://{domain}") } else { existing_url.unwrap_or_default() };

    let mut env_pairs = vec![format!("FIRESTORE_DB={db}")];
    if !domain_url.is_empty() { env_pairs.push(format!("DOMAIN={domain_url}")); }
    if let Some(folder) = &shared_folder { env_pairs.push(format!("DRIVE_FOLDER_ID={folder}")); }
    let env_flag = format!("--update-env-vars={}", env_pairs.join(","));
    let dom_flag = format!("--domain={domain}");
    let mut dep = vec![
        "alpha", "run", "deploy", &service, "--source=.", "--no-build", "--base-image=osonly24",
        "--run-upload", "--region", &region, "--allow-unauthenticated", "--max=1", &env_flag,
    ];
    if is_starter { dep.push("--no-cpu-boost"); }
    if !domain.is_empty() && !mapped.contains(&domain) { dep.push(&dom_flag); }
    gc.run(&dep, true).await?;

    let live = if domain_url.is_empty() {
        let url = gc.run(&desc_args, false).await?;
        let uf = format!("--update-env-vars=DOMAIN={url}");
        let mut upd = vec!["alpha", "run", "services", "update", &service, "--region", &region, "--max=1", &uf];
        if is_starter { upd.push("--no-cpu-boost"); }
        gc.run(&upd, true).await?;
        url
    } else if !domain.is_empty() {
        format!("{domain_url} (new .cloud.run mappings propagate in ~8–10s)")
    } else {
        domain_url
    };
    println!("Live: {live}");
    Ok(())
}
