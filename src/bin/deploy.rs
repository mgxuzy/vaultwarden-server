use http_body_util::BodyExt;
use serde::Deserialize;
use std::{env, fs, os::unix::fs::PermissionsExt, path::Path, process::Stdio};
use tokio::{io::AsyncWriteExt, process::Command, task::JoinSet};
use vw_run::http::{BoxError, HttpClient};

const IMAGE: &str = "dani-garcia/vaultwarden";
const MUSL: &str = "x86_64-unknown-linux-musl";
type Res<T = ()> = Result<T, BoxError>;

#[derive(Deserialize)] struct Tok { token: String }
#[derive(Deserialize)] struct Idx { manifests: Vec<IdxEntry> }
#[derive(Deserialize)] struct IdxEntry { digest: String, platform: Option<Plat> }
#[derive(Deserialize)] struct Plat { os: String, architecture: String }
#[derive(Deserialize)] struct Manifest { config: Digest, layers: Vec<Digest> }
#[derive(Deserialize)] struct Digest { digest: String }
#[derive(Deserialize)] struct Config { history: Vec<Hist> }
#[derive(Deserialize)] struct Hist { #[serde(default)] empty_layer: bool, #[serde(default)] created_by: String }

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
    let mut body = http.get_stream(&format!("https://ghcr.io/v2/{IMAGE}/blobs/{digest}"), &[("authorization", &auth)]).await?;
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
        &format!("https://ghcr.io/v2/{IMAGE}/manifests/{tag}"),
        &[("authorization", &auth), ("accept", "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json")],
    ).await?;
    let digest = idx.manifests.iter()
        .find(|m| m.platform.as_ref().is_some_and(|p| p.os == "linux" && p.architecture == "amd64"))
        .map(|m| m.digest.as_str()).ok_or("no linux/amd64 manifest")?;
    if Path::new("./vaultwarden").exists() && Path::new("./web-vault").exists() && fs::read_to_string(".vw-digest").ok().as_deref() == Some(digest) {
        return Ok(());
    }

    let mf: Manifest = http.get_json(
        &format!("https://ghcr.io/v2/{IMAGE}/manifests/{digest}"),
        &[("authorization", &auth), ("accept", "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")],
    ).await?;
    let cfg: Config = http.get_json(
        &format!("https://ghcr.io/v2/{IMAGE}/blobs/{}", mf.config.digest),
        &[("authorization", &auth)],
    ).await?;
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

#[tokio::main(flavor = "current_thread")]
async fn main() -> Res {
    let service = env::var("SERVICE").unwrap_or_else(|_| "vaultwarden".into());
    let db = env::var("FIRESTORE_DB").unwrap_or_else(|_| format!("{service}-db"));
    let tag = env::var("VW_TAG").unwrap_or_else(|_| "alpine".into());
    let req_domain = env::args().nth(1).unwrap_or_default();

    let mut project = Gcloud::raw(&["config", "get", "project"], false, true).await.unwrap_or_default();
    if project.is_empty() || project == "(unset)" {
        Gcloud::raw(&["alpha", "express", "projects", "create", "--no-write-metadata"], true, false).await?;
        project = Gcloud::raw(&["config", "get", "project"], false, true).await?;
    }
    let bp = (env::var_os("CLOUDSDK_AUTH_ACCESS_TOKEN").is_some() || env::var_os("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE").is_some())
        .then(|| format!("--billing-project={project}"));
    let parent = format!("//cloudresourcemanager.googleapis.com/projects/{project}");
    let mut tag_args = vec!["resource-manager", "tags", "bindings", "list", "--parent", &parent, "--effective", "--format=value(namespacedTagValue)"];
    if let Some(b) = &bp { tag_args.push(b); }
    let tags = Gcloud::raw(&tag_args, false, true).await.unwrap_or_default();
    let is_starter = tags.lines().any(|t| t == "google/system:managedBy/GCP-SaaS");
    let region = env::var("REGION").ok().filter(|s| !s.is_empty())
        .or_else(|| tags.lines().find(|t| t.contains("preferred-region")).and_then(|t| t.rsplit('/').next()).filter(|s| !s.is_empty()).map(String::from))
        .unwrap_or_else(|| "us-east1".into());
    let gc = Gcloud { project, bp };

    for (f, s) in [
        ("Procfile", "web: ./server\n"),
        ("firestore.rules", "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} { allow read, write: if false; }\n  }\n}\n"),
        (".gcloudignore", ".git/\n.gitignore\n.cargo/\n.env*\n.vw-digest\nflake.nix\nflake.lock\nresult\nresult-*\nREADME.md\nsrc/\ncrates/\nscripts/\ntests/\ntarget/\nCargo.*\nfirestore.rules\n*.map\n"),
    ] {
        if !Path::new(f).exists() { fs::write(f, s)?; }
    }

    let http = HttpClient::new(None);
    tokio::try_join!(build_server(), pull_vaultwarden(&http, &tag), provision_firestore(&gc, &region, &db, is_starter))?;

    let filter = format!("route_name={service}");
    let map_args = ["alpha", "run", "domain-mappings", "list", "--region", &region, "--filter", &filter, "--format=value(metadata.name)", "--limit=20"];
    let desc_args = ["run", "services", "describe", &service, "--region", &region, "--format=value(status.url)"];
    let (mapped_raw, existing_url) = tokio::join!(gc.run(&map_args, false), gc.run(&desc_args, false));
    let mapped: Vec<String> = mapped_raw.unwrap_or_default().lines().filter(|l| !l.is_empty()).map(String::from).collect();
    let domain = if !req_domain.is_empty() { req_domain } else { mapped.first().cloned().unwrap_or_default() };
    let domain_url = if !domain.is_empty() { format!("https://{domain}") } else { existing_url.unwrap_or_default() };

    let env_flag = if domain_url.is_empty() {
        format!("--update-env-vars=FIRESTORE_DB={db}")
    } else {
        format!("--update-env-vars=FIRESTORE_DB={db},DOMAIN={domain_url}")
    };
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
        let mut upd = vec!["run", "services", "update", &service, "--region", &region, "--max=1", &uf];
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
