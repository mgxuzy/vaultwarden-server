use crate::{
    crypto,
    drive::Drive,
    firestore::{DocJson, Firestore, Precond},
    http::{BoxError, GOOGLE_API_ORIGIN, GOOGLE_OAUTH_TOKEN_URL, HttpError, OAuthCreds, err500},
};
use base64::engine::{Engine, general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex as StdMutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex as AsyncMutex, RwLock as AsyncRwLock};
use vw_core::{
    BLOB_ROOTS, MAX_PREV_DBS, is_valid_blob_key, next_epoch, prune_count, should_sweep_orphans,
    transition_lock,
};

pub const AUTH_DOC: &str = "vw/auth";
pub const HEAD_DOC: &str = "vw/head";
const HYD_TMP_MARKER: &str = ".vwhyd.";
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Head {
    pub epoch: u64,
    pub locked: bool,
    pub dek: String,
    #[serde(default)]
    pub db_id: String,
    #[serde(default)]
    pub prev_db_ids: Vec<String>,
    #[serde(default)]
    pub rsa_pem: String,
    #[serde(default)]
    pub cfg_json: String,
    #[serde(default)]
    pub blobs: BTreeMap<String, String>,
}

struct BlobIndex {
    dek: [u8; 32],
    blobs: BTreeMap<String, String>,
}

struct ActiveBlob {
    dl_lock: AsyncMutex<()>,
    refs: StdMutex<usize>,
}

impl ActiveBlob {
    fn lock_refs(&self) -> MutexGuard<'_, usize> {
        self.refs.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Concurrent, refcounted lazy blob hydrator shared between `Store` and `proxy`.
pub struct BlobHydrator {
    drive: Arc<Drive>,
    dir: PathBuf,
    index: AsyncRwLock<BlobIndex>,
    active: AsyncMutex<HashMap<String, Arc<ActiveBlob>>>,
}

/// RAII lease keeping a downloaded blob hydrated on disk until the HTTP response body finishes streaming.
pub struct BlobLease {
    hydrator: Arc<BlobHydrator>,
    rel: String,
    entry: Arc<ActiveBlob>,
}

impl Drop for BlobLease {
    fn drop(&mut self) {
        let mut refs = self.entry.lock_refs();
        *refs = refs.saturating_sub(1);
        if *refs == 0 {
            let path = self.hydrator.dir.join(&self.rel);
            if path.exists() {
                let _ = write_private_atomic(&path, &[]);
            }
        }
    }
}

impl BlobHydrator {
    fn new(drive: Arc<Drive>, dir: PathBuf) -> Self {
        Self {
            drive,
            dir,
            index: AsyncRwLock::new(BlobIndex { dek: [0u8; 32], blobs: BTreeMap::new() }),
            active: AsyncMutex::new(HashMap::new()),
        }
    }

    async fn sync_index(&self, dek: [u8; 32], blobs: &BTreeMap<String, String>) {
        let mut g = self.index.write().await;
        g.dek = dek;
        g.blobs = blobs.clone();
    }

    /// Hydrates `rel` from Google Drive if registered in `vw/head.blobs`; coalesces concurrent readers.
    pub async fn acquire(self: &Arc<Self>, rel: &str) -> Result<Option<BlobLease>, HttpError> {
        let (dek, file_id) = {
            let g = self.index.read().await;
            let Some(fid) = g.blobs.get(rel) else { return Ok(None); };
            (g.dek, fid.clone())
        };
        let entry = {
            let mut m = self.active.lock().await;
            Arc::clone(m.entry(rel.to_owned()).or_insert_with(|| {
                Arc::new(ActiveBlob { dl_lock: AsyncMutex::new(()), refs: StdMutex::new(0) })
            }))
        };
        let _dl = entry.dl_lock.lock().await;
        let need_fetch = {
            let mut refs = entry.lock_refs();
            if *refs > 0 {
                *refs += 1;
                false
            } else {
                true
            }
        };
        if need_fetch {
            let frame = self.drive.download(&file_id).await?;
            let plain = crypto::open(&dek, &frame)?;
            write_private_atomic(&self.dir.join(rel), &plain).map_err(err500)?;
            *entry.lock_refs() = 1;
        }
        drop(_dl);
        Ok(Some(BlobLease { hydrator: Arc::clone(self), rel: rel.to_owned(), entry }))
    }
}

fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

fn write_private_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("tmp");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!("{name}{HYD_TMP_MARKER}{seq}"));
    let res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new().create_new(true).write(true).mode(0o600).open(&tmp)?;
        f.write_all(data)?;
        fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn read_changed(path: &Path, current: &str) -> Option<String> {
    fs::read_to_string(path).ok().filter(|s| !s.is_empty() && s != current)
}

fn decode_dek(b64: &str) -> Result<[u8; 32], BoxError> {
    STANDARD
        .decode(b64)?
        .try_into()
        .map_err(|_| "invalid dek length (expected 32 bytes)".into())
}

/// Howard Hinnant's civil-from-days UTC formatter (`YYYY-MM-DDTHH:MM:SSZ`) for zero-dep RFC 3339 cutoff comparison.
pub fn utc_rfc3339(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

fn scan_disk_blobs(dir: &Path) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for root in BLOB_ROOTS {
        let Ok(dirs) = fs::read_dir(dir.join(root)) else { continue };
        for d in dirs.flatten() {
            let n1 = d.file_name();
            let Some(seg1) = n1.to_str() else { continue };
            let Ok(files) = fs::read_dir(d.path()) else { continue };
            for f in files.flatten() {
                let n2 = f.file_name();
                let Some(seg2) = n2.to_str() else { continue };
                if seg2.contains(HYD_TMP_MARKER) {
                    continue;
                }
                let rel = format!("{root}/{seg1}/{seg2}");
                if is_valid_blob_key(rel.as_bytes()) && f.file_type().is_ok_and(|t| t.is_file()) {
                    found.insert(rel);
                }
            }
        }
    }
    found
}

pub struct Store {
    fs: Firestore,
    drive: Arc<Drive>,
    hydrator: Arc<BlobHydrator>,
    dir: PathBuf,
    db_path: PathBuf,
    key_path: PathBuf,
    cfg_path: PathBuf,
    head: Head,
    dek: [u8; 32],
    head_time: String,
    db_hash: Option<[u8; 32]>,
}

impl Store {
    pub fn new(fs: Firestore, drive: Drive, dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        let drive = Arc::new(drive);
        let hydrator = Arc::new(BlobHydrator::new(Arc::clone(&drive), dir.clone()));
        Self {
            fs,
            drive,
            hydrator,
            db_path: dir.join("db.sqlite3"),
            key_path: dir.join("rsa_key.pem"),
            cfg_path: dir.join("config.json"),
            dir,
            head: Head::default(),
            dek: [0u8; 32],
            head_time: String::new(),
            db_hash: None,
        }
    }

    /// Cold-start bootstrap: 1 Firestore `batchGet` for `vw/auth` + `vw/head`, builds `Drive`,
    /// then hydrates DB + inlined keys + 0-byte stubs in 1 Drive `GET`.
    pub async fn connect_and_hydrate(
        fs: Firestore,
        dir: impl Into<PathBuf>,
        shared_folder_id: Option<&str>,
    ) -> Result<Self, BoxError> {
        Self::connect_and_hydrate_endpoints(
            fs,
            dir,
            shared_folder_id,
            GOOGLE_API_ORIGIN,
            GOOGLE_OAUTH_TOKEN_URL,
        )
        .await
    }

    pub async fn connect_and_hydrate_endpoints(
        fs: Firestore,
        dir: impl Into<PathBuf>,
        shared_folder_id: Option<&str>,
        api_origin: &str,
        oauth_token_url: &str,
    ) -> Result<Self, BoxError> {
        let docs = fs.batch_get(&[AUTH_DOC, HEAD_DOC]).await?;
        let drive = if let Some(folder) = shared_folder_id.filter(|s| !s.is_empty()) {
            let token_url = fs
                .meta_token_url()
                .ok_or("DRIVE_FOLDER_ID requires GCE metadata token source")?;
            Drive::from_shared_drive_origin(fs.http().clone(), api_origin, token_url, folder)
        } else {
            let auth_doc = docs[0]
                .as_ref()
                .ok_or("missing Firestore vw/auth (run deploy to link Google Drive)")?;
            let creds: OAuthCreds = serde_json::from_str(&auth_doc.json)?;
            Drive::from_oauth_endpoints(fs.http().clone(), api_origin, oauth_token_url, creds)
        };
        let mut store = Self::new(fs, drive, dir);
        store.apply_head_doc(docs[1].clone()).await?;
        Ok(store)
    }

    pub fn hydrator(&self) -> Arc<BlobHydrator> {
        Arc::clone(&self.hydrator)
    }

    pub fn head(&self) -> &Head {
        &self.head
    }

    pub fn locked(&self) -> bool {
        self.head.locked
    }

    pub async fn hydrate(&mut self) -> Result<(), BoxError> {
        let docs = self.fs.batch_get(&[HEAD_DOC]).await?;
        self.apply_head_doc(docs.into_iter().next().flatten()).await
    }

    async fn apply_head_doc(&mut self, doc: Option<DocJson>) -> Result<(), BoxError> {
        ensure_private_dir(&self.dir)?;
        self.head_time.clear();
        self.db_hash = None;

        let Some(doc) = doc else {
            self.dek = crypto::random_bytes::<32>()?;
            self.head = Head { dek: STANDARD.encode(self.dek), ..Head::default() };
            self.hydrator.sync_index(self.dek, &self.head.blobs).await;
            return Ok(());
        };

        let head: Head = serde_json::from_str(&doc.json)?;
        let dek = decode_dek(&head.dek)?;
        for rel in head.blobs.keys() {
            if !is_valid_blob_key(rel.as_bytes()) {
                return Err(format!("invalid blob key in vw/head: {rel}").into());
            }
        }
        if !head.rsa_pem.is_empty() {
            write_private_atomic(&self.key_path, head.rsa_pem.as_bytes())?;
        }
        if !head.cfg_json.is_empty() {
            write_private_atomic(&self.cfg_path, head.cfg_json.as_bytes())?;
        }
        if !head.db_id.is_empty() {
            let frame = self.drive.download(&head.db_id).await?;
            let db_bytes = crypto::open(&dek, &frame)?;
            write_private_atomic(&self.db_path, &db_bytes)?;
            self.db_hash = Some(crypto::sha256(&db_bytes));
        }
        for rel in head.blobs.keys() {
            write_private_atomic(&self.dir.join(rel), &[])?;
        }
        self.head_time = doc.update_time;
        self.dek = dek;
        self.head = head;
        self.hydrator.sync_index(self.dek, &self.head.blobs).await;
        Ok(())
    }

    async fn cleanup_ids(&self, ids: &[String]) {
        for id in ids {
            let _ = self.drive.delete(id).await;
        }
    }

    async fn seal_and_upload(
        &self,
        epoch: u64,
        seq: &mut u32,
        name: &str,
        plain: &[u8],
        compress: bool,
        uploaded_ids: &mut Vec<String>,
    ) -> Result<String, HttpError> {
        let s = *seq;
        *seq = s.checked_add(1).ok_or_else(|| err500("seq overflow"))?;
        let frame = crypto::seal(&self.dek, epoch, s, plain, compress);
        let fid = self.drive.upload(name, &frame).await?;
        uploaded_ids.push(fid.clone());
        Ok(fid)
    }

    /// Persists changed `db.sqlite3`, `rsa_key.pem`, `config.json`, and `attachments/*` / `sends/*`
    /// via immutable AEAD Drive uploads + atomic Firestore CAS on `vw/head`.
    #[optimize(speed)]
    pub async fn sync(
        &mut self,
        lock_on_write: bool,
        has_signups_override: bool,
    ) -> Result<bool, HttpError> {
        let db_update = match fs::read(&self.db_path) {
            Ok(b) if !b.is_empty() => {
                let h = crypto::sha256(&b);
                (Some(h) != self.db_hash).then_some((b, h))
            }
            Ok(_) => None,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(err500(e)),
        };
        let rsa_update = read_changed(&self.key_path, &self.head.rsa_pem);
        let cfg_update = read_changed(&self.cfg_path, &self.head.cfg_json);

        let disk_blobs = scan_disk_blobs(&self.dir);
        let new_blobs: Vec<String> =
            disk_blobs.iter().filter(|k| !self.head.blobs.contains_key(*k)).cloned().collect();
        let del_blobs: Vec<(String, String)> = self
            .head
            .blobs
            .iter()
            .filter(|(k, _)| !disk_blobs.contains(*k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        if db_update.is_none()
            && rsa_update.is_none()
            && cfg_update.is_none()
            && new_blobs.is_empty()
            && del_blobs.is_empty()
        {
            return Ok(false);
        }

        let next_ep = next_epoch(self.head.epoch).ok_or_else(|| err500("epoch overflow"))?;
        let mut uploaded_ids = Vec::new();

        let commit_res: Result<(Head, Vec<String>, bool, String), HttpError> = async {
            let mut seq = 0u32;
            let mut next_head = self.head.clone();
            next_head.epoch = next_ep;

            if let Some((ref plain, _)) = db_update {
                let fid = self
                    .seal_and_upload(
                        next_ep,
                        &mut seq,
                        &format!("db-{next_ep}.vwd"),
                        plain,
                        true,
                        &mut uploaded_ids,
                    )
                    .await?;
                if !next_head.db_id.is_empty() {
                    next_head.prev_db_ids.insert(0, next_head.db_id);
                }
                next_head.db_id = fid;
            }

            for rel in &new_blobs {
                let raw = fs::read(self.dir.join(rel)).map_err(err500)?;
                let name = format!("blob-{next_ep}-{seq}.vwd");
                let fid = self
                    .seal_and_upload(next_ep, &mut seq, &name, &raw, false, &mut uploaded_ids)
                    .await?;
                next_head.blobs.insert(rel.clone(), fid);
            }

            let n_prune = prune_count(next_head.prev_db_ids.len(), MAX_PREV_DBS);
            let mut prune_ids =
                next_head.prev_db_ids.split_off(next_head.prev_db_ids.len() - n_prune);
            if let Some(s) = rsa_update {
                next_head.rsa_pem = s;
            }
            if let Some(s) = cfg_update {
                next_head.cfg_json = s;
            }
            for (k, fid) in del_blobs {
                next_head.blobs.remove(&k);
                prune_ids.push(fid);
            }

            let tr = transition_lock(self.head.locked, lock_on_write, has_signups_override);
            next_head.locked = tr.next_locked;

            let next_json = serde_json::to_string(&next_head).map_err(err500)?;
            let precond = if self.head_time.is_empty() {
                Precond::MustNotExist
            } else {
                Precond::UpdateTime(&self.head_time)
            };
            let new_ut = self.fs.commit_doc(HEAD_DOC, precond, &next_json).await?;
            Ok((next_head, prune_ids, tr.should_respawn, new_ut))
        }
        .await;

        let (next_head, prune_ids, should_respawn, new_ut) = match commit_res {
            Ok(v) => v,
            Err(e) => {
                self.cleanup_ids(&uploaded_ids).await;
                return Err(e);
            }
        };

        self.head = next_head;
        self.head_time = new_ut;
        if let Some((_, h)) = db_update {
            self.db_hash = Some(h);
        }
        self.hydrator.sync_index(self.dek, &self.head.blobs).await;

        for rel in &new_blobs {
            let _ = write_private_atomic(&self.dir.join(rel), &[]);
        }
        self.cleanup_ids(&prune_ids).await;

        if should_sweep_orphans(self.head.epoch) {
            self.sweep_orphans().await;
        }
        Ok(should_respawn)
    }

    pub async fn sweep_orphans(&self) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        self.sweep_orphans_before(&utc_rfc3339(now.saturating_sub(3600))).await;
    }

    pub async fn sweep_orphans_before(&self, cutoff: &str) {
        let Ok(files) = self.drive.list_files().await else { return };
        let live: HashSet<&str> = std::iter::once(self.head.db_id.as_str())
            .chain(self.head.prev_db_ids.iter().map(String::as_str))
            .chain(self.head.blobs.values().map(String::as_str))
            .collect();
        for f in files {
            if !live.contains(f.id.as_str())
                && (f.created_time.is_empty() || f.created_time.as_str() < cutoff)
            {
                let _ = self.drive.delete(&f.id).await;
            }
        }
    }
}
