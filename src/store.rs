use crate::{
    firestore::Firestore,
    http::{BoxError, HttpError, err500},
};
use base64::engine::{Engine, Simd, general_purpose::PAD};
use bytes::Bytes;
use std::{
    fmt::{self, Write as _},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    mem,
    os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use vw_core::{
    DocKind, SQLITE_64K_SEED, SQLITE_HEADER_MIN, SQLITE_PAGE_SIZE, classify_doc_name,
    diff_page_indices, page_bounds, parse_header, place_hydrated_page, should_skip_sync,
    stale_page_range, transition_lock,
};

const COL: &str = "vw";

pub struct Store {
    fs: Firestore,
    b64: Simd,
    db_path: PathBuf,
    key_path: PathBuf,
    doc_prefix: String,
    shadow: Vec<u8>,
    disk_buf: Vec<u8>,
    head_time: String,
    last_counter: Option<u32>,
    last_pages: usize,
    has_rsa: bool,
    pub locked: bool,
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(path)?.write_all(data)
}

#[optimize(speed)]
fn push_blob(out: &mut String, b64: &Simd, prefix: &str, suffix: impl fmt::Display, precond_new: bool, raw: &[u8]) {
    out.push_str(if precond_new {
        ",{\"currentDocument\":{\"exists\":false},\"update\":{\"name\":\""
    } else {
        ",{\"update\":{\"name\":\""
    });
    let _ = write!(out, "{prefix}{suffix}");
    out.push_str("\",\"fields\":{\"b\":{\"bytesValue\":\"");
    b64.encode_string(raw, out);
    out.push_str("\"}}}}");
}

/// Seeds an empty 64 KiB-page SQLite 3 database if absent from Verus-verified `SQLITE_64K_SEED`.
pub fn ensure_64k_sqlite(path: &Path) -> std::io::Result<()> {
    let mut f = match OpenOptions::new().create_new(true).write(true).mode(0o600).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
        Err(e) => return Err(e),
    };
    f.write_all(&SQLITE_64K_SEED)?;
    f.set_len(SQLITE_PAGE_SIZE as u64)
}

impl Store {
    pub fn new(fs: Firestore, dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self {
            doc_prefix: format!("{}/{COL}/", fs.root()),
            fs,
            b64: Simd::standard(PAD),
            db_path: dir.join("db.sqlite3"),
            key_path: dir.join("rsa_key.pem"),
            shadow: Vec::new(),
            disk_buf: Vec::new(),
            head_time: String::new(),
            last_counter: None,
            last_pages: 0,
            has_rsa: false,
            locked: false,
        }
    }

    pub async fn hydrate(&mut self) -> Result<(), BoxError> {
        if let Some(dir) = self.db_path.parent() {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        self.shadow.clear();
        self.head_time.clear();
        self.last_counter = None;
        self.last_pages = 0;
        self.has_rsa = false;
        self.locked = false;
        let mut page_size = 0usize;

        self.fs.list_each(COL, |d| {
            match classify_doc_name(d.name.as_bytes()) {
                DocKind::Head => {
                    self.head_time = d.update_time;
                    self.last_pages = d.fields.n.and_then(|x| x.v.parse().ok()).unwrap_or(0);
                    self.locked = d.fields.l.is_some_and(|x| x.v);
                }
                DocKind::Rsa => if let Some(b) = d.fields.b {
                    self.disk_buf.clear();
                    self.b64.decode_vec(&b.v, &mut self.disk_buf)?;
                    write_private(&self.key_path, &self.disk_buf)?;
                    self.has_rsa = true;
                },
                DocKind::Page(idx) => if let Some(b) = d.fields.b {
                    self.disk_buf.clear();
                    self.b64.decode_vec(&b.v, &mut self.disk_buf)?;
                    if self.disk_buf.is_empty() { return Ok(()); }
                    if page_size == 0 {
                        page_size = self.disk_buf.len();
                        self.shadow.reserve(self.last_pages.saturating_mul(page_size));
                    }
                    if !place_hydrated_page(&mut self.shadow, idx, page_size, &self.disk_buf) {
                        return Err("invalid hydrated page".into());
                    }
                },
                DocKind::Other => {}
            }
            Ok(())
        }).await?;

        let exact = self.last_pages.saturating_mul(page_size);
        if exact == 0 { return Ok(()); }
        self.shadow.resize(exact, 0);
        write_private(&self.db_path, &self.shadow)?;
        if let Some(meta) = parse_header(&self.shadow, self.shadow.len()) {
            self.last_counter = Some(meta.counter);
        }
        Ok(())
    }

    #[optimize(speed)]
    pub async fn sync(&mut self, lock_on_write: bool, has_signups_override: bool) -> Result<bool, HttpError> {
        let Ok(mut f) = File::open(&self.db_path) else { return Ok(false); };
        let size = f.metadata().map_err(err500)?.len() as usize;
        let mut hdr = [0u8; SQLITE_HEADER_MIN];
        if f.read_exact_at(&mut hdr, 0).is_err() { return Ok(false); }
        let Some(meta) = parse_header(&hdr, size) else { return Ok(false); };
        if should_skip_sync(meta, self.last_counter, self.last_pages, self.has_rsa) { return Ok(false); }

        self.disk_buf.clear();
        self.disk_buf.reserve(size);
        f.read_to_end(&mut self.disk_buf).map_err(err500)?;
        let Some(meta) = parse_header(&self.disk_buf, self.disk_buf.len()) else { return Ok(false); };

        let dirty = diff_page_indices(&self.disk_buf, &self.shadow, meta.page_size);
        let (del_start, del_end) = stale_page_range(self.last_pages, meta.page_count);
        let rsa = (!self.has_rsa && self.key_path.exists())
            .then(|| fs::read(&self.key_path))
            .transpose()
            .map_err(err500)?;
        if dirty.is_empty() && del_start == del_end && rsa.is_none() {
            self.last_counter = Some(meta.counter);
            return Ok(false);
        }

        let tr = transition_lock(self.locked, lock_on_write, has_signups_override);
        let cap = base64::encoded_len(dirty.len().saturating_mul(meta.page_size), true)
            .unwrap_or(0)
            .saturating_add(512);
        let mut body = String::with_capacity(cap);
        body.push_str("{\"writes\":[{\"currentDocument\":");
        if self.head_time.is_empty() {
            body.push_str("{\"exists\":false}");
        } else {
            let _ = write!(body, "{{\"updateTime\":\"{}\"}}", self.head_time);
        }
        let _ = write!(
            body,
            ",\"update\":{{\"name\":\"{}head\",\"fields\":{{\"n\":{{\"integerValue\":\"{}\"}},\"l\":{{\"booleanValue\":{}}}}}}}}}",
            self.doc_prefix, meta.page_count, tr.next_locked
        );
        if let Some(raw) = &rsa {
            push_blob(&mut body, &self.b64, &self.doc_prefix, "rsa", true, raw);
        }
        for i in dirty {
            if let Some((s, e)) = page_bounds(i, meta.page_size, self.disk_buf.len()) {
                push_blob(&mut body, &self.b64, &self.doc_prefix, format_args!("p{i}"), false, &self.disk_buf[s..e]);
            }
        }
        for i in del_start..del_end {
            let _ = write!(body, ",{{\"delete\":\"{}p{i}\"}}", self.doc_prefix);
        }
        body.push_str("]}");

        let res = self.fs.commit_raw(Bytes::from(body.into_bytes())).await?;
        mem::swap(&mut self.shadow, &mut self.disk_buf);
        if let Some(wr) = res.write_results.into_iter().next() { self.head_time = wr.update_time; }
        self.locked = tr.next_locked;
        self.last_counter = Some(meta.counter);
        self.last_pages = meta.page_count;
        self.has_rsa |= rsa.is_some();
        Ok(tr.should_respawn)
    }
}
