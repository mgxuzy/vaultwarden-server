#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
#![allow(clippy::manual_range_contains, clippy::manual_div_ceil, clippy::byte_char_slices, clippy::needless_range_loop)]
use vstd::prelude::*;

verus! {

pub const SQLITE_PAGE_SIZE: usize = 65536;
pub const SQLITE_HEADER_MIN: usize = 32;
pub const MAX_DB_LEN: usize = usize::MAX - SQLITE_PAGE_SIZE;

/// 101-byte prefix of an empty 64 KiB-page SQLite 3 database (zero-extended via `set_len(65536)`).
pub const SQLITE_64K_SEED: [u8; 101] = [
    b'S', b'Q', b'L', b'i', b't', b'e', b' ', b'f', b'o', b'r', b'm', b'a', b't', b' ', b'3', 0,
    0, 1, 1, 1, 0, 64, 32, 32, 0, 0, 0, 0, 0, 0, 0, 1,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0x0d,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbMeta {
    pub page_size: usize,
    pub page_count: usize,
    pub counter: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockTransition {
    pub next_locked: bool,
    pub should_respawn: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocKind {
    Head,
    Rsa,
    Page(usize),
    Other,
}

pub open spec fn spec_be_u16(b0: u8, b1: u8) -> int {
    (b0 as int) * 256 + (b1 as int)
}

pub open spec fn spec_be_u32(b0: u8, b1: u8, b2: u8, b3: u8) -> int {
    (b0 as int) * 16_777_216 + (b1 as int) * 65_536 + (b2 as int) * 256 + (b3 as int)
}

pub open spec fn spec_valid_page_size(ps: usize) -> bool {
    512 <= ps && ps <= SQLITE_PAGE_SIZE && (ps & (ps - 1) as usize) == 0
}

pub open spec fn spec_decode_page_size(raw: int) -> int {
    if raw == 1 { SQLITE_PAGE_SIZE as int } else { raw }
}

pub open spec fn spec_page_count(file_len: int, page_size: int) -> int {
    if file_len == 0 { 0 } else { (file_len + page_size - 1) / page_size }
}

pub open spec fn spec_page_start(idx: int, page_size: int) -> int {
    idx * page_size
}

pub open spec fn spec_page_end(idx: int, page_size: int, total_len: int) -> int {
    let end = (idx + 1) * page_size;
    if end <= total_len { end } else { total_len }
}

pub open spec fn spec_slice_differs(disk: Seq<u8>, shadow: Seq<u8>, start: int, end: int) -> bool {
    shadow.len() < end || disk.subrange(start, end) != shadow.subrange(start, end)
}

pub open spec fn spec_page_differs(disk: Seq<u8>, shadow: Seq<u8>, idx: int, page_size: int) -> bool {
    spec_slice_differs(disk, shadow, spec_page_start(idx, page_size), spec_page_end(idx, page_size, disk.len() as int))
}

pub open spec fn spec_is_digit(b: u8) -> bool {
    b'0' <= b && b <= b'9'
}

pub open spec fn spec_parse_digits(s: Seq<u8>) -> int
    decreases s.len(),
{
    if s.len() == 0 { 0 } else { spec_parse_digits(s.drop_last()) * 10 + (s.last() - b'0') as int }
}

pub open spec fn spec_last_segment_start(full_name: Seq<u8>) -> int
    decreases full_name.len(),
{
    if full_name.len() == 0 {
        0
    } else if full_name.last() == b'/' {
        full_name.len() as int
    } else {
        spec_last_segment_start(full_name.drop_last())
    }
}

/// Proves the 64 KiB seed constant parses cleanly to `(65536, 1, 0)` with valid SQLite 3 magic and B-tree header.
proof fn lemma_seed_valid()
    ensures
        SQLITE_64K_SEED[0] == b'S' && SQLITE_64K_SEED[15] == 0 && SQLITE_64K_SEED[100] == 0x0d,
        spec_decode_page_size(spec_be_u16(SQLITE_64K_SEED[16], SQLITE_64K_SEED[17])) == SQLITE_PAGE_SIZE as int,
        spec_valid_page_size(SQLITE_PAGE_SIZE),
        spec_page_count(SQLITE_PAGE_SIZE as int, SQLITE_PAGE_SIZE as int) == 1,
        spec_be_u32(SQLITE_64K_SEED[24], SQLITE_64K_SEED[25], SQLITE_64K_SEED[26], SQLITE_64K_SEED[27]) == 0,
{
    assert((65536usize & 65535usize) == 0usize) by (bit_vector);
}

/// Proves O(1) swap fixed-point: once `shadow == disk`, zero pages are dirty.
pub proof fn lemma_synced_shadow_has_zero_diffs(disk: Seq<u8>, page_size: usize)
    requires
        spec_valid_page_size(page_size),
    ensures
        forall|i: int| 0 <= i < spec_page_count(disk.len() as int, page_size as int)
            ==> !spec_page_differs(disk, disk, i, page_size as int),
{
    assert forall|i: int| 0 <= i < spec_page_count(disk.len() as int, page_size as int)
        implies !spec_page_differs(disk, disk, i, page_size as int)
    by {
        let e = spec_page_end(i, page_size as int, disk.len() as int);
        assert(e <= disk.len() as int);
    }
}

proof fn lemma_parse_digits_mono(s: Seq<u8>, prefix_len: int)
    requires
        0 <= prefix_len <= s.len(),
        forall|k: int| 0 <= k < s.len() ==> spec_is_digit(#[trigger] s[k]),
    ensures
        spec_parse_digits(s.subrange(0, prefix_len)) <= spec_parse_digits(s),
    decreases s.len() - prefix_len,
{
    if prefix_len == s.len() {
        assert(s.subrange(0, prefix_len) =~= s);
    } else {
        let p = s.drop_last();
        assert(p.subrange(0, prefix_len) =~= s.subrange(0, prefix_len));
        lemma_parse_digits_mono(p, prefix_len);
        assert(spec_parse_digits(p) >= 0) by {
            lemma_parse_digits_nonneg(p);
        };
    }
}

proof fn lemma_parse_digits_nonneg(s: Seq<u8>)
    requires
        forall|k: int| 0 <= k < s.len() ==> spec_is_digit(#[trigger] s[k]),
    ensures
        spec_parse_digits(s) >= 0,
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_parse_digits_nonneg(s.drop_last());
    }
}

} // verus!

/// Overflow-free ceiling page count shared by `parse_header` and `diff_page_indices`.
#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(count =>
    requires
        spec_valid_page_size(page_size),
        file_len <= MAX_DB_LEN,
    ensures
        count as int == spec_page_count(file_len as int, page_size as int),
        file_len > 0 ==> (count >= 1 && (count - 1) * page_size < file_len <= count * page_size),
)]
pub fn calc_page_count(file_len: usize, page_size: usize) -> usize {
    if file_len == 0 {
        return 0;
    }
    let count = (file_len + page_size - 1) / page_size;
    proof! {
        assert(
            count >= 1
                && ((count as int) - 1) * (page_size as int) < file_len as int
                && file_len as int <= (count as int) * (page_size as int)
        ) by (nonlinear_arith)
            requires
                page_size >= 512,
                file_len >= 1,
                count as int == (file_len as int + page_size as int - 1) / (page_size as int);
    }
    count
}

/// Parses SQLite header bytes `16..18` (`page_size`) and `24..28` (`changeCounter`)
/// and validates power-of-two page bounds + overflow-free ceiling page count.
#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(res =>
    ensures
        match res {
            Some(m) => {
                &&& SQLITE_HEADER_MIN <= file_len <= MAX_DB_LEN
                &&& hdr@.len() >= SQLITE_HEADER_MIN
                &&& spec_valid_page_size(m.page_size)
                &&& m.page_size as int == spec_decode_page_size(spec_be_u16(hdr@[16], hdr@[17]))
                &&& m.page_count >= 1
                &&& m.page_count as int == spec_page_count(file_len as int, m.page_size as int)
                &&& (m.page_count - 1) * m.page_size < file_len <= m.page_count * m.page_size
                &&& m.counter as int == spec_be_u32(hdr@[24], hdr@[25], hdr@[26], hdr@[27])
            }
            None => {
                ||| file_len < SQLITE_HEADER_MIN
                ||| file_len > MAX_DB_LEN
                ||| hdr@.len() < SQLITE_HEADER_MIN
                ||| !spec_valid_page_size(spec_decode_page_size(spec_be_u16(hdr@[16], hdr@[17])) as usize)
            }
        }
)]
pub fn parse_header(hdr: &[u8], file_len: usize) -> Option<DbMeta> {
    if file_len < SQLITE_HEADER_MIN || file_len > MAX_DB_LEN || hdr.len() < SQLITE_HEADER_MIN {
        return None;
    }
    let raw_page = (hdr[16] as usize) * 256 + (hdr[17] as usize);
    let page_size = if raw_page == 1 { SQLITE_PAGE_SIZE } else { raw_page };
    if page_size < 512 || (page_size & (page_size - 1)) != 0 {
        return None;
    }
    let page_count = calc_page_count(file_len, page_size);
    let counter = (hdr[24] as u32) * 16_777_216
        + (hdr[25] as u32) * 65_536
        + (hdr[26] as u32) * 256
        + (hdr[27] as u32);
    Some(DbMeta { page_size, page_count, counter })
}

/// Fast-path skip condition: unchanged SQLite changeCounter, unchanged page count, and RSA persisted.
#[verus_spec(skip =>
    ensures
        skip <==> (last_counter == Some(meta.counter) && meta.page_count == last_pages && has_rsa),
)]
pub fn should_skip_sync(meta: DbMeta, last_counter: Option<u32>, last_pages: usize, has_rsa: bool) -> bool {
    matches!(last_counter, Some(c) if c == meta.counter) && meta.page_count == last_pages && has_rsa
}

/// Computes overflow-safe half-open byte range `[start, end)` for page `idx`.
#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(res =>
    requires
        page_size > 0,
    ensures
        match res {
            Some((s, e)) => {
                &&& s as int == spec_page_start(idx as int, page_size as int)
                &&& e as int == spec_page_end(idx as int, page_size as int, total_len as int)
                &&& s < e <= total_len
                &&& e - s <= page_size
            }
            None => spec_page_start(idx as int, page_size as int) >= total_len as int,
        }
)]
pub fn page_bounds(idx: usize, page_size: usize, total_len: usize) -> Option<(usize, usize)> {
    let start = idx.checked_mul(page_size)?;
    if start >= total_len {
        return None;
    }
    let end = start + (total_len - start).min(page_size);
    proof! {
        assert((idx as int + 1) * page_size as int == start as int + page_size as int) by (nonlinear_arith)
            requires start as int == idx as int * page_size as int;
    }
    Some((start, end))
}

/// Exact SIMD-backed byte-range comparison between `disk[start..end]` and `shadow[start..end]`.
#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(diff =>
    requires
        start <= end <= disk@.len(),
    ensures
        diff <==> spec_slice_differs(disk@, shadow@, start as int, end as int),
)]
pub fn slice_differs(disk: &[u8], shadow: &[u8], start: usize, end: usize) -> bool {
    if shadow.len() < end {
        return true;
    }
    let a = &disk[start..end];
    let b = &shadow[start..end];
    let same = *a == *b;
    proof! {
        assert(a@ =~= disk@.subrange(start as int, end as int));
        assert(b@ =~= shadow@.subrange(start as int, end as int));
        if same { assert(a@ =~= b@); }
    }
    !same
}

/// Branchless half-open range `[start, end)` of stale page indices to delete when DB shrinks.
#[verus_spec(r =>
    ensures
        r.0 <= r.1,
        new_pages < old_pages ==> (r.0 == new_pages && r.1 == old_pages),
        new_pages >= old_pages ==> r.0 == r.1,
        r.0 < r.1 ==> (new_pages <= r.0 && r.1 <= old_pages),
)]
pub fn stale_page_range(old_pages: usize, new_pages: usize) -> (usize, usize) {
    (new_pages.min(old_pages), old_pages)
}

/// Total, bi-directionally specified hydration placement of decoded page `idx` into `shadow`.
#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(ok =>
    ensures
        ok <==> (page_size > 0
            && page@.len() <= page_size
            && (idx as int) * (page_size as int) + page@.len() <= usize::MAX as int),
        ok ==> {
            let off = idx as int * page_size as int;
            let end = off + page@.len();
            &&& final(shadow)@.len() >= end
            &&& final(shadow)@.len() >= old(shadow)@.len()
            &&& final(shadow)@.subrange(off, end) == page@
            &&& (forall|k: int| 0 <= k < old(shadow)@.len() && (k < off || k >= end)
                ==> final(shadow)@[k] == old(shadow)@[k])
            &&& (forall|k: int| old(shadow)@.len() <= k < off ==> final(shadow)@[k] == 0u8)
        },
        !ok ==> final(shadow)@ == old(shadow)@,
)]
pub fn place_hydrated_page(shadow: &mut Vec<u8>, idx: usize, page_size: usize, page: &[u8]) -> bool {
    if page_size == 0 || page.len() > page_size {
        return false;
    }
    let Some(off) = idx.checked_mul(page_size) else {
        return false;
    };
    let Some(end) = off.checked_add(page.len()) else {
        return false;
    };
    shadow.resize(shadow.len().max(end), 0);
    shadow.as_mut_slice()[off..end].copy_from_slice(page);
    true
}

/// Monotonic auto-lock state machine: once locked, never unlocks; respawns at most once when unoverridden.
#[verus_spec(t =>
    ensures
        was_locked ==> t.next_locked,
        t.next_locked <==> (was_locked || lock_on_write),
        t.should_respawn <==> (!was_locked && t.next_locked && !has_signups_override),
        was_locked ==> !t.should_respawn,
)]
pub fn transition_lock(was_locked: bool, lock_on_write: bool, has_signups_override: bool) -> LockTransition {
    LockTransition {
        next_locked: was_locked || lock_on_write,
        should_respawn: !was_locked && lock_on_write && !has_signups_override,
    }
}

/// Overflow-safe decimal digit accumulator used by `classify_doc_name`.
#[verus_spec(res =>
    ensures
        match res {
            Some(v) => spec_is_digit(b) && v as int == (acc as int) * 10 + (b - b'0') as int,
            None => !spec_is_digit(b) || (acc as int) * 10 + (b - b'0') as int > usize::MAX as int,
        }
)]
pub fn push_decimal_digit(acc: usize, b: u8) -> Option<usize> {
    let digit = b.checked_sub(b'0')?;
    if digit > 9 {
        return None;
    }
    acc.checked_mul(10)?.checked_add(digit as usize)
}

/// Extracts trailing decimal bytes after a `'p'` document prefix (e.g. `b"p42"` -> `Some(b"42")`).
#[verus_spec(res =>
    ensures
        match res {
            Some(d) => seg@.len() >= 2 && seg@[0] == b'p' && d@ == seg@.subrange(1, seg@.len() as int),
            None => seg@.len() < 2 || seg@[0] != b'p',
        }
)]
pub fn page_digits_slice(seg: &[u8]) -> Option<&[u8]> {
    if seg.len() < 2 || seg[0] != b'p' {
        return None;
    }
    Some(&seg[1..])
}

/// Classifies fixed document IDs (`"head"`, `"rsa"`) without allocating.
#[verus_spec(res =>
    ensures
        match res {
            Some(DocKind::Head) => seg@ == seq![b'h', b'e', b'a', b'd'],
            Some(DocKind::Rsa) => seg@ == seq![b'r', b's', b'a'],
            None => seg@ != seq![b'h', b'e', b'a', b'd'] && seg@ != seq![b'r', b's', b'a'],
            _ => false,
        }
)]
pub fn classify_fixed_doc(seg: &[u8]) -> Option<DocKind> {
    let head = [b'h', b'e', b'a', b'd'];
    let rsa = [b'r', b's', b'a'];
    if *seg == *head.as_slice() {
        proof! { assert(seg@ =~= seq![b'h', b'e', b'a', b'd']); }
        Some(DocKind::Head)
    } else if *seg == *rsa.as_slice() {
        proof! { assert(seg@ =~= seq![b'r', b's', b'a']); }
        Some(DocKind::Rsa)
    } else {
        proof! {
            if seg@ == seq![b'h', b'e', b'a', b'd'] { assert(seg@ =~= head@); }
            if seg@ == seq![b'r', b's', b'a'] { assert(seg@ =~= rsa@); }
        }
        None
    }
}

/// Scans all pages of `disk` against `shadow` and returns the strictly sorted list of dirty page indices.
/// Proves bounds, strict ordering (no duplicates), soundness (no wasted writes), and completeness (zero data loss).
#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(dirty =>
    requires
        spec_valid_page_size(page_size),
        disk@.len() <= MAX_DB_LEN,
    ensures
        forall|j: int| 0 <= j < dirty@.len() ==>
            (dirty@[j] as int) < spec_page_count(disk@.len() as int, page_size as int),
        forall|a: int, b: int| 0 <= a < b < dirty@.len() ==> dirty@[a] < dirty@[b],
        forall|j: int| 0 <= j < dirty@.len() ==>
            spec_page_differs(disk@, shadow@, #[trigger] dirty@[j] as int, page_size as int),
        forall|i: int| 0 <= i < spec_page_count(disk@.len() as int, page_size as int)
            && spec_page_differs(disk@, shadow@, i, page_size as int)
            ==> dirty@.contains(i as usize),
)]
pub fn diff_page_indices(disk: &[u8], shadow: &[u8], page_size: usize) -> Vec<usize> {
    let total = disk.len();
    let page_count = calc_page_count(total, page_size);
    let mut dirty = Vec::new();
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            spec_valid_page_size(page_size),
            total == disk@.len(),
            total <= MAX_DB_LEN,
            page_count as int == spec_page_count(total as int, page_size as int),
            forall|j: int| 0 <= j < dirty@.len() ==> (dirty@[j] as int) < i as int,
            forall|a: int, b: int| 0 <= a < b < dirty@.len() ==> dirty@[a] < dirty@[b],
            forall|j: int| 0 <= j < dirty@.len() ==>
                spec_page_differs(disk@, shadow@, #[trigger] dirty@[j] as int, page_size as int),
            forall|p: int| 0 <= p < i as int && spec_page_differs(disk@, shadow@, p, page_size as int)
                ==> dirty@.contains(p as usize),
    ))]
    for i in 0..page_count {
        proof! {
            assert((i as int) * (page_size as int) < total as int) by (nonlinear_arith)
                requires
                    page_size >= 512,
                    total >= 1,
                    page_count as int == (total as int + page_size as int - 1) / (page_size as int),
                    0 <= i < page_count;
        }
        let Some((start, end)) = page_bounds(i, page_size, total) else {
            proof! { assert(false); }
            return dirty;
        };
        if slice_differs(disk, shadow, start, end) {
            proof_decl! { let ghost prev = dirty@; }
            dirty.push(i);
            proof! {
                assert(dirty@[dirty@.len() - 1] == i);
                assert(dirty@.contains(i));
                assert forall|p: int| 0 <= p < i as int && #[trigger] prev.contains(p as usize)
                    implies dirty@.contains(p as usize)
                by {
                    let j = choose|j: int| 0 <= j < prev.len() && prev[j] == p as usize;
                    assert(dirty@[j] == p as usize);
                }
            }
        }
    }
    dirty
}

/// Classifies a Firestore document path (`.../head`, `.../rsa`, `.../p<idx>`) on raw UTF-8 bytes
/// with complete bi-directional soundness, completeness, and overflow-safe decimal parsing.
#[cfg_attr(not(verus_keep_ghost), optimize(speed))]
#[verus_spec(kind =>
    ensures
        ({
            let start = spec_last_segment_start(full_name@);
            let seg = full_name@.subrange(start, full_name@.len() as int);
            match kind {
                DocKind::Head => seg == seq![b'h', b'e', b'a', b'd'],
                DocKind::Rsa => seg == seq![b'r', b's', b'a'],
                DocKind::Page(n) => {
                    &&& seg.len() >= 2
                    &&& seg[0] == b'p'
                    &&& (forall|k: int| 1 <= k < seg.len() ==> spec_is_digit(#[trigger] seg[k]))
                    &&& n as int == spec_parse_digits(seg.subrange(1, seg.len() as int))
                }
                DocKind::Other => {
                    &&& seg != seq![b'h', b'e', b'a', b'd']
                    &&& seg != seq![b'r', b's', b'a']
                    &&& (seg.len() < 2
                        || seg[0] != b'p'
                        || (exists|k: int| 1 <= k < seg.len() && !spec_is_digit(#[trigger] seg[k]))
                        || spec_parse_digits(seg.subrange(1, seg.len() as int)) > usize::MAX as int)
                }
            }
        }),
)]
pub fn classify_doc_name(full_name: &[u8]) -> DocKind {
    let mut start = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            0 <= start <= i,
            start as int == spec_last_segment_start(full_name@.subrange(0, i as int)),
    ))]
    for i in 0..full_name.len() {
        proof! {
            let next = full_name@.subrange(0, (i + 1) as int);
            assert(next.drop_last() =~= full_name@.subrange(0, i as int));
            assert(next.last() == full_name@[i as int]);
        }
        if full_name[i] == b'/' {
            start = i + 1;
        }
    }
    let seg = &full_name[start..];
    proof! {
        assert(full_name@.subrange(0, full_name@.len() as int) =~= full_name@);
        assert(seg@ =~= full_name@.subrange(start as int, full_name@.len() as int));
    }
    if let Some(fixed) = classify_fixed_doc(seg) {
        return fixed;
    }
    let Some(digits) = page_digits_slice(seg) else {
        return DocKind::Other;
    };
    let mut acc = 0;
    proof! { assert(digits@.subrange(0, 0).len() == 0); }
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            start as int == spec_last_segment_start(full_name@),
            seg@ == full_name@.subrange(start as int, full_name@.len() as int),
            seg@.len() >= 2 && seg@[0] == b'p',
            digits@ == seg@.subrange(1, seg@.len() as int),
            seg@ != seq![b'h', b'e', b'a', b'd'],
            seg@ != seq![b'r', b's', b'a'],
            forall|k: int| 0 <= k < i as int ==> spec_is_digit(#[trigger] digits@[k]),
            acc as int == spec_parse_digits(digits@.subrange(0, i as int)),
    ))]
    for i in 0..digits.len() {
        let Some(next) = push_decimal_digit(acc, digits[i]) else {
            proof! {
                if !spec_is_digit(digits@[i as int]) {
                    assert(seg@[i as int + 1] == digits@[i as int]);
                } else if forall|k: int| 1 <= k < seg@.len() ==> spec_is_digit(#[trigger] seg@[k]) {
                    assert forall|k: int| 0 <= k < digits@.len() implies spec_is_digit(#[trigger] digits@[k]) by {
                        assert(digits@[k] == seg@[k + 1]);
                    };
                    let pref = digits@.subrange(0, (i + 1) as int);
                    assert(pref.drop_last() =~= digits@.subrange(0, i as int));
                    assert(pref.last() == digits@[i as int]);
                    lemma_parse_digits_mono(digits@, (i + 1) as int);
                }
            }
            return DocKind::Other;
        };
        proof! {
            let s_next = digits@.subrange(0, (i + 1) as int);
            assert(s_next.drop_last() =~= digits@.subrange(0, i as int));
            assert(s_next.last() == digits@[i as int]);
        }
        acc = next;
    }
    proof! {
        assert(digits@.subrange(0, digits@.len() as int) =~= digits@);
        assert forall|k: int| 1 <= k < seg@.len() implies spec_is_digit(#[trigger] seg@[k]) by {
            assert(seg@[k] == digits@[k - 1]);
        };
    }
    DocKind::Page(acc)
}
