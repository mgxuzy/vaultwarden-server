use vw_core::{
    DbMeta, DocKind, LockTransition, MAX_DB_LEN, SQLITE_64K_SEED, SQLITE_HEADER_MIN,
    SQLITE_PAGE_SIZE, calc_page_count, classify_doc_name, diff_page_indices, page_bounds,
    page_digits_slice, parse_header, place_hydrated_page, should_skip_sync, slice_differs,
    stale_page_range, transition_lock,
};

#[test]
fn seed_header_is_exact_sqlite3_64k_format() {
    let hdr = SQLITE_64K_SEED;
    assert_eq!(&hdr[..16], b"SQLite format 3\0");
    assert_eq!(hdr[16], 0);
    assert_eq!(hdr[17], 1);
    assert_eq!(hdr[18], 1);
    assert_eq!(hdr[19], 1);
    assert_eq!(hdr[20], 0);
    assert_eq!(hdr[21], 64);
    assert_eq!(hdr[22], 32);
    assert_eq!(hdr[23], 32);
    assert_eq!(&hdr[24..28], &[0, 0, 0, 0]);
    assert_eq!(hdr[31], 1);
    assert_eq!(hdr[47], 4);
    assert_eq!(hdr[59], 1);
    assert_eq!(hdr[100], 0x0d);
    assert_eq!(parse_header(&hdr, SQLITE_PAGE_SIZE), Some(DbMeta { page_size: 65536, page_count: 1, counter: 0 }));
}

#[test]
fn parse_header_validates_all_powers_of_two_boundaries_and_counter() {
    let hdr = SQLITE_64K_SEED;
    assert_eq!(parse_header(&hdr[..SQLITE_HEADER_MIN - 1], 65536), None);
    assert_eq!(parse_header(&hdr, SQLITE_HEADER_MIN - 1), None);
    assert_eq!(parse_header(&hdr, MAX_DB_LEN + 1), None);
    assert_eq!(parse_header(&hdr, MAX_DB_LEN).unwrap().page_count, MAX_DB_LEN.div_ceil(65536));
    assert_eq!(parse_header(&hdr, SQLITE_HEADER_MIN).unwrap().page_count, 1);
    assert_eq!(parse_header(&hdr, 65536).unwrap().page_count, 1);
    assert_eq!(parse_header(&hdr, 65537).unwrap().page_count, 2);

    for &(raw, expected) in &[
        (512u16, 512usize), (1024, 1024), (2048, 2048), (4096, 4096),
        (8192, 8192), (16384, 16384), (32768, 32768), (1, 65536),
    ] {
        let mut h = [0u8; 32];
        h[16..18].copy_from_slice(&raw.to_be_bytes());
        h[24..28].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        assert_eq!(parse_header(&h, expected * 2 + 1), Some(DbMeta { page_size: expected, page_count: 3, counter: 0x1234_5678 }));
    }

    for raw in [0u16, 2, 256, 511, 513, 4095, 4097, 65535] {
        let mut h = [0u8; 32];
        h[16..18].copy_from_slice(&raw.to_be_bytes());
        assert_eq!(parse_header(&h, 65536), None, "raw {raw} should fail");
    }
}

#[test]
fn should_skip_sync_checks_every_predicate() {
    let m = DbMeta { page_size: 65536, page_count: 3, counter: 7 };
    assert!(should_skip_sync(m, Some(7), 3, true));
    assert!(!should_skip_sync(m, None, 3, true));
    assert!(!should_skip_sync(m, Some(6), 3, true));
    assert!(!should_skip_sync(m, Some(7), 2, true));
    assert!(!should_skip_sync(m, Some(7), 3, false));
}

#[test]
fn page_bounds_handles_full_tail_oob_and_overflow() {
    assert_eq!(page_bounds(0, 512, 1200), Some((0, 512)));
    assert_eq!(page_bounds(1, 512, 1200), Some((512, 1024)));
    assert_eq!(page_bounds(2, 512, 1200), Some((1024, 1200)));
    assert_eq!(page_bounds(3, 512, 1200), None);
    assert_eq!(page_bounds(0, 512, 0), None);
    assert_eq!(page_bounds(usize::MAX, 512, 1200), None);
}

#[test]
fn slice_differs_and_diff_page_indices_cover_edges() {
    let a = vec![1u8; 1024];
    let mut b = vec![1u8; 1024];
    assert!(!slice_differs(&a, &b, 0, 512));
    assert!(!slice_differs(&a, &b, 512, 1024));
    assert!(slice_differs(&a, &b[..511], 0, 512));
    b[0] = 2;
    assert!(slice_differs(&a, &b, 0, 512));
    b[0] = 1;
    b[511] = 2;
    assert!(slice_differs(&a, &b, 0, 512));
    assert!(!slice_differs(&a, &b, 512, 1024));

    assert_eq!(diff_page_indices(&[], &[], 512), Vec::<usize>::new());
    let disk = vec![0xAAu8; 512 * 3 + 100];
    let mut shadow = disk.clone();
    assert_eq!(diff_page_indices(&disk, &shadow, 512), Vec::<usize>::new());
    shadow[512 + 10] = 0xBB;
    shadow[512 * 3 + 99] = 0xCC;
    assert_eq!(diff_page_indices(&disk, &shadow, 512), vec![1, 3]);
    assert_eq!(diff_page_indices(&disk, &disk[..512], 512), vec![1, 2, 3]);
}

#[test]
fn stale_page_range_shrink_same_and_grow() {
    assert_eq!(stale_page_range(5, 2), (2, 5));
    let (s, e) = stale_page_range(5, 5);
    assert_eq!(s, e);
    let (s, e) = stale_page_range(2, 5);
    assert_eq!(s, e);
    assert_eq!(stale_page_range(0, 0), (0, 0));
}

#[test]
fn place_hydrated_page_handles_out_of_order_gaps_and_overflow() {
    let mut shadow = Vec::new();
    let p2 = vec![0x22u8; 512];
    let p0 = vec![0x11u8; 512];
    assert!(place_hydrated_page(&mut shadow, 2, 512, &p2));
    assert_eq!(shadow.len(), 1536);
    assert!(shadow[..1024].iter().all(|&b| b == 0));
    assert!(shadow[1024..1536].iter().all(|&b| b == 0x22));

    assert!(place_hydrated_page(&mut shadow, 0, 512, &p0));
    assert_eq!(shadow.len(), 1536);
    assert!(shadow[..512].iter().all(|&b| b == 0x11));
    assert!(shadow[512..1024].iter().all(|&b| b == 0));
    assert!(shadow[1024..1536].iter().all(|&b| b == 0x22));

    let snap = shadow.clone();
    assert!(!place_hydrated_page(&mut shadow, 0, 0, &p0));
    assert!(!place_hydrated_page(&mut shadow, 0, 511, &p0));
    assert!(!place_hydrated_page(&mut shadow, usize::MAX, 512, &p0));
    assert!(!place_hydrated_page(&mut shadow, usize::MAX / 512, 512, &p0));
    assert_eq!(shadow, snap);
}

#[test]
fn transition_lock_exhaustive_truth_table() {
    assert_eq!(transition_lock(false, false, false), LockTransition { next_locked: false, should_respawn: false });
    assert_eq!(transition_lock(false, false, true), LockTransition { next_locked: false, should_respawn: false });
    assert_eq!(transition_lock(false, true, false), LockTransition { next_locked: true, should_respawn: true });
    assert_eq!(transition_lock(false, true, true), LockTransition { next_locked: true, should_respawn: false });
    assert_eq!(transition_lock(true, false, false), LockTransition { next_locked: true, should_respawn: false });
    assert_eq!(transition_lock(true, true, false), LockTransition { next_locked: true, should_respawn: false });
    assert_eq!(transition_lock(true, true, true), LockTransition { next_locked: true, should_respawn: false });
}

#[test]
fn classify_doc_name_covers_all_paths_digits_and_overflow() {
    assert_eq!(classify_doc_name(b"projects/p/databases/d/documents/vw/head"), DocKind::Head);
    assert_eq!(classify_doc_name(b"head"), DocKind::Head);
    assert_eq!(classify_doc_name(b"projects/p/databases/d/documents/vw/rsa"), DocKind::Rsa);
    assert_eq!(classify_doc_name(b"rsa"), DocKind::Rsa);
    assert_eq!(classify_doc_name(b"vw/p0"), DocKind::Page(0));
    assert_eq!(classify_doc_name(b"vw/p9"), DocKind::Page(9));
    assert_eq!(classify_doc_name(b"vw/p42"), DocKind::Page(42));
    assert_eq!(classify_doc_name(b"p109"), DocKind::Page(109));

    for bad in [
        &b""[..], b"/", b"vw/", b"vw/p", b"vw/head2", b"vw/hea", b"vw/xead", b"vw/hxad",
        b"vw/hexd", b"vw/heax", b"vw/rs", b"vw/rsab", b"vw/xsa", b"vw/rxa", b"vw/rsx",
        b"vw/p1a", b"vw/p/", b"vw/p:0", b"vw/p/0", b"vw/p999999999999999999999999999999",
    ] {
        assert_eq!(classify_doc_name(bad), DocKind::Other);
    }
    let max_plus_one = format!("vw/p{}6", usize::MAX / 10);
    assert_eq!(classify_doc_name(max_plus_one.as_bytes()), DocKind::Other);
    let max_exact = format!("vw/p{}", usize::MAX);
    assert_eq!(classify_doc_name(max_exact.as_bytes()), DocKind::Page(usize::MAX));
    assert_eq!(calc_page_count(0, 65536), 0);
    assert_eq!(calc_page_count(1, 512), 1);
    assert_eq!(calc_page_count(512, 512), 1);
    assert_eq!(calc_page_count(513, 512), 2);
    assert_eq!(page_digits_slice(b"p0"), Some(&b"0"[..]));
    assert_eq!(page_digits_slice(b"p"), None);
    assert_eq!(page_digits_slice(b"x0"), None);
}
