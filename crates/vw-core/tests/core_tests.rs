use vw_core::{
    DEFAULT_RESUMABLE_CHUNK, FLAG_LZ4, FLAG_RAW, FRAME_HDR_LEN, FRAME_MAGIC, FRAME_MIN_LEN,
    FRAME_TAG_LEN, FrameHeader, LockTransition, MAX_PREV_DBS, MULTIPART_MAX_BYTES,
    ORPHAN_SWEEP_INTERVAL, RESUMABLE_CHUNK_ALIGN, blob_key_from_path, decode_header, encode_header,
    is_safe_seg_byte, is_valid_blob_key, is_valid_seg, make_nonce, next_epoch, prune_count,
    resumable_chunk_end, should_compress, should_sweep_orphans, transition_lock,
};

#[test]
fn constants_and_epoch_increment() {
    assert_eq!(FRAME_MAGIC, *b"VWD1");
    assert_eq!(FRAME_HDR_LEN, 17);
    assert_eq!(FRAME_TAG_LEN, 16);
    assert_eq!(FRAME_MIN_LEN, 33);
    assert_eq!(FLAG_RAW, 0);
    assert_eq!(FLAG_LZ4, 1);
    assert_eq!(MAX_PREV_DBS, 3);
    assert_eq!(MULTIPART_MAX_BYTES, 5 * 1024 * 1024);
    assert_eq!(RESUMABLE_CHUNK_ALIGN, 262_144);
    assert_eq!(DEFAULT_RESUMABLE_CHUNK, 4_194_304);
    assert_eq!(ORPHAN_SWEEP_INTERVAL, 64);

    assert_eq!(next_epoch(0), Some(1));
    assert_eq!(next_epoch(41), Some(42));
    assert_eq!(next_epoch(u64::MAX - 1), Some(u64::MAX));
    assert_eq!(next_epoch(u64::MAX), None);
}

#[test]
fn nonce_and_header_encoding_decoding_every_byte() {
    let epoch = 0x0102_0304_0506_0708u64;
    let seq = 0x1122_3344u32;
    let n = make_nonce(epoch, seq);
    assert_eq!(n, [0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x44, 0x33, 0x22, 0x11]);

    // Check high-bit bytes individually to kill shift/mask/or mutations
    for shift in 0..8u32 {
        let e = 0xa5u64 << (shift * 8);
        let nn = make_nonce(e, 0);
        let mut expected = [0u8; 12];
        expected[shift as usize] = 0xa5;
        assert_eq!(nn, expected);
    }
    for shift in 0..4u32 {
        let s = 0x5au32 << (shift * 8);
        let nn = make_nonce(0, s);
        let mut expected = [0u8; 12];
        expected[8 + shift as usize] = 0x5a;
        assert_eq!(nn, expected);
    }

    assert_eq!(encode_header(FLAG_LZ4 + 1, 1, 0), None);
    assert_eq!(encode_header(255, 1, 0), None);

    for flags in [FLAG_RAW, FLAG_LZ4] {
        let hdr = encode_header(flags, epoch, seq).unwrap();
        assert_eq!(&hdr[..4], b"VWD1");
        assert_eq!(hdr[4], flags);
        assert_eq!(&hdr[5..17], &n);

        // Minimum frame (0-byte payload + 16-byte tag)
        let mut min_frame = hdr.to_vec();
        min_frame.extend_from_slice(&[0u8; FRAME_TAG_LEN]);
        assert_eq!(min_frame.len(), FRAME_MIN_LEN);
        assert_eq!(
            decode_header(&min_frame),
            Some(FrameHeader { flags, epoch, seq, payload_len: 0 })
        );

        // Non-empty payload
        let mut frame = hdr.to_vec();
        frame.extend_from_slice(&[0xaa; 5]);
        frame.extend_from_slice(&[0xbb; FRAME_TAG_LEN]);
        assert_eq!(
            decode_header(&frame),
            Some(FrameHeader { flags, epoch, seq, payload_len: 5 })
        );

        // Too short by 1 byte
        assert_eq!(decode_header(&min_frame[..FRAME_MIN_LEN - 1]), None);

        // Corrupt each magic byte individually
        for i in 0..4 {
            let mut bad = min_frame.clone();
            bad[i] ^= 1;
            assert_eq!(decode_header(&bad), None);
        }
        // Invalid flags byte
        let mut bad_flag = min_frame.clone();
        bad_flag[4] = 2;
        assert_eq!(decode_header(&bad_flag), None);
    }

    // Distinct single-bit epoch & seq decode checks
    for shift in 0..8u32 {
        let e = 0x81u64 << (shift * 8);
        let mut f = encode_header(FLAG_RAW, e, 0).unwrap().to_vec();
        f.extend_from_slice(&[0u8; FRAME_TAG_LEN]);
        assert_eq!(decode_header(&f).unwrap().epoch, e);
    }
    for shift in 0..4u32 {
        let s = 0x81u32 << (shift * 8);
        let mut f = encode_header(FLAG_RAW, 0, s).unwrap().to_vec();
        f.extend_from_slice(&[0u8; FRAME_TAG_LEN]);
        assert_eq!(decode_header(&f).unwrap().seq, s);
    }
}

#[test]
fn compression_chunking_pruning_sweep_and_lock() {
    assert!(should_compress(100, 99));
    assert!(!should_compress(100, 100));
    assert!(!should_compress(100, 101));

    // resumable_chunk_end boundaries
    assert_eq!(resumable_chunk_end(0, 0, RESUMABLE_CHUNK_ALIGN), None);
    assert_eq!(resumable_chunk_end(10, 10, RESUMABLE_CHUNK_ALIGN), None);
    assert_eq!(resumable_chunk_end(11, 10, RESUMABLE_CHUNK_ALIGN), None);
    assert_eq!(resumable_chunk_end(0, 100, RESUMABLE_CHUNK_ALIGN - 1), None);

    // Fits in single chunk (rem <= step)
    assert_eq!(resumable_chunk_end(0, 100, RESUMABLE_CHUNK_ALIGN), Some(100));
    assert_eq!(resumable_chunk_end(0, RESUMABLE_CHUNK_ALIGN, RESUMABLE_CHUNK_ALIGN), Some(RESUMABLE_CHUNK_ALIGN));
    assert_eq!(
        resumable_chunk_end(RESUMABLE_CHUNK_ALIGN, 2 * RESUMABLE_CHUNK_ALIGN, RESUMABLE_CHUNK_ALIGN),
        Some(2 * RESUMABLE_CHUNK_ALIGN)
    );

    // Unaligned max_chunk rounds down to exact 256 KiB multiple
    let max_c = 2 * RESUMABLE_CHUNK_ALIGN + 12345;
    let total = 3 * RESUMABLE_CHUNK_ALIGN + 7;
    assert_eq!(resumable_chunk_end(0, total, max_c), Some(2 * RESUMABLE_CHUNK_ALIGN));
    assert_eq!(resumable_chunk_end(2 * RESUMABLE_CHUNK_ALIGN, total, max_c), Some(total));

    // prune_count
    assert_eq!(prune_count(0, 3), 0);
    assert_eq!(prune_count(3, 3), 0);
    assert_eq!(prune_count(4, 3), 1);
    assert_eq!(prune_count(7, 3), 4);

    // should_sweep_orphans
    assert!(!should_sweep_orphans(0));
    assert!(!should_sweep_orphans(1));
    assert!(!should_sweep_orphans(ORPHAN_SWEEP_INTERVAL - 1));
    assert!(should_sweep_orphans(ORPHAN_SWEEP_INTERVAL));
    assert!(!should_sweep_orphans(ORPHAN_SWEEP_INTERVAL + 1));
    assert!(should_sweep_orphans(ORPHAN_SWEEP_INTERVAL * 3));

    // Exhaustive truth table for transition_lock
    for was in [false, true] {
        for lock in [false, true] {
            for ovr in [false, true] {
                let t = transition_lock(was, lock, ovr);
                assert_eq!(
                    t,
                    LockTransition {
                        next_locked: was || lock,
                        should_respawn: !was && lock && !ovr,
                    }
                );
            }
        }
    }
}

#[test]
fn safe_segment_bytes_and_blob_keys_and_paths() {
    // Exhaustive check over all 256 byte values
    for b in 0u8..=255 {
        let expected = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
        assert_eq!(is_safe_seg_byte(b), expected, "byte {b:#x}");
    }

    // is_valid_seg
    assert!(!is_valid_seg(b""));
    assert!(!is_valid_seg(b"."));
    assert!(!is_valid_seg(b".."));
    assert!(is_valid_seg(b"..."));
    assert!(is_valid_seg(b".a"));
    assert!(is_valid_seg(b"a."));
    assert!(is_valid_seg(b"a.."));
    assert!(is_valid_seg(b"550e8400-e29b_41d4.bin"));
    assert!(!is_valid_seg(b"a/b"));
    assert!(!is_valid_seg(b"a\\b"));
    assert!(!is_valid_seg(b"a\0b"));
    assert!(!is_valid_seg(b"a b"));

    // is_valid_blob_key
    assert!(is_valid_blob_key(b"attachments/a/b")); // exact min len 15
    assert!(is_valid_blob_key(b"sends/a/b")); // exact min len 9
    assert!(is_valid_blob_key(b"attachments/cid-1/fid_2.dat"));
    assert!(is_valid_blob_key(b"sends/sid-1/fid_2"));
    assert!(!is_valid_blob_key(b""));
    assert!(!is_valid_blob_key(b"attachments/"));
    assert!(!is_valid_blob_key(b"sends/"));
    assert!(!is_valid_blob_key(b"attachments/onlyone"));
    assert!(!is_valid_blob_key(b"sends/onlyone"));
    assert!(!is_valid_blob_key(b"attachments//fid"));
    assert!(!is_valid_blob_key(b"attachments/cid/"));
    assert!(!is_valid_blob_key(b"attachments/cid/fid/extra"));
    assert!(!is_valid_blob_key(b"attachments/../db.sqlite3"));
    assert!(!is_valid_blob_key(b"attachments/./fid"));
    assert!(!is_valid_blob_key(b"attachments/cid/.."));
    assert!(!is_valid_blob_key(b"attachments/cid/."));
    assert!(!is_valid_blob_key(b"sends/../db.sqlite3"));
    assert!(!is_valid_blob_key(b"other/cid/fid"));
    assert!(!is_valid_blob_key(b"/attachments/cid/fid"));

    // blob_key_from_path exact Vaultwarden 1.38.0 routes
    assert_eq!(blob_key_from_path(b"/attachments/a/b"), Some(&b"attachments/a/b"[..])); // exact min len 16
    assert_eq!(blob_key_from_path(b"/api/sends/a/b"), Some(&b"sends/a/b"[..])); // exact min len 14
    assert_eq!(blob_key_from_path(b"/attachments/cid-1/fid_2"), Some(&b"attachments/cid-1/fid_2"[..]));
    assert_eq!(blob_key_from_path(b"/api/sends/sid-1/fid_2"), Some(&b"sends/sid-1/fid_2"[..]));
    assert_eq!(blob_key_from_path(b"/attachments/"), None);
    assert_eq!(blob_key_from_path(b"/attachments/a"), None);
    assert_eq!(blob_key_from_path(b"/attachments/../secret"), None);
    assert_eq!(blob_key_from_path(b"/api/sends/"), None);
    assert_eq!(blob_key_from_path(b"/api/sends/a"), None);
    assert_eq!(blob_key_from_path(b"/api/sends/../secret"), None);
    assert_eq!(blob_key_from_path(b"/sends/sid/fid"), None);
    assert_eq!(blob_key_from_path(b"/api/attachments/cid/fid"), None);
    assert_eq!(blob_key_from_path(b"/api/sync"), None);
    assert_eq!(blob_key_from_path(b"/"), None);
}
