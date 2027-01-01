use crate::http::{HttpError, err500};
use graviola::{
    aead::AesGcm,
    hashing::{Hash, Sha256},
};
use vw_core::{
    FLAG_LZ4, FLAG_RAW, FRAME_HDR_LEN, FRAME_TAG_LEN, decode_header, encode_header, make_nonce,
    should_compress,
};

pub fn random_bytes<const N: usize>() -> Result<[u8; N], HttpError> {
    let mut out = [0u8; N];
    graviola::random::fill(&mut out).map_err(|_| err500("csprng failed"))?;
    Ok(out)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::hash(data).as_ref().try_into().expect("sha256 is 32 bytes")
}

/// Seals `plain` into `[VWD1(4) | flags(1) | epoch(8 LE) | seq(4 LE) | ciphertext | tag(16)]`.
/// Compresses with LZ4 only when `compress` is true and output strictly shrinks; avoids extra copies otherwise.
#[optimize(speed)]
pub fn seal(dek: &[u8; 32], epoch: u64, seq: u32, plain: &[u8], compress: bool) -> Vec<u8> {
    let compressed = compress
        .then(|| lz4_flex::block::compress_prepend_size(plain))
        .filter(|z| should_compress(plain.len(), z.len()));
    let (flags, body) = match compressed.as_deref() {
        Some(z) => (FLAG_LZ4, z),
        None => (FLAG_RAW, plain),
    };
    let hdr = encode_header(flags, epoch, seq).expect("valid flag");
    let nonce = make_nonce(epoch, seq);
    let mut frame = Vec::with_capacity(FRAME_HDR_LEN + body.len() + FRAME_TAG_LEN);
    frame.extend_from_slice(&hdr);
    frame.extend_from_slice(body);
    let mut tag = [0u8; FRAME_TAG_LEN];
    AesGcm::new(dek).encrypt(&nonce, &hdr, &mut frame[FRAME_HDR_LEN..], &mut tag);
    frame.extend_from_slice(&tag);
    frame
}

/// Verifies AEAD tag + AAD header and returns decrypted (and decompressed if `FLAG_LZ4`) bytes.
#[optimize(speed)]
pub fn open(dek: &[u8; 32], frame: &[u8]) -> Result<Vec<u8>, HttpError> {
    let h = decode_header(frame).ok_or_else(|| err500("invalid frame header"))?;
    let nonce = make_nonce(h.epoch, h.seq);
    let (aad, rest) = frame.split_at(FRAME_HDR_LEN);
    let (ct, tag) = rest.split_at(h.payload_len);
    let mut plain = ct.to_vec();
    AesGcm::new(dek)
        .decrypt(&nonce, aad, &mut plain, tag)
        .map_err(|_| err500("aead decrypt failed"))?;
    if h.flags == FLAG_LZ4 {
        lz4_flex::block::decompress_size_prepended(&plain).map_err(err500)
    } else {
        Ok(plain)
    }
}
