//! Unified Beat Bounce level bundle (`.bblvl`) combining metadata JSON,
//! zstd-compressed binary level data, and the level's audio track in one file.
//!
//! Binary layout (little-endian):
//! - `[0..4]`   `magic`: `b"BBLV"`
//! - `[4..6]`   `format_version`: `u16` (`1`)
//! - `[6..8]`   `flags`: `u16` (`bit 0`: zstd-compressed level, `bit 1`: embedded song present)
//! - `[8..12]`  `meta_len`: `u32` (UTF-8 JSON length of `LevelMeta`)
//! - `[12..16]` `level_len`: `u32` (length of level payload)
//! - `[16..20]` `song_ext_len`: `u32` (ASCII audio extension length, e.g. `"ogg"`, `"mp3"`)
//! - `[20..24]` `song_len`: `u32` (length of raw audio bytes)
//! - `[24..32]` `reserved`: `u64` (`0`)
//! - Body: `meta_json || level_bytes || song_ext || song_bytes`

use crate::level_format::{LevelMeta, sha256_hex};
use std::io::{Cursor, Read};
use std::path::Path;

pub const BUNDLE_MAGIC: [u8; 4] = *b"BBLV";
pub const BUNDLE_VERSION: u16 = 1;
pub const BUNDLE_HEADER_SIZE: usize = 32;

pub const FLAG_LEVEL_ZSTD: u16 = 1 << 0;
pub const FLAG_HAS_SONG: u16 = 1 << 1;

const MAX_META_BYTES: usize = 16 * 1024 * 1024; // Same bound as the port's DumpMeta reader.
const MAX_LEVEL_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
const MAX_SONG_EXT_BYTES: usize = 16;
const MAX_SONG_BYTES: usize = 128 * 1024 * 1024; // 128 MiB

#[derive(Clone, Debug)]
pub struct EmbeddedSong {
    pub ext: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct LevelBundle {
    pub meta: LevelMeta,
    pub level_raw: Vec<u8>,
    pub song: Option<EmbeddedSong>,
}

pub fn encode_bundle(
    meta: &LevelMeta,
    level_raw: &[u8],
    song: Option<(&str, &[u8])>,
) -> Result<Vec<u8>, String> {
    if level_raw.len() > MAX_LEVEL_BYTES {
        return Err(format!("level payload too large ({} B)", level_raw.len()));
    }

    crate::level_card::validate(meta)?;
    let mut final_meta = meta.clone();
    final_meta.sync_badges();
    if final_meta.sha256.is_empty() {
        final_meta.sha256 = sha256_hex(level_raw);
    }
    if final_meta.size_bytes == 0 {
        final_meta.size_bytes = level_raw.len();
    }

    let (song_ext_bytes, song_bytes, has_song) = match song {
        Some((ext, bytes)) if !bytes.is_empty() => {
            let clean_ext = ext.trim().trim_start_matches('.').to_ascii_lowercase();
            if clean_ext.is_empty()
                || clean_ext.len() > MAX_SONG_EXT_BYTES
                || !clean_ext.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Err(format!("invalid song extension: {ext:?}"));
            }
            if bytes.len() > MAX_SONG_BYTES {
                return Err(format!("song payload too large ({} B)", bytes.len()));
            }
            final_meta.has_song = true;
            final_meta.song_ext = clean_ext.clone();
            final_meta.song_sha256 = sha256_hex(bytes);
            if final_meta.song_file.is_empty() && final_meta.song > 0 {
                final_meta.song_file = format!("{}.{}", final_meta.song, clean_ext);
            }
            (clean_ext.into_bytes(), bytes, true)
        }
        _ => {
            final_meta.has_song = false;
            final_meta.song_ext.clear();
            final_meta.song_sha256.clear();
            (Vec::new(), &[][..], false)
        }
    };

    let meta_json =
        serde_json::to_vec_pretty(&final_meta).map_err(|e| format!("serialize meta: {e}"))?;
    if meta_json.len() > MAX_META_BYTES {
        return Err(format!("metadata JSON too large ({} B)", meta_json.len()));
    }

    let level_compressed = zstd::stream::encode_all(Cursor::new(level_raw), 10)
        .map_err(|e| format!("zstd encode level: {e}"))?;

    let mut flags = FLAG_LEVEL_ZSTD;
    if has_song {
        flags |= FLAG_HAS_SONG;
    }

    let meta_len = u32::try_from(meta_json.len()).map_err(|_| "meta_len overflow")?;
    let level_len = u32::try_from(level_compressed.len()).map_err(|_| "level_len overflow")?;
    let song_ext_len = u32::try_from(song_ext_bytes.len()).map_err(|_| "song_ext_len overflow")?;
    let song_len = u32::try_from(song_bytes.len()).map_err(|_| "song_len overflow")?;

    let total = BUNDLE_HEADER_SIZE
        .checked_add(meta_json.len())
        .and_then(|v| v.checked_add(level_compressed.len()))
        .and_then(|v| v.checked_add(song_ext_bytes.len()))
        .and_then(|v| v.checked_add(song_bytes.len()))
        .ok_or_else(|| "bundle size overflow".to_owned())?;

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&BUNDLE_MAGIC);
    out.extend_from_slice(&BUNDLE_VERSION.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&meta_len.to_le_bytes());
    out.extend_from_slice(&level_len.to_le_bytes());
    out.extend_from_slice(&song_ext_len.to_le_bytes());
    out.extend_from_slice(&song_len.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // reserved
    out.extend_from_slice(&meta_json);
    out.extend_from_slice(&level_compressed);
    out.extend_from_slice(&song_ext_bytes);
    out.extend_from_slice(song_bytes);
    Ok(out)
}

#[derive(Clone, Copy, Debug)]
struct ParsedHeader {
    flags: u16,
    meta_len: usize,
    level_len: usize,
    song_ext_len: usize,
    song_len: usize,
}

fn parse_header(hdr: &[u8]) -> Result<ParsedHeader, String> {
    if hdr.len() < BUNDLE_HEADER_SIZE {
        return Err("truncated bundle header".to_owned());
    }
    if hdr[0..4] != BUNDLE_MAGIC {
        return Err("invalid bundle magic (expected BBLV)".to_owned());
    }
    let version = u16::from_le_bytes([hdr[4], hdr[5]]);
    if version != BUNDLE_VERSION {
        return Err(format!("unsupported bundle format version: {version}"));
    }
    let flags = u16::from_le_bytes([hdr[6], hdr[7]]);
    let meta_len = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    let level_len = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    let song_ext_len = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as usize;
    let song_len = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]) as usize;

    if meta_len == 0 || meta_len > MAX_META_BYTES {
        return Err(format!("invalid meta_len: {meta_len}"));
    }
    if level_len == 0 || level_len > MAX_LEVEL_BYTES {
        return Err(format!("invalid level_len: {level_len}"));
    }
    if song_ext_len > MAX_SONG_EXT_BYTES {
        return Err(format!("invalid song_ext_len: {song_ext_len}"));
    }
    if song_len > MAX_SONG_BYTES {
        return Err(format!("invalid song_len: {song_len}"));
    }
    let has_song_flag = (flags & FLAG_HAS_SONG) != 0;
    if has_song_flag != (song_len > 0) {
        return Err("inconsistent song flag and song_len".to_owned());
    }
    if has_song_flag && song_ext_len == 0 {
        return Err("missing song extension for embedded song".to_owned());
    }

    Ok(ParsedHeader {
        flags,
        meta_len,
        level_len,
        song_ext_len,
        song_len,
    })
}

pub fn decode_bundle(data: &[u8]) -> Result<LevelBundle, String> {
    let hdr = parse_header(data)?;

    let meta_start = BUNDLE_HEADER_SIZE;
    let level_start = meta_start
        .checked_add(hdr.meta_len)
        .ok_or_else(|| "meta offset overflow".to_owned())?;
    let song_ext_start = level_start
        .checked_add(hdr.level_len)
        .ok_or_else(|| "level offset overflow".to_owned())?;
    let song_start = song_ext_start
        .checked_add(hdr.song_ext_len)
        .ok_or_else(|| "song_ext offset overflow".to_owned())?;
    let expected_end = song_start
        .checked_add(hdr.song_len)
        .ok_or_else(|| "song offset overflow".to_owned())?;

    if expected_end != data.len() {
        return Err(format!(
            "bundle length mismatch: expected {expected_end} B, got {} B",
            data.len()
        ));
    }

    let mut meta: LevelMeta = serde_json::from_slice(&data[meta_start..level_start])
        .map_err(|e| format!("parse bundle meta json: {e}"))?;
    crate::level_card::validate(&meta)?;
    meta.sync_badges();

    let level_payload = &data[level_start..song_ext_start];
    let level_raw = if (hdr.flags & FLAG_LEVEL_ZSTD) != 0 {
        let decoder =
            zstd::stream::read::Decoder::new(Cursor::new(level_payload))
                .map_err(|e| format!("zstd decoder init: {e}"))?;
        let mut out = Vec::new();
        decoder
            .take((MAX_LEVEL_BYTES + 1) as u64)
            .read_to_end(&mut out)
            .map_err(|e| format!("zstd decode level: {e}"))?;
        if out.len() > MAX_LEVEL_BYTES {
            return Err("decompressed level exceeds safety limit".to_owned());
        }
        out
    } else {
        level_payload.to_vec()
    };

    if !meta.sha256.is_empty() {
        let actual_sha = sha256_hex(&level_raw);
        if actual_sha != meta.sha256 {
            return Err(format!(
                "level sha256 mismatch: expected {}, got {actual_sha}",
                meta.sha256
            ));
        }
    }

    let song = if hdr.song_len > 0 {
        let ext = std::str::from_utf8(&data[song_ext_start..song_start])
            .map_err(|e| format!("invalid song_ext utf8: {e}"))?
            .to_owned();
        let bytes = data[song_start..expected_end].to_vec();
        if !meta.song_sha256.is_empty() {
            let actual_song_sha = sha256_hex(&bytes);
            if actual_song_sha != meta.song_sha256 {
                return Err(format!(
                    "song sha256 mismatch: expected {}, got {actual_song_sha}",
                    meta.song_sha256
                ));
            }
        }
        meta.has_song = true;
        meta.song_ext = ext.clone();
        Some(EmbeddedSong { ext, bytes })
    } else {
        meta.has_song = false;
        None
    };

    Ok(LevelBundle {
        meta,
        level_raw,
        song,
    })
}

/// Fast header-only read of a `.bblvl` file's metadata (without reading or decompressing level/song payloads).
// Only cache the lookup key. Never reuse metadata or payloads for updates.
type Fingerprints = std::collections::HashMap<std::path::PathBuf, (std::time::SystemTime,u64,String)>;
static HASHES: std::sync::LazyLock<std::sync::Mutex<Fingerprints>> =
    std::sync::LazyLock::new(Default::default);

pub fn indexed_hash(path:&Path)->Option<String> {
    let file=path.metadata().ok()?;
    let modified=file.modified().ok()?;
    if let Ok(cache)=HASHES.lock()
        && let Some((stamp,len,sha))=cache.get(path)
        && *stamp == modified && *len == file.len() {
        return Some(sha.clone());
    }
    read_bundle_meta(path).ok().map(|m|m.sha256)
}

pub fn read_bundle_meta(path: &Path) -> Result<LevelMeta, String> {
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("open bundle {}: {e}", path.display()))?;
    let mut hdr_buf = [0u8; BUNDLE_HEADER_SIZE];
    file.read_exact(&mut hdr_buf)
        .map_err(|e| format!("read bundle header: {e}"))?;
    let hdr = parse_header(&hdr_buf)?;
    let mut meta_buf = vec![0u8; hdr.meta_len];
    file.read_exact(&mut meta_buf)
        .map_err(|e| format!("read bundle meta: {e}"))?;
    let mut meta: LevelMeta =
        serde_json::from_slice(&meta_buf).map_err(|e| format!("parse bundle meta: {e}"))?;
    meta.has_song = (hdr.flags & FLAG_HAS_SONG) != 0;
    meta.sync_badges();
    if let Ok(info)=file.metadata() && let Ok(modified)=info.modified() && let Ok(mut cache)=HASHES.lock() {
        if cache.len()>=16384 {cache.clear();}
        cache.insert(path.to_owned(),(modified,info.len(),meta.sha256.clone()));
    }
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta() -> LevelMeta {
        LevelMeta {
            id: "2961705".to_owned(),
            file_stem: "2961705 - Création Creation".to_owned(),
            name: "Création Creation".to_owned(),
            creator: "Blue_BetterGD".to_owned(),
            creator_id: 7573874708,
            verifier_id: None, verifier: None, thumbnail_id: None,
            thumbnail_base64: None, thumbnail_sha256: None,
            difficulty: "extreme_demon".to_owned(),
            rating: "featured".to_owned(), verified: false, stars: None,
            song: 85673026343029,
            song_name: String::new(),
            song_file: "85673026343029.ogg".to_owned(),
            song_ext: String::new(),
            song_sha256: String::new(),
            has_song: false,
            song_offset: 12.5,
            objects: 36659,
            data_version: 9,
            physics_version: 4,
            sha256: String::new(),
            size_bytes: 0,
            source: "roblox_memory".to_owned(),
            captured_at: "1797356440".to_owned(),
        }
    }

    #[test]
    fn card_roundtrip_and_integrity() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let mut meta = sample_meta();
        let mut bytes = vec![];
        {
            let mut writer = png::Encoder::new(&mut bytes, 420, 236).write_header().unwrap();
            writer.write_image_data(&vec![128; 420 * 236]).unwrap();
        }
        meta.verifier_id = Some(42);
        meta.verifier = Some("Verifier".into());
        meta.thumbnail_id = Some(23);
        meta.thumbnail_sha256 = Some(sha256_hex(&bytes));
        meta.thumbnail_base64 = Some(STANDARD.encode(&bytes));
        let raw = encode_bundle(&meta, b"example level", None).unwrap();
        let result = decode_bundle(&raw).unwrap().meta;
        assert_eq!(result.thumbnail_base64, meta.thumbnail_base64);
        assert_eq!(result.verifier, meta.verifier);
        assert_eq!(result.verifier_id, Some(42));
        assert!(result.verified);
        assert_eq!(result.stars, Some(30));
        meta.thumbnail_sha256 = Some("0".repeat(64));
        assert!(encode_bundle(&meta, b"example level", None).is_err());
        meta.thumbnail_sha256 = Some(sha256_hex(b"invalid"));
        meta.thumbnail_base64 = Some(STANDARD.encode(b"invalid"));
        assert!(encode_bundle(&meta, b"example level", None).is_err());
    }

    #[test]
    fn roundtrips_bundle_with_song() {
        let meta = sample_meta();
        let level_raw = b"dummy level binary payload 0123456789".repeat(20);
        let song_raw = b"OggS\x00\x02fake_vorbis_audio_stream_bytes".repeat(16);

        let encoded = encode_bundle(&meta, &level_raw, Some(("ogg", &song_raw))).unwrap();
        let decoded = decode_bundle(&encoded).unwrap();

        assert_eq!(decoded.meta.id, "2961705");
        assert_eq!(decoded.meta.name, "Création Creation");
        assert_eq!(decoded.meta.creator, "Blue_BetterGD");
        assert_eq!(decoded.meta.difficulty, "extreme_demon");
        assert_eq!(decoded.meta.song, 85673026343029);
        assert!(decoded.meta.has_song);
        assert_eq!(decoded.meta.song_ext, "ogg");
        assert_eq!(decoded.level_raw, level_raw);
        let song = decoded.song.expect("song should be embedded");
        assert_eq!(song.ext, "ogg");
        assert_eq!(song.bytes, song_raw);
    }

    #[test]
    fn roundtrips_bundle_without_song() {
        let meta = sample_meta();
        let level_raw = b"level_without_audio";

        let encoded = encode_bundle(&meta, level_raw, None).unwrap();
        let decoded = decode_bundle(&encoded).unwrap();

        assert!(!decoded.meta.has_song);
        assert!(decoded.song.is_none());
        assert_eq!(decoded.level_raw, level_raw);
    }

    #[test]
    fn rejects_corrupted_or_truncated_bundle() {
        let meta = sample_meta();
        let encoded = encode_bundle(&meta, b"level_bytes", Some(("ogg", b"song_bytes"))).unwrap();

        // Truncated
        assert!(decode_bundle(&encoded[..encoded.len() - 1]).is_err());

        // Corrupted magic
        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'X';
        assert!(decode_bundle(&bad_magic).is_err());

        // Corrupted song byte triggers sha256 mismatch
        let mut bad_song = encoded.clone();
        let last = bad_song.len() - 1;
        bad_song[last] ^= 0xFF;
        assert!(decode_bundle(&bad_song).is_err());
    }
}
