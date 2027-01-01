//! Pure-Rust Beat Bounce binary level validator (versions 0..9 and 11) and SHA-256 helper.

use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Cursor;
use std::path::Path;

pub const COLORED_PARTS_COUNTS: [usize; 87] = [
    1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 2, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1,
    2, 2, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1,
    1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0,
];

pub const OFFICIAL_HASHES: [&str; 13] = [
    "d7b33c1a27af96cc13394b0430b7054994237a78314876f0322f5c624b439600",
    "3c26619d256437390ba31da35d83118f7263c43cf863ae9fe04ae00e13c2419f",
    "47b0c1b0087a68a169aa52968665ef0b9df0f87d460e2e7f9356dfa9e3f2ddfa",
    "449098e9b139bc5eacb24acf5bff9c79ef56d8c9f57ccb0b8554cb97d2abb1d5",
    "cd39be78f370cdc969b193e839bf95cf951b2a2b7f5231a74ad89a667bd81bfd",
    "2e837a6088b94a69eb02735ebc7dc2ef39d765812918e376365e0b62df91534f",
    "49f005bf0f2eab63e9051f4583f1d5b7283f1dcb26e88662069346761a20fb09",
    "1e15a3b55eae9dde53b13a1d1141457a5fccfb0fe8e616bdfd1b61e566c9d6a2",
    "505cd349447a3336c2b5e18646d02b0dbf1a6ec8739faa05e764daf09ef10c7b",
    "02fb1d9da121457d22f25fe33463d3f2aff9acb36d5303f066ad06eab3e2fdc8",
    "e3e1377564635e9897ed56ac8235933346b0555ecefd003018bde628bd71a625",
    "25dbdc3028dd63e0f77cbb56b6aafab4ef8c074752cd427e236c591f3706ceb9",
    "712a0954eafe56a29638c4d3475b2adf56ed20b84a5727e1acb8d3c0082a2e7e",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LevelMeta {
    pub id: String,
    #[serde(default)]
    pub file_stem: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub creator: String,
    #[serde(default)]
    pub creator_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_sha256: Option<String>,
    #[serde(default = "default_diff")]
    pub difficulty: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rating: String,
    #[serde(default)]
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stars: Option<u32>,
    #[serde(default)]
    pub song: u64,
    #[serde(default)]
    pub song_name: String,
    #[serde(default)]
    pub song_file: String,
    #[serde(default)]
    pub song_ext: String,
    #[serde(default)]
    pub song_sha256: String,
    #[serde(default)]
    pub has_song: bool,
    #[serde(default)]
    pub song_offset: f64,
    #[serde(default)]
    pub objects: usize,
    #[serde(default)]
    pub data_version: u32,
    #[serde(default)]
    pub physics_version: u32,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub size_bytes: usize,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub captured_at: String,
}

fn default_diff() -> String {
    "na".to_owned()
}

/// Canonical Beat Bounce difficulty names indexed by the 0-based `difficulty` integer
/// stored in Luau level metadata tables (verified against Luau difficulty array).
pub const DIFFICULTY_NAMES: [&str; 12] = [
    "na",
    "auto",
    "easy",
    "normal",
    "hard",
    "harder",
    "insane",
    "easy_demon",
    "medium_demon",
    "hard_demon",
    "insane_demon",
    "extreme_demon",
];

pub fn difficulty_from_index(idx: i64) -> &'static str {
    usize::try_from(idx)
        .ok()
        .and_then(|i| DIFFICULTY_NAMES.get(i).copied())
        .unwrap_or("na")
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LevelStats {
    pub data_version: u32,
    pub physics_version: u32,
    pub object_count: usize,
    pub song_offset: f64,
    pub start_mode: u8,
    pub start_speed: u8,
    pub start_mini: bool,
    pub mini_offset: Option<usize>,
    pub embedded_song: Option<(usize, u64)>,
}

pub fn parse_and_validate(data: &[u8]) -> Option<LevelStats> {
    parse_with_groups(data, |_| {})
}

/// Group membership is unordered. Keep the header, object order, repeated IDs
/// and all other fields intact. Only the comparison copy is ever sorted.
pub fn comparison_hash(data: &[u8]) -> Option<String> {
    let mut copy = data.to_vec();
    parse_with_groups(data, |range| {
        let ids = copy[range].as_chunks_mut::<2>().0;
        ids.sort_unstable_by_key(|id| u16::from_le_bytes(*id));
    })?;
    Some(sha256_hex(&copy))
}

fn parse_with_groups(data: &[u8], mut groups: impl FnMut(std::ops::Range<usize>)) -> Option<LevelStats> {
    visit_objects(data, &mut groups, |_| {})
}

pub fn visit_objects(data: &[u8], mut groups: impl FnMut(std::ops::Range<usize>), mut visit: impl FnMut(&[u8])) -> Option<LevelStats> {
    let n = data.len();
    let mut off = 0usize;

    let read_u8 = |off: &mut usize| -> Option<u8> {
        let b = *data.get(*off)?;
        *off += 1;
        Some(b)
    };
    let read_u16 = |off: &mut usize| -> Option<u16> {
        let s = data.get(*off..*off + 2)?;
        *off += 2;
        Some(u16::from_le_bytes([s[0], s[1]]))
    };
    let read_u32 = |off: &mut usize| -> Option<u32> {
        let s = data.get(*off..*off + 4)?;
        *off += 4;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    let skip = |off: &mut usize, len: usize| -> Option<()> {
        if *off + len > n {
            return None;
        }
        *off += len;
        Some(())
    };

    let version = read_u32(&mut off)?;
    if version > 9 && version != 11 {
        return None;
    }
    if version >= 3 {
        skip(&mut off, 6)?;
    }
    if version >= 1 {
        let ccount = read_u16(&mut off)?;
        if ccount == 0 || ccount > 4096 {
            return None;
        }
        for idx in 0..ccount {
            let slen = usize::from(read_u8(&mut off)?);
            let name_bytes = data.get(off..off + slen)?;
            if idx == 0 && name_bytes != b"default" {
                return None;
            }
            std::str::from_utf8(name_bytes).ok()?;
            off += slen;
            skip(&mut off, 3)?;
        }
    }
    let mut start_mode = 0u8;
    if version >= 2 {
        let mode = read_u8(&mut off)?;
        if mode >= 6 {
            return None;
        }
        start_mode = mode;
    }
    let mut start_speed = 1u8;
    if version >= 5 {
        let speed = read_u8(&mut off)?;
        if speed >= 5 {
            return None;
        }
        start_speed = speed;
    }
    let mut start_mini = false;
    let mini_offset = (version >= 6).then_some(off);
    if version >= 6 {
        let mini = read_u8(&mut off)?;
        if version >= 9 && mini > 1 {
            return None;
        }
        // Core.Level consumes this byte in v6-v8 but only uses it from v9.
        start_mini = version >= 9 && mini == 1;
    }
    let mut song_offset = 0.0f64;
    if version >= 5 {
        let gcount = read_u16(&mut off)?;
        for _ in 0..gcount {
            let slen = usize::from(read_u8(&mut off)?);
            let gbytes = data.get(off..off + slen)?;
            std::str::from_utf8(gbytes).ok()?;
            off += slen;
        }
        let s = data.get(off..off + 8)?;
        off += 8;
        let parsed = f64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        if !parsed.is_finite() {
            return None;
        }
        song_offset = parsed;
    }
    if version >= 6 {
        skip(&mut off, 3)?;
    }
    let physics_version = if version >= 7 {
        read_u32(&mut off)?
    } else {
        1
    };

    // Beat Bounce on version-dad5a61e875c45b3, Psychosis: f64 Song ID after physics.
    let embedded_song = if version == 11 {
        let start = off;
        let id = f64::from_le_bytes(data.get(off..off + 8)?.try_into().ok()?);
        if !(0.0..=9007199254740991.0).contains(&id) || id.fract() != 0.0 {
            return None;
        }
        off += 8;
        Some((start, id as u64))
    } else {
        None
    };
    let mut object_count = 0usize;
    while off < n {
        let start = off;
        let obj_id = usize::from(read_u16(&mut off)?);
        if obj_id >= COLORED_PARTS_COUNTS.len() {
            return None;
        }
        skip(&mut off, 8)?; // x, y
        if version >= 4 {
            skip(&mut off, 2)?;
        } else {
            skip(&mut off, 1)?;
        }
        if version >= 3 {
            skip(&mut off, 2)?;
        }

        match obj_id {
            10 | 11 => skip(&mut off, 16)?,
            20 => {
                skip(&mut off, 7)?;
                let target = read_u8(&mut off)?;
                match target {
                    0 => skip(&mut off, if version >= 5 { 6 } else { 2 })?,
                    1 | 2 => {}
                    _ => return None,
                }
            }
            12 | 29 => {
                skip(&mut off, 4)?;
                if version >= 6 {
                    skip(&mut off, 1)?;
                }
                skip(&mut off, 4)?;
            }
            69 => {
                skip(&mut off, 4)?;
                let easing = read_u8(&mut off)?;
                if easing >= 25 {
                    return None;
                }
                skip(&mut off, 15)?;
            }
            70 => skip(&mut off, 19)?,
            _ => {
                let flags = if version >= 1 { read_u8(&mut off)? } else { 0 };
                if flags & 1 != 0 {
                    skip(&mut off, COLORED_PARTS_COUNTS[obj_id] * 2)?;
                }
                if flags & 2 != 0 {
                    skip(&mut off, 4)?;
                }
                if flags & 8 != 0 {
                    skip(&mut off, 12)?;
                }
                if flags & 16 != 0 {
                    let gc = usize::from(read_u8(&mut off)?);
                    let start = off;
                    skip(&mut off, gc * 2)?;
                    if gc > 1 {
                        groups(start..off);
                    }
                }
                if flags & 64 != 0 {
                    skip(&mut off, 4)?;
                }
            }
        }
        visit(&data[start..off]);
        object_count += 1;
    }

    (off == n).then_some(LevelStats {
        data_version: version,
        physics_version,
        object_count,
        song_offset,
        start_mode,
        start_speed,
        start_mini,
        mini_offset,
        embedded_song,
    })
}

pub fn encode_b64_zstd(raw: &[u8]) -> Result<String, String> {
    let compressed =
        zstd::stream::encode_all(Cursor::new(raw), 10).map_err(|e| format!("zstd encode: {e}"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(compressed))
}

pub fn decode_b64_any(text: &str) -> Result<Vec<u8>, String> {
    let mut bytes = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|e| format!("base64 decode: {e}"))?;
    if bytes.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        bytes =
            zstd::stream::decode_all(Cursor::new(bytes)).map_err(|e| format!("zstd decode: {e}"))?;
    }
    Ok(bytes)
}

pub fn load_known_hashes(out_dir: &Path, include_official: bool) -> HashSet<String> {
    let mut set = HashSet::new();
    if !include_official {
        for h in OFFICIAL_HASHES {
            set.insert(h.to_owned());
        }
    }
    if let Ok(entries) = std::fs::read_dir(out_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            match path.extension().and_then(|s| s.to_str()) {
                Some("bblvl") => {
                    if let Some(sha) = crate::bundle::indexed_hash(&path)
                        && !sha.is_empty()
                    {
                        set.insert(sha);
                    } else if let Ok(bytes) = std::fs::read(&path)
                        && let Ok(bundle) = crate::bundle::decode_bundle(&bytes)
                    {
                        set.insert(sha256_hex(&bundle.level_raw));
                    }
                }
                Some("b64") => {
                    if let Ok(txt) = std::fs::read_to_string(&path)
                        && let Ok(raw) = decode_b64_any(&txt)
                    {
                        set.insert(sha256_hex(&raw));
                    }
                }
                Some("bin") => {
                    if let Ok(raw) = std::fs::read(&path) {
                        set.insert(sha256_hex(&raw));
                    }
                }
                _ => {}
            }
        }
    }
    set
}

impl LevelMeta {
    pub fn sync_badges(&mut self) {
        self.verified |= self.verifier_id.unwrap_or(0) > 0
            || self.verifier.as_deref().is_some_and(|s| !s.trim().is_empty());
        // Difficulty rewards observed in Roblox version-c1f9d027352b4852.
        self.stars = match self.rating.trim().to_ascii_lowercase().as_str() {
            "rate" | "rated" | "featured" | "epic" | "legendary" | "mythic" => match self.difficulty.as_str() {
                "auto" => Some(1), "easy" => Some(2), "normal" => Some(3),
                "hard" => Some(4), "harder" => Some(5), "insane" => Some(6),
                "easy_demon" => Some(10), "medium_demon" => Some(15),
                "hard_demon" => Some(20), "insane_demon" => Some(25),
                "extreme_demon" => Some(30), _ => None,
            },
            _ => None,
        };
    }
}

pub fn sanitize_file_part(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '_' | '-' | ' ') {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    cleaned.trim().trim_end_matches('.').trim().to_owned()
}

pub fn make_file_stem(id: &str, name: &str) -> String {
    let sid = sanitize_file_part(id);
    let sname = sanitize_file_part(name);
    if !sid.is_empty() && !sname.is_empty() && sname != sid {
        format!("{sid} - {sname}")
    } else if !sid.is_empty() {
        sid
    } else if !sname.is_empty() {
        sname
    } else {
        "level".to_owned()
    }
}

pub fn load_local_index(dir: &Path) -> Vec<LevelMeta> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<std::path::PathBuf> = entries.flatten().map(|e| e.path()).collect();
    // Process `.bblvl` bundles first so embedded metadata/has_song takes priority over sidecar files
    paths.sort_by_key(|p| {
        if p.extension().and_then(|s| s.to_str()) == Some("bblvl") {
            0
        } else {
            1
        }
    });

    let mut items = Vec::new();
    let mut seen_stems = HashSet::new();
    for path in paths {
        let ext = path.extension().and_then(|s| s.to_str());
        if !matches!(ext, Some("bblvl") | Some("b64") | Some("bin")) {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !seen_stems.insert(stem.to_owned()) {
            continue;
        }

        let mut meta = if ext == Some("bblvl") {
            crate::bundle::read_bundle_meta(&path).ok()
        } else {
            let meta_path = dir.join(format!("{stem}.meta.json"));
            std::fs::read(&meta_path)
                .ok()
                .and_then(|b| serde_json::from_slice::<LevelMeta>(&b).ok())
        }
        .unwrap_or_else(|| LevelMeta {
            id: stem.to_owned(),
            file_stem: stem.to_owned(),
            name: stem.to_owned(),
            creator: "Unknown".to_owned(),
            creator_id: 0,
            verifier_id: None, verifier: None, thumbnail_id: None,
            thumbnail_base64: None, thumbnail_sha256: None,
            difficulty: "na".to_owned(),
            rating: String::new(), verified: false, stars: None,
            song: 0,
            song_name: String::new(),
            song_file: String::new(),
            song_ext: String::new(),
            song_sha256: String::new(),
            has_song: false,
            song_offset: 0.0,
            objects: 0,
            data_version: 0,
            physics_version: 1,
            sha256: String::new(),
            size_bytes: 0,
            source: "local".to_owned(),
            captured_at: String::new(),
        });
        meta.file_stem = stem.to_owned();
        if meta.id.is_empty() {
            meta.id = stem.to_owned();
        }
        if meta.name.is_empty() {
            meta.name = meta.id.clone();
        }
        meta.sync_badges();
        items.push(meta);
    }
    items.sort_by(|a, b| b.captured_at.cmp(&a.captured_at).then_with(|| a.name.cmp(&b.name)));
    items
}

pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(val);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_standard_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    fn minimal_v9() -> (Vec<u8>, usize) {
        let mut buf = Vec::new();
        buf.extend_from_slice(&9u32.to_le_bytes()); // version
        buf.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // bg + ground
        buf.extend_from_slice(&1u16.to_le_bytes()); // 1 color channel
        buf.push(7);
        buf.extend_from_slice(b"default");
        buf.extend_from_slice(&[255, 255, 255]);
        buf.push(0); // mode
        buf.push(1); // speed
        let mini_index = buf.len();
        buf.push(0); // mini
        buf.extend_from_slice(&0u16.to_le_bytes()); // 0 groups
        buf.extend_from_slice(&12.5f64.to_le_bytes()); // song_offset
        buf.extend_from_slice(&[255, 255, 255]); // grid color
        buf.extend_from_slice(&3u32.to_le_bytes()); // physics_version
        // 1 block object (id=0)
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.push(0); // flags
        (buf, mini_index)
    }

    #[test]
    fn comparison_only_ignores_group_order_within_one_object() {
        let (mut a, mini) = minimal_v9();
        a.splice(mini + 1..mini + 3, [3, 0, 1, b'a', 1, b'b', 1, b'c']);
        a.pop();
        a.extend_from_slice(&[16, 2, 2, 0, 1, 0]);
        let mut b = a.clone();
        let start = b.len() - 4;
        b[start..].copy_from_slice(&[1, 0, 2, 0]);
        let key = comparison_hash(&a).unwrap();
        assert_eq!(comparison_hash(&b).unwrap(), key);
        assert_eq!(&a[start..], &[2, 0, 1, 0]);
        b[start] = 0;
        assert_ne!(comparison_hash(&b).unwrap(), key);
        b[start] = 1;
        b[start - 14] = 1; // x coordinate
        assert_ne!(comparison_hash(&b).unwrap(), key);
        b.pop();
        assert!(comparison_hash(&b).is_none());
    }

    #[test]
    fn reads_v11_song_before_objects() {
        let (mut data, _) = minimal_v9();
        let pos = data.len() - 15;
        data[..4].copy_from_slice(&11u32.to_le_bytes());
        data.splice(pos..pos, 119439341655198f64.to_le_bytes());
        let stats = parse_and_validate(&data).unwrap();
        assert_eq!(stats.embedded_song, Some((pos, 119439341655198)));
        assert_eq!(stats.object_count, 1);
        assert!(parse_and_validate(&data[..pos + 7]).is_none());
        for invalid in [f64::NAN, -1.0, 0.5, f64::INFINITY] {
            data[pos..pos + 8].copy_from_slice(&invalid.to_le_bytes());
            assert!(parse_and_validate(&data).is_none());
        }
    }

    #[test]
    fn validates_minimal_v9_level() {
        let (mut buf, mini_index) = minimal_v9();

        let stats = parse_and_validate(&buf).unwrap();
        assert_eq!(stats.data_version, 9);
        assert_eq!(stats.physics_version, 3);
        assert_eq!(stats.object_count, 1);
        assert!((stats.song_offset - 12.5).abs() < 1e-9);
        assert_eq!(stats.start_mode, 0);
        assert_eq!(stats.start_speed, 1);
        assert!(!stats.start_mini);
        buf[mini_index] = 1;
        assert!(parse_and_validate(&buf).unwrap().start_mini);
        buf[mini_index] = 255;
        assert!(parse_and_validate(&buf).is_none());
        for version in [7u32, 8] {
            buf[..4].copy_from_slice(&version.to_le_bytes());
            assert!(!parse_and_validate(&buf).unwrap().start_mini);
        }
    }

    #[test]
    fn maps_difficulty_indices() {
        assert_eq!(difficulty_from_index(0), "na");
        assert_eq!(difficulty_from_index(7), "easy_demon");
        assert_eq!(difficulty_from_index(11), "extreme_demon");
        assert_eq!(difficulty_from_index(-1), "na");
        assert_eq!(difficulty_from_index(99), "na");
    }

    #[test]
    fn sanitizes_unicode_file_parts() {
        assert_eq!(sanitize_file_part("Création Creation"), "Création Creation");
        assert_eq!(sanitize_file_part("bad/name:test?"), "bad_name_test_");
    }
}
