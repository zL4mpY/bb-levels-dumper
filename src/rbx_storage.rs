use crate::{level_format::sha256_hex, win32_mem::walk_ogg_stream};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Serialize, Deserialize)]
struct Fingerprint {
    bytes: usize,
    sha256: String,
    #[serde(default)]
    key: String,
}

// Roblox 0.751.0.7511602. Confirmed by listening (Gubby) and matching
// the sounds copy (Art of Games). Keys are hints, never proof of identity.
fn known(id: u64) -> Option<Fingerprint> {
    let (bytes, hash, key) = match id {
        113374036961013 => (
            469471,
            "3ebb50c7c0a32ad8e1b56cc00ef383c28474c91b6af9a066c3350a73cce432ce",
            "79db29c743cd2b21d7ff9ceb7691d9ae",
        ),
        123802448729838 => (
            4688732,
            "e58d23166ceb6584cb6ae23f90088ebf720a96ea1274be9d2d94df10f735c8e0",
            "aab317235661009f17e75badf4c94392",
        ),
        _ => return None,
    };
    Some(Fingerprint {
        bytes,
        sha256: hash.into(),
        key: key.into(),
    })
}

fn index(dir: &Path, id: u64) -> PathBuf {
    dir.join(".metadata")
        .join("audio")
        .join(format!("{id}.json"))
}

pub fn remember(dir: &Path, id: u64, data: &[u8]) -> Result<(), String> {
    let path = index(dir, id);
    if id == 0 || known(id).is_some() || path.exists() || walk_ogg_stream(data) != Some(data.len())
    {
        return Ok(());
    }
    let fp = Fingerprint {
        bytes: data.len(),
        sha256: sha256_hex(data),
        key: String::new(),
    };
    fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    fs::write(path, serde_json::to_vec(&fp).unwrap()).map_err(|e| e.to_string())
}

fn extract(path: &Path, fp: &Fingerprint) -> Option<Vec<u8>> {
    let mut raw = Vec::new();
    fs::File::open(path)
        .ok()?
        .take((fp.bytes + 4097) as u64)
        .read_to_end(&mut raw)
        .ok()?;
    let start = raw.len().checked_sub(fp.bytes)?;
    let audio = &raw[start..];
    if start > 4096
        || !audio.starts_with(b"OggS")
        || walk_ogg_stream(audio) != Some(audio.len())
        || !sha256_hex(audio).eq_ignore_ascii_case(&fp.sha256)
    {
        return None;
    }
    Some(audio.to_vec())
}

fn search(root: &Path, fp: &Fingerprint) -> Result<Vec<u8>, String> {
    if !(4096..=32 * 1024 * 1024).contains(&fp.bytes)
        || fp.sha256.len() != 64
        || !fp.sha256.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err("invalid_fingerprint".into());
    }
    if fp.key.len() == 32
        && fp.key.bytes().all(|c| c.is_ascii_hexdigit())
        && let Some(data) = extract(&root.join(&fp.key[..2]).join(&fp.key), fp)
    {
        return Ok(data);
    }
    for bucket in 0..256 {
        let prefix = format!("{bucket:02x}");
        let Ok(entries) = fs::read_dir(root.join(&prefix)) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.len() != 32
                || !name.starts_with(&prefix)
                || !name.bytes().all(|c| c.is_ascii_hexdigit())
            {
                continue;
            }
            if let Ok(meta) = entry.metadata()
                && meta.is_file()
                && (fp.bytes as u64..=fp.bytes as u64 + 4096).contains(&meta.len())
                && let Some(data) = extract(&entry.path(), fp)
            {
                return Ok(data);
            }
        }
    }
    Err("no_matching_hash".into())
}

pub fn lookup(dir: &Path, id: u64) -> Result<Vec<u8>, String> {
    let fp = match known(id) {
        Some(fp) => fp,
        None => {
            let file = fs::File::open(index(dir, id)).map_err(|_| "unknown_fingerprint")?;
            serde_json::from_reader(file.take(2048)).map_err(|_| "invalid_fingerprint")?
        }
    };
    let root = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or("missing_localappdata")?)
        .join("Roblox")
        .join("rbx-storage");
    if !root.is_dir() {
        return Err("storage_unavailable".into());
    }
    search(&root, &fp)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_content_even_for_known_key() {
        let root = std::env::temp_dir().join(format!(
            "bb-audio-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("ab")).unwrap();
        let key = "ab0123456789abcdef0123456789abcd";
        let path = root.join("ab").join(key);
        let mut audio = Vec::new();
        for n in 0..2 {
            let mut page = vec![0; 27];
            page[..4].copy_from_slice(b"OggS");
            page[5] = if n == 0 { 2 } else { 4 };
            page[26] = 10;
            page.extend([255; 10]);
            page.extend([0; 2550]);
            audio.extend(page);
        }
        let mut fp = Fingerprint {
            bytes: audio.len(),
            sha256: sha256_hex(&audio),
            key: key.into(),
        };
        let mut raw = vec![0; 37];
        raw.extend(&audio);
        fs::write(&path, &raw).unwrap();
        assert_eq!(search(&root, &fp).unwrap(), audio);
        fp.key.clear();
        assert_eq!(search(&root, &fp).unwrap(), audio);
        *raw.last_mut().unwrap() = 1;
        fs::write(&path, raw).unwrap();
        assert!(search(&root, &fp).is_err());
        fs::remove_file(path).unwrap();
        fs::remove_dir(root.join("ab")).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
