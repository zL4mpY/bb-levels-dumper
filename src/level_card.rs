use crate::level_format::{LevelMeta, sha256_hex};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{io::Cursor, os::windows::process::CommandExt, path::Path, process::Command};

pub const MAX_PNG: usize = 11 * 1024 * 1024;

pub fn dimensions(data: &str) -> Result<(u32, u32), String> {
    let prefix = STANDARD
        .decode(data.get(..32).ok_or("short thumbnail")?)
        .map_err(|e| e.to_string())?;
    if !prefix.starts_with(b"\x89PNG\r\n\x1a\n") || prefix.len() != 24 {
        return Err("invalid PNG header".into());
    }
    Ok((
        u32::from_be_bytes(prefix[16..20].try_into().unwrap()),
        u32::from_be_bytes(prefix[20..24].try_into().unwrap()),
    ))
}

fn get(url: &str, limit: usize) -> Result<Vec<u8>, String> {
    let root = std::env::var_os("SystemRoot").ok_or("SystemRoot")?;
    let result = Command::new(Path::new(&root).join("System32/curl.exe"))
        .creation_flags(0x08000000)
        .args([
            "-q",
            "--silent",
            "--show-error",
            "--fail",
            "--proto",
            "=https",
            "--max-time",
            "10",
            "--max-filesize",
        ])
        .arg(limit.to_string())
        .arg(url)
        .output()
        .map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err(String::from_utf8_lossy(&result.stderr).trim().to_owned());
    }
    if result.stdout.len() > limit {
        return Err("response too large".into());
    }
    Ok(result.stdout)
}

fn json(url: &str) -> Result<serde_json::Value, String> {
    serde_json::from_slice(&get(url, 65536)?).map_err(|e| e.to_string())
}

pub fn song_title(id: u64) -> Result<String, String> {
    let details = json(&format!(
        "https://economy.roblox.com/v2/assets/{id}/details"
    ))?;
    if details["AssetId"].as_u64() != Some(id) || details["AssetTypeId"].as_u64() != Some(3) {
        return Err("Audio ID mismatch".into());
    }
    details["Name"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 1024 && !s.eq_ignore_ascii_case("no song"))
        .map(str::to_owned)
        .ok_or_else(|| "Missing audio title".into())
}

fn username(id: u64) -> Result<String, String> {
    let value = json(&format!("https://users.roblox.com/v1/users/{id}"))?;
    if value["id"].as_u64() != Some(id) {
        return Err("user ID mismatch".into());
    }
    value["name"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .map(str::to_owned)
        .ok_or("missing username".into())
}

fn check_png(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_PNG {
        return Err("thumbnail too large".into());
    }
    let mut reader = png::Decoder::new(Cursor::new(bytes))
        .read_info()
        .map_err(|e| e.to_string())?;
    let (width, height) = reader.info().size();
    if !(1..=4096).contains(&width)
        || !(1..=4096).contains(&height)
        || reader.info().animation_control.is_some()
    {
        return Err(format!(
            "invalid thumbnail dimensions or animation: {width}x{height}"
        ));
    }
    let mut pixels = vec![0; reader.output_buffer_size().ok_or("invalid PNG size")?];
    reader.next_frame(&mut pixels).map_err(|e| e.to_string())?;
    reader.finish().map_err(|e| e.to_string())
}

fn thumbnail(id: u64) -> Result<Vec<u8>, String> {
    let result = json(&format!(
        "https://thumbnails.roblox.com/v1/assets?assetIds={id}&size=420x420&format=Png&isCircular=false"
    ))?;
    let item = &result["data"][0];
    if item["targetId"].as_u64() != Some(id) || item["state"] != "Completed" {
        return Err(format!("thumbnail {id}: {}", item["state"]));
    }
    let url = item["imageUrl"]
        .as_str()
        .filter(|s| s.starts_with("https://tr.rbxcdn.com/"))
        .ok_or("unexpected thumbnail URL")?;
    let bytes = get(url, 720 * 1024)?;
    check_png(&bytes)?;
    Ok(bytes)
}

pub fn validate(meta: &LevelMeta) -> Result<(), String> {
    match (&meta.thumbnail_base64, &meta.thumbnail_sha256) {
        (None, None) => Ok(()),
        (Some(data), Some(hash))
            if meta.thumbnail_id.is_some_and(|id| id > 0)
                && data.len() <= MAX_PNG.div_ceil(3) * 4 =>
        {
            let bytes = STANDARD.decode(data).map_err(|e| e.to_string())?;
            if sha256_hex(&bytes) != *hash {
                return Err("thumbnail sha256 mismatch".into());
            }
            check_png(&bytes)
        }
        _ => Err("incomplete thumbnail metadata".into()),
    }
}

pub fn enrich(
    meta: &mut LevelMeta,
    image: Option<u64>,
    user: Option<u64>,
    cached_name: Option<&String>,
    defer_search: bool,
    notices: &mut Vec<String>,
) -> bool {
    let mut changed = false;
    if let Some(id) = user {
        if meta.verifier_id != Some(id) {
            meta.verifier_id = Some(id);
            meta.verifier = None;
            changed = true;
        }
        if meta.verifier.is_none() {
            match cached_name.cloned().map(Ok).unwrap_or_else(|| username(id)) {
                Ok(name) => {
                    meta.verifier = Some(name);
                    changed = true;
                }
                Err(e) => notices.push(format!("verifier {id}: {e}")),
            }
        }
    }
    if let Some(id) = image {
        if meta.thumbnail_id != Some(id) {
            meta.thumbnail_id = Some(id);
            meta.thumbnail_base64 = None;
            meta.thumbnail_sha256 = None;
            changed = true;
        }
        let current = meta.thumbnail_base64.as_deref();
        if current.is_some_and(|s| dimensions(s).is_ok_and(|(w, h)| w > 420 || h > 420)) {
            return changed;
        }
        let mut high = crate::storage_cover::known(id);
        let mut fallback = None;
        if high.is_none() {
            let reference = match current {
                Some(s) => STANDARD.decode(s).map_err(|e| e.to_string()),
                None => thumbnail(id),
            };
            match reference {
                Ok(bytes) => {
                    if !defer_search { high = crate::storage_cover::upgrade(id, &bytes); }
                    if current.is_none() {
                        fallback = Some(bytes);
                    }
                }
                Err(e) => notices.push(format!("thumbnail {id}: {e}")),
            }
        }
        let source = if high.is_some() {
            "rbx-storage"
        } else {
            "Roblox thumbnail"
        };
        if let Some(bytes) = high.or(fallback) {
            let data = STANDARD.encode(&bytes);
            if let Ok((w, h)) = dimensions(&data) {
                notices.push(format!("thumbnail {id}: {source} {w}x{h}"));
            }
            meta.thumbnail_sha256 = Some(sha256_hex(&bytes));
            meta.thumbnail_base64 = Some(data);
            changed = true;
        }
    }
    changed
}
