use crate::{
    bundle::{decode_bundle, encode_bundle},
    win32_mem::walk_ogg_stream,
};
use std::{fs, io::Write, os::windows::process::CommandExt, path::Path, process::Command};

fn validate_ogg(data: &[u8]) -> Result<(), String> {
    if data.len() < 4096
        || data.len() > 32 * 1024 * 1024
        || walk_ogg_stream(data) != Some(data.len())
        || data[5] & 2 == 0
        || !data[27 + data[26] as usize..].starts_with(b"\x01vorbis")
    {
        return Err(tr!("Roblox did not return a complete OGG Vorbis file (32 MiB limit)", "Roblox не вернул полный OGG Vorbis (лимит 32 МиБ)").into());
    }
    Ok(())
}

pub fn attach(path: &Path) -> Result<String, String> {
    let original = fs::read(path).map_err(|e| e.to_string())?;
    let bundle = decode_bundle(&original)?;
    let id = bundle.meta.song;
    if id == 0 || bundle.song.is_some() {
        return Err(tr!("Missing song ID or audio already embedded", "Нет Song ID или трек уже встроен").into());
    }
    let mut log = serde_json::json!({"song":id, "song_name":bundle.meta.song_name,
        "sha256":bundle.meta.sha256, "stage":"download", "time":std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()});
    let result = match crate::rbx_storage::lookup(path.parent().unwrap_or(Path::new(".")), id) {
        Ok(bytes) => {
            log["stage"] = "attach".into();
            log["source"] = "rbx-storage".into();
            log["bytes"] = bytes.len().into();
            attach_verified(path, &bundle.meta.sha256, id, "ogg", &bytes).map(|()| {
                log["stage"] = "saved".into();
                tr_fmt!("[+] {}: rbx-storage, song {id} ({} bytes)", "[+] {}: rbx-storage, трек {id} ({} байт)", bundle.meta.name, bytes.len())
            })
        }
        Err(e) => {
            log["rbx_storage"] = e.into();
            download(path.parent().unwrap_or(Path::new(".")), id, &mut log).and_then(|audio| {
                log["stage"] = "attach".into();
                attach_verified(path, &bundle.meta.sha256, id, "ogg", &audio)?;
                log["stage"] = "saved".into();
                Ok(tr_fmt!("[+] {}: embedded song {id} ({} bytes)", "[+] {}: встроен трек {id} ({} байт)", bundle.meta.name, audio.len()))
            })
        }
    };
    log["error"] = serde_json::json!(result.as_ref().err());
    let report = path.with_file_name(format!("audio-fetch-{id}.json"));
    if let Err(e) = fs::write(&report, log.to_string()) {
        return match result {
            Ok(s) => Ok(tr_fmt!("{s}. Could not save report: {e}", "{s}; отчёт не записан: {e}")),
            Err(s) => Err(tr_fmt!("{s}. Could not save report: {e}", "{s}; отчёт не записан: {e}")),
        };
    }
    result
}

pub fn download(dir: &Path, id: u64, log: &mut serde_json::Value) -> Result<Vec<u8>, String> {
    log["stage"] = "download".into();
    log["source"] = "assetdelivery".into();
    let curl = std::env::var_os("SystemRoot").ok_or(tr!("SystemRoot is missing", "SystemRoot отсутствует"))?;
    let response = Command::new(Path::new(&curl).join("System32/curl.exe"))
        .creation_flags(0x08000000)
        .args([
            "-q",
            "--silent",
            "--show-error",
            "--write-out",
            "%{stderr}\nHTTP_STATUS=%{http_code}",
            "--location",
            "--compressed",
            "--proto",
            "=https",
            "--max-redirs",
            "4",
            "--max-time",
            "30",
            "--max-filesize",
            "33554432",
        ])
        .arg(format!(
            "https://assetdelivery.roblox.com/v1/asset/?id={id}"
        ))
        .output()
        .map_err(|e| format!("curl.exe: {e}"))?;
    let stderr = String::from_utf8_lossy(&response.stderr);
    let (detail, code) = stderr.rsplit_once("\nHTTP_STATUS=").unwrap_or((&stderr, ""));
    let status = code.trim().parse::<u16>().ok().filter(|n| *n != 0);
    log["http_status"] = serde_json::json!(status);
    log["curl_exit"] = serde_json::json!(response.status.code());
    log["response_bytes"] = response.stdout.len().into();
    if !response.status.success() || !matches!(status, Some(200..=299)) {
        let reason = match response.status.code() {
            Some(0) if status == Some(403) => tr!("HTTP 403: this song is not publicly available", "HTTP 403: публичный доступ к треку запрещён"),
            Some(0) if status == Some(429) => tr!("HTTP 429: too many requests", "HTTP 429: превышен лимит запросов"),
            Some(0) if status == Some(404) => tr!("HTTP 404: song not found", "HTTP 404: трек не найден"),
            Some(0) => return Err(format!("Roblox Asset Delivery {id}: HTTP {code}")),
            Some(28) => tr!("request timed out", "превышено время ожидания"),
            Some(63) => tr!("file exceeds 32 MiB", "размер превышает 32 МиБ"),
            _ => detail.trim(),
        };
        return Err(format!("Roblox Asset Delivery {id}: {reason}"));
    }
    let audio = response.stdout;
    log["stage"] = "validate_ogg".into();
    validate_ogg(&audio)?;
    if let Err(e) = crate::rbx_storage::remember(dir, id, &audio) {
        log["fingerprint_error"] = e.into();
    }
    log["stage"] = "validated".into();
    Ok(audio)
}

pub fn attach_verified(path: &Path, sha: &str, id: u64, ext: &str, audio: &[u8]) -> Result<(), String> {
    let original = fs::read(path).map_err(|e| e.to_string())?;
    let mut bundle = decode_bundle(&original)?;
    if sha.is_empty() || bundle.meta.sha256 != sha || id == 0 || bundle.meta.song != id || bundle.song.is_some() {
        return Err(tr!("The level or song changed", "Уровень или трек изменился").into());
    }
    bundle.meta.song_file = format!("{id}.{ext}");
    let bytes = encode_bundle(&bundle.meta, &bundle.level_raw, Some((ext, audio)))?;
    let checked = decode_bundle(&bytes)?;
    if checked.level_raw != bundle.level_raw
        || checked.song.as_ref().map(|s| s.bytes.as_slice()) != Some(audio)
    {
        return Err(tr!("Could not verify the .bblvl file", "Ошибка проверки .bblvl").into());
    }
    let tmp = path.with_extension(format!("bblvl.{}.tmp", std::process::id()));
    let mut file = fs::File::create_new(&tmp).map_err(|e| e.to_string())?;
    let result = (|| -> Result<(), String> {
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())?;
        drop(file);
        if fs::read(path).map_err(|e| e.to_string())? != original {
            return Err(tr!("The level changed during download", "Уровень изменился во время загрузки").into());
        }
        fs::rename(&tmp, path).map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[test]
fn rejects_non_audio_and_truncated_streams() {
    assert!(validate_ogg(b"{}").is_err());
    let mut data = vec![0; 4096];
    data[..4].copy_from_slice(b"OggS");
    assert!(validate_ogg(&data).is_err());
}
