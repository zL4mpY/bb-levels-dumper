//! Prepare a replacement in the background. The UI commits it only between
//! scans, and only if the original file has not changed or been deleted.
use crate::{
    bundle, level_card,
    level_format::{LevelMeta, sha256_hex},
    storage_cover,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[derive(Clone)]
pub struct Request {
    path: PathBuf,
    level: String,
    id: u64,
    reference: String,
}

impl Request {
    pub fn new(meta: &LevelMeta, dir: &Path) -> Option<Self> {
        let reference = meta.thumbnail_base64.as_ref()?;
        let (w, h) = level_card::dimensions(reference).ok()?;
        if w > 420 || h > 420 {
            return None;
        }
        Some(Self {
            path: dir.join(format!("{}.bblvl", meta.file_stem)),
            level: meta.sha256.clone(),
            id: meta.thumbnail_id?,
            reference: reference.clone(),
        })
    }

    pub fn prepare(self) -> Result<Option<Update>, String> {
        let sample = STANDARD
            .decode(&self.reference)
            .map_err(|e| e.to_string())?;
        let Some(png) = storage_cover::upgrade(self.id, &sample) else {
            return Ok(None);
        };
        self.stage(&png)
    }

    fn stage(self, png: &[u8]) -> Result<Option<Update>, String> {
        if !self.path.is_file() {
            return Ok(None);
        }
        let original = fs::read(&self.path).map_err(|e| e.to_string())?;
        let meta = bundle::decode_bundle(&original)?.meta;
        if meta.sha256 != self.level
            || meta.thumbnail_id != Some(self.id)
            || meta.thumbnail_base64.as_ref() != Some(&self.reference)
        {
            return Ok(None);
        }
        // Keep unknown JSON fields, compressed level and audio byte-for-byte.
        let start = bundle::BUNDLE_HEADER_SIZE;
        let end = start + u32::from_le_bytes(original[8..12].try_into().unwrap()) as usize;
        let mut json: serde_json::Value =
            serde_json::from_slice(&original[start..end]).map_err(|e| e.to_string())?;
        let data = STANDARD.encode(png);
        let (w, h) = level_card::dimensions(&data)?;
        json["thumbnail_base64"] = data.into();
        json["thumbnail_sha256"] = sha256_hex(png).into();
        let body = serde_json::to_vec_pretty(&json).map_err(|e| e.to_string())?;
        let mut next = original[..start].to_vec();
        next[8..12].copy_from_slice(&(body.len() as u32).to_le_bytes());
        next.extend(body);
        next.extend_from_slice(&original[end..]);
        bundle::decode_bundle(&next)?;
        let tmp = self
            .path
            .with_extension(format!("cover-{}.tmp", std::process::id()));
        let mut file = fs::File::create_new(&tmp).map_err(|e| e.to_string())?;
        let update = Update {
            path: self.path,
            tmp,
            original,
            note: tr_fmt!(
                "Original cover: {} ({w}x{h})",
                "Оригинальная обложка: {} ({w}x{h})",
                meta.name
            ),
        };
        file.write_all(&next)
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())?;
        Ok(Some(update))
    }
}

pub struct Update {
    path: PathBuf,
    tmp: PathBuf,
    original: Vec<u8>,
    note: String,
}

impl Update {
    pub fn commit(self) -> Result<Option<String>, String> {
        if !self.path.is_file() {
            return Ok(None);
        }
        let mut f = fs::File::open(&self.path).map_err(|e| e.to_string())?;
        if f.metadata().map_err(|e| e.to_string())?.len() != self.original.len() as u64 {
            return Ok(None);
        }
        let mut block = vec![0; 128 * 1024];
        for expected in self.original.chunks(block.len()) {
            let buf = &mut block[..expected.len()];
            f.read_exact(buf).map_err(|e| e.to_string())?;
            if buf != expected {
                return Ok(None);
            }
        }
        drop(f);
        fs::rename(&self.tmp, &self.path).map_err(|e| e.to_string())?;
        Ok(Some(self.note.clone()))
    }
}

impl Drop for Update {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png(w: u32, h: u32) -> Vec<u8> {
        let mut bytes = vec![];
        let mut encoder = png::Encoder::new(&mut bytes, w, h).write_header().unwrap();
        encoder.write_image_data(&vec![128; (w * h) as usize]).unwrap();
        drop(encoder);
        bytes
    }

    #[test]
    fn upgrade_preserves_payload_and_skips_changed_or_deleted_files() {
        let dir = std::env::temp_dir().join(format!("bb-cover-job-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir(&dir).unwrap();
        let reference = png(420, 236);
        let high = png(768, 432);
        let meta: LevelMeta = serde_json::from_value(serde_json::json!({
            "id": "42", "file_stem": "42", "thumbnail_id": 23,
            "thumbnail_base64": STANDARD.encode(&reference), "thumbnail_sha256": sha256_hex(&reference)
        })).unwrap();
        let bytes = bundle::encode_bundle(&meta, b"test level", Some(("ogg", b"sample bytes"))).unwrap();
        let meta = bundle::decode_bundle(&bytes).unwrap().meta;
        let job = Request::new(&meta, &dir).unwrap();
        let path = job.path.clone();
        fs::write(&path, &bytes).unwrap();
        let update = job.clone().stage(&high).unwrap().unwrap();
        let mut changed = bytes.clone();
        changed[24] = 1;
        fs::write(&path, &changed).unwrap();
        assert!(update.commit().unwrap().is_none());
        assert_eq!(fs::read(&path).unwrap(), changed);
        fs::write(&path, &bytes).unwrap();
        let update = job.clone().stage(&high).unwrap().unwrap();
        fs::remove_file(&path).unwrap();
        assert!(update.commit().unwrap().is_none());
        assert!(!path.exists());
        fs::write(&path, &bytes).unwrap();
        assert!(job.stage(&high).unwrap().unwrap().commit().unwrap().is_some());
        let result = fs::read(&path).unwrap();
        let offset = |raw: &[u8]| bundle::BUNDLE_HEADER_SIZE + u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        assert_eq!(&bytes[offset(&bytes)..], &result[offset(&result)..]);
        let meta = bundle::decode_bundle(&result).unwrap().meta;
        assert_eq!(meta.thumbnail_base64.unwrap(), STANDARD.encode(high));
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
