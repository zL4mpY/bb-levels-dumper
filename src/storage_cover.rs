use crate::level_format::sha256_hex;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::collections::HashMap;
use std::sync::OnceLock;

static INDEX: OnceLock<PathBuf> = OnceLock::new();
static INDEX_LOCK: Mutex<()> = Mutex::new(());

pub fn configure(home: &Path) {
    INDEX.get_or_init(|| home.join(".metadata/cover-index-v1"));
}

// File names are obtained from the directory, never from the index. A hit is
// only a shortlist: candidate() still checks both samples from the real file.
#[derive(serde::Serialize, serde::Deserialize, PartialEq)]
struct Stamp {
    len: u64,
    modified: std::time::SystemTime,
    width: u32,
    height: u32,
    preview: Option<String>,
}

fn inspect(path: &Path, len: u64, modified: std::time::SystemTime) -> Option<Stamp> {
    let mut stamp = Stamp {
        len,
        modified,
        width: 0,
        height: 0,
        preview: None,
    };
    let mut file = fs::File::open(path).ok()?;
    file.seek(SeekFrom::Start(HEADER)).ok()?;
    let mut magic = [0; 12];
    file.read_exact(&mut magic).ok()?;
    let Ok(fmt @ (ImageFormat::Png | ImageFormat::WebP | ImageFormat::Jpeg)) =
        image::guess_format(&magic)
    else {
        return Some(stamp);
    };
    file.seek(SeekFrom::Start(HEADER)).ok()?;
    let (w, h) = ImageReader::with_format(BufReader::new(&mut file), fmt)
        .into_dimensions()
        .ok()?;
    stamp.width = w;
    stamp.height = h;
    if w > 420
        && h > 236
        && w <= MAX_SIDE
        && h <= MAX_SIDE
        && (w * 236).abs_diff(h * 420) <= w.max(h) * 2
    {
        file.seek(SeekFrom::Start(HEADER)).ok()?;
        let mut bytes = Vec::new();
        file.take(MAX_FILE).read_to_end(&mut bytes).ok()?;
        if let Ok(img) = image::load_from_memory_with_format(&bytes, fmt) {
            stamp.preview = Some(STANDARD.encode(sample(&img, 32)));
        }
    }
    Some(stamp)
}

fn bucket(dir: &Path, index: &Path, n: usize) -> Vec<(PathBuf, Stamp)> {
    let prefix = format!("{n:02x}");
    let Ok(files) = fs::read_dir(dir.join(&prefix)) else {
        return Vec::new();
    };
    let path = index.join(format!("{prefix}.json"));
    let mut cache: HashMap<String, Stamp> = fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut next = HashMap::new();
    let mut changed = false;
    for file in files.flatten() {
        let name = file.file_name();
        let Some(key) = name.to_str() else { continue };
        if key.len() != 32
            || !key.starts_with(&prefix)
            || !key.bytes().all(|c| c.is_ascii_hexdigit())
        {
            continue;
        }
        let Ok(m) = file.metadata() else { continue };
        if !m.is_file() || !(HEADER + 12..=MAX_FILE).contains(&m.len()) {
            continue;
        }
        let Ok(modified) = m.modified() else { continue };
        let stamp = match cache.remove(key) {
            Some(s) if s.len == m.len() && s.modified == modified => s,
            _ => {
                changed = true;
                let Some(s) = inspect(&file.path(), m.len(), modified) else {
                    continue;
                };
                s
            }
        };
        next.insert(key.to_owned(), stamp);
    }
    if (changed || !cache.is_empty())
        && let Ok(json) = serde_json::to_vec(&next)
    {
        let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
        if fs::write(&tmp, json).is_ok() {
            let _ = fs::rename(tmp, path);
        }
    }
    next.into_iter()
        .filter(|(_, s)| s.width > 0)
        .map(|(key, s)| (dir.join(&prefix).join(key), s))
        .collect()
}

fn candidates(dir: &Path, index: &Path, reference: Option<(&DynamicImage, &[u8])>) -> Vec<PathBuf> {
    let _guard = INDEX_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = fs::create_dir_all(index);
    let mut result = Vec::new();
    std::thread::scope(|scope| {
        let workers = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 6));
        let mut handles = Vec::new();
        for start in 0..workers {
            handles.push(scope.spawn(move || {
                let mut paths = Vec::new();
                for n in (start..256).step_by(workers) {
                    for (path, s) in bucket(dir, index, n) {
                        let Some((img, small)) = reference else {
                            continue;
                        };
                        let (w, h) = (s.width, s.height);
                        if w <= img.width()
                            || h <= img.height()
                            || w > MAX_SIDE
                            || h > MAX_SIDE
                            || (w * img.height()).abs_diff(h * img.width()) > w.max(h) * 2
                        {
                            continue;
                        }
                        if let Some(preview) = s.preview
                            && let Ok(bytes) = STANDARD.decode(preview)
                            && bytes.len() == small.len()
                            && !similar(small, &bytes, 2)
                        {
                            continue;
                        }
                        paths.push(path);
                    }
                }
                paths
            }));
        }
        for h in handles {
            result.extend(h.join().unwrap());
        }
    });
    result.sort();
    result
}

pub fn warm_up() {
    if let (Some(dir), Some(index)) = (root(), INDEX.get())
        && dir.is_dir()
    {
        std::thread::spawn(move || {
            candidates(&dir, index, None);
        });
    }
}

use image::{DynamicImage, ImageFormat, ImageReader, imageops::FilterType};
use std::{
    fs,
    io::{BufReader, Cursor, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

// Observed in Roblox 0.751.0.7511602. Only accept recognized image payloads.
const HEADER: u64 = 37;
const MAX_FILE: u64 = 16 * 1024 * 1024;
const MAX_SIDE: u32 = 4096;
// Festive Frostland II: visually matched to public thumbnail 120308837629958.
// Never trust the storage key alone.
const FESTIVE: (u64, &str, &str) = (
    120308837629958,
    "e4fe3343827bdc833aa93267a86b4387",
    "59daa95affee86560187251852e9f8bd76ee2628d45b9636569b7b6a25380d2d",
);

fn root() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("Roblox/rbx-storage"))
}

fn png(img: &DynamicImage) -> Option<Vec<u8>> {
    let mut out = Cursor::new(Vec::new());
    img.write_to(&mut out, ImageFormat::Png).ok()?;
    let data = out.into_inner();
    (data.len() <= crate::level_card::MAX_PNG).then_some(data)
}

pub fn known(id: u64) -> Option<Vec<u8>> {
    if id != FESTIVE.0 {
        return None;
    }
    let mut f = fs::File::open(root()?.join(&FESTIVE.1[..2]).join(FESTIVE.1)).ok()?;
    f.seek(SeekFrom::Start(HEADER)).ok()?;
    let mut bytes = Vec::new();
    f.take(117197).read_to_end(&mut bytes).ok()?;
    if bytes.len() != 117196 || sha256_hex(&bytes) != FESTIVE.2 {
        return None;
    }
    png(&image::load_from_memory_with_format(&bytes, ImageFormat::WebP).ok()?)
}

fn sample(img: &DynamicImage, width: u32) -> Vec<u8> {
    let height = (width * img.height() / img.width()).clamp(1, width * 2);
    img.resize_exact(width, height, FilterType::Triangle)
        .into_rgba8()
        .into_raw()
}

fn similar(a: &[u8], b: &[u8], limit: u64) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut sum = 0u64;
    let mut large = 0;
    for (&x, &y) in a.iter().zip(b) {
        let d = x.abs_diff(y);
        sum += u64::from(d);
        if d > 32 {
            large += 1;
        }
    }
    sum <= limit * a.len() as u64 && large * 100 <= a.len()
}

fn candidate(
    path: &Path,
    reference: &DynamicImage,
    small: &[u8],
    fine: &[u8],
) -> Option<DynamicImage> {
    let mut file = fs::File::open(path).ok()?;
    file.seek(SeekFrom::Start(HEADER)).ok()?;
    let mut magic = [0; 12];
    file.read_exact(&mut magic).ok()?;
    let fmt = image::guess_format(&magic).ok()?;
    if !matches!(
        fmt,
        ImageFormat::Png | ImageFormat::WebP | ImageFormat::Jpeg
    ) {
        return None;
    }
    file.seek(SeekFrom::Start(HEADER)).ok()?;
    let (w, h) = ImageReader::with_format(BufReader::new(&mut file), fmt)
        .into_dimensions()
        .ok()?;
    if w <= reference.width()
        || h <= reference.height()
        || w > MAX_SIDE
        || h > MAX_SIDE
        || (w * reference.height()).abs_diff(h * reference.width()) > w.max(h) * 2
    {
        return None;
    }
    file.seek(SeekFrom::Start(HEADER)).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE).read_to_end(&mut bytes).ok()?;
    let img = image::load_from_memory_with_format(&bytes, fmt).ok()?;
    if img.width() != w || img.height() != h {
        return None;
    }
    for (width, expected, limit) in [(32, small, 2), (128, fine, 4)] {
        let height = expected.len() as u32 / (4 * width);
        let actual = img
            .resize_exact(width, height, FilterType::Triangle)
            .into_rgba8();
        if !similar(expected, actual.as_raw(), limit) {
            return None;
        }
    }
    Some(img)
}

fn search(dir: &Path, index: &Path, reference: &DynamicImage) -> Option<Vec<u8>> {
    let small = sample(reference, 32);
    let fine = sample(reference, 128);
    // Flat placeholder images cannot identify an asset reliably.
    let mut range = (255u8, 0u8);
    for p in small.chunks_exact(4) {
        let lum = ((p[0] as u16 + p[1] as u16 + p[2] as u16) / 3) as u8;
        range = (range.0.min(lum), range.1.max(lum));
    }
    if range.1 - range.0 < 24 {
        return None;
    }
    let mut best: Option<DynamicImage> = None;
    for path in candidates(dir, index, Some((reference, &small))) {
        let Some(img) = candidate(&path, reference, &small, &fine) else {
            continue;
        };
        if let Some(old) = &best {
            if old.width() == img.width() && old.height() == img.height() {
                if old.to_rgba8() != img.to_rgba8() {
                    return None;
                }
                continue;
            }
            if old.width() >= img.width() {
                continue;
            }
        }
        best = Some(img);
    }
    png(&best?)
}

pub fn upgrade(id: u64, bytes: &[u8]) -> Option<Vec<u8>> {
    static LAST: Mutex<Option<(u64, Instant)>> = Mutex::new(None);
    let dir = root()?;
    if !dir.is_dir() {
        return None;
    }
    let reference = image::load_from_memory_with_format(bytes, ImageFormat::Png).ok()?;
    if reference.width() > 420 || reference.height() > 420 {
        return None;
    }
    {
        let mut last = LAST.lock().ok()?;
        if last.is_some_and(|(key, t)| key == id && t.elapsed() < Duration::from_secs(120)) {
            return None;
        }
        *last = Some((id, Instant::now()));
    }
    search(&dir, INDEX.get()?, &reference)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_only_related_larger_images() {
        let dir = std::env::temp_dir().join(format!(
            "bb-cover-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("aa")).unwrap();
        let path = dir.join("aa/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let img = DynamicImage::ImageRgb8(image::RgbImage::from_fn(768, 432, |x, y| {
            image::Rgb([(x / 4) as u8, (y / 2) as u8, 95])
        }));
        let reference = img.resize_exact(420, 236, FilterType::Triangle);
        assert!(search(&dir, &dir.join("index"), &reference).is_none());
        for fmt in [ImageFormat::WebP, ImageFormat::Png, ImageFormat::Jpeg] {
            let mut out = Cursor::new(Vec::new());
            img.write_to(&mut out, fmt).unwrap();
            let mut data = vec![0; HEADER as usize];
            data.extend(out.into_inner());
            fs::write(&path, data).unwrap();
            let result = search(&dir, &dir.join("index"), &reference).expect("cache match");
            let decoded = image::load_from_memory(&result).unwrap();
            assert_eq!((decoded.width(), decoded.height()), (768, 432));
            if fmt != ImageFormat::Jpeg {
                assert_eq!(decoded.to_rgb8(), img.to_rgb8());
            }
            assert!(search(&dir, &dir.join("index"), &reference.fliph()).is_none());
        }
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir.join("aa")).unwrap();
        fs::remove_dir_all(dir.join("index")).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
