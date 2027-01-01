use crate::level_format::{parse_and_validate, sha256_hex, visit_objects};
use std::{io::Write, path::Path};

pub fn export(input: &Path, dest: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let bundle = crate::bundle::decode_bundle(&std::fs::read(input)?)?;
    let meta = &bundle.meta;
    let bytes = convert(&bundle.level_raw, meta.song)?;
    let checked = parse_and_validate(&bytes).ok_or("Invalid v11 output")?;
    if checked.object_count != meta.objects || checked.physics_version != meta.physics_version {
        return Err("Object count or physics version disagrees with bundle metadata".into());
    }
    if let Some(dir) = dest.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut file = std::fs::File::create_new(dest)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    if std::fs::read(dest)? != bytes {
        return Err("Export readback failed".into());
    }
    println!(
        "{}: {} objects, physics {}, song {}, {} bytes, SHA-256 {}",
        dest.display(),
        checked.object_count,
        checked.physics_version,
        meta.song,
        bytes.len(),
        sha256_hex(&bytes)
    );
    Ok(())
}

fn convert(raw: &[u8], song: u64) -> Result<Vec<u8>, &'static str> {
    if song > 9_007_199_254_740_991 {
        return Err("Song ID exceeds safe integer range");
    }
    let mut header = raw.len();
    let source = visit_objects(raw, |_| {}, |obj| header -= obj.len())
        .ok_or("Invalid or unsupported level")?;
    let v = source.data_version;
    if let Some((_, id)) = source.embedded_song {
        return if id == song {
            Ok(raw.to_vec())
        } else {
            Err("Conflicting Song IDs")
        };
    }

    // Legacy defaults and trigger layouts follow the Rust port's level/format.rs.
    let mut out = Vec::with_capacity(raw.len() + 32);
    out.extend(11u32.to_le_bytes());
    if v < 3 {
        out.extend([0, 128, 255, 0, 0, 204]);
    }
    if v == 0 {
        out.extend_from_slice(b"\x01\0\x07default\xff\xff\xff");
    }
    out.extend_from_slice(&raw[4..header]);
    if v < 2 {
        out.push(source.start_mode);
    }
    if v < 5 {
        out.push(source.start_speed);
    }
    if v < 6 {
        out.push(0);
    }
    if let Some(i) = source.mini_offset {
        out[i] = u8::from(source.start_mini);
    }
    if v < 5 {
        out.extend(0u16.to_le_bytes());
        out.extend(source.song_offset.to_le_bytes());
    }
    if v < 6 {
        out.extend([255; 3]);
    }
    if v < 7 {
        out.extend(source.physics_version.to_le_bytes());
    }
    out.extend((song as f64).to_le_bytes());

    visit_objects(
        raw,
        |_| {},
        |obj| {
            let id = u16::from_le_bytes([obj[0], obj[1]]);
            out.extend_from_slice(&obj[..10]);
            let mut pos = 10;
            if v < 4 {
                out.extend((u16::from(obj[10]) << 14).to_le_bytes());
                pos += 1;
            } else {
                out.extend_from_slice(&obj[10..12]);
                pos += 2;
            }
            if v < 3 {
                out.extend([0; 2]);
            } else {
                out.extend_from_slice(&obj[pos..pos + 2]);
                pos += 2;
            }
            let payload = &obj[pos..];
            match id {
                12 | 29 if v < 6 => {
                    out.extend_from_slice(&payload[..4]);
                    out.push(0); // Linear
                    out.extend_from_slice(&payload[4..]);
                }
                20 if v < 5 && payload[7] == 0 => {
                    out.extend_from_slice(payload);
                    out.extend(0f32.to_le_bytes());
                }
                _ if payload.is_empty() && v == 0 => out.push(0),
                _ => out.extend_from_slice(payload),
            }
        },
    )
    .ok_or("Invalid object stream")?;
    let mut expected = source;
    let target = parse_and_validate(&out).ok_or("Invalid converted level")?;
    expected.data_version = 11;
    expected.mini_offset = target.mini_offset;
    expected.embedded_song = target.embedded_song;
    if target != expected || target.embedded_song.map(|(_, id)| id) != Some(song) {
        return Err("Level properties changed during conversion");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_defaults_and_rotation() {
        let mut data = vec![0; 15];
        data[14] = 3;
        let result = convert(&data, 42).unwrap();
        let stats = parse_and_validate(&result).unwrap();
        assert_eq!(stats.object_count, 1);
        let object = &result[stats.embedded_song.unwrap().0 + 8..];
        assert_eq!(&object[10..], &[0, 192, 0, 0, 0]);
        assert_eq!(convert(&result, 42).unwrap(), result);
        assert!(convert(&result, 43).is_err());
        assert!(convert(&data[..14], 42).is_err());
        assert!(convert(&data, u64::MAX).is_err());
    }
}
