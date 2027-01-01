use crate::{bundle, level_format, win32_mem};
use std::{
    collections::BTreeSet,
    error::Error,
    thread::sleep,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
// Port src/level/format.rs::object, sim/fixed.rs. v9 positions are signed Q16.16.
fn plain(o: &[u8]) -> Option<(i32, i32)> {
    if o.len() < 15 || o[..2] != [0, 0] || o[10..14] != [0; 4] {
        return None;
    }
    let flags = o[14];
    if flags & !0x4b != 0 {
        return None;
    }
    let mut extra = &o[15..];
    for (bit, bytes) in [(1, 2), (2, 4), (8, 12), (64, 4)] {
        if flags & bit == 0 {
            continue;
        }
        let (part, rest) = extra.split_at_checked(bytes)?;
        if bit == 8 {
            if !part.chunks_exact(4).all(|c| c == 65536u32.to_le_bytes()) {
                return None;
            }
        } else if part.iter().any(|&v| v != 0) {
            return None;
        }
        extra = rest;
    }
    let coord = |b: &[u8]| {
        let n = i32::from_le_bytes(b.try_into().ok()?);
        (n % 65536 == 0).then_some(n / 65536)
    };
    Some((coord(&o[2..6])?, coord(&o[6..10])?))
}

fn plan(data: &[u8], origin: [f64; 2], step: f64) -> Result<Vec<[i32; 4]>> {
    if !(data.starts_with(&9u32.to_le_bytes()) || data.starts_with(&11u32.to_le_bytes()))
        || !(8.0..=200.).contains(&step)
        || !origin.iter().all(|v| v.is_finite() && v.abs() < 100000.)
    {
        return Err("Expected v9 or v11 and finite grid calibration (8..200 px)".into());
    }
    let mut cells = BTreeSet::new();
    let stats = level_format::visit_objects(
        data,
        |_| {},
        |o| {
            if cells.len() <= 256
                && let Some(cell) = plain(o)
            {
                cells.insert(cell);
            }
        },
    )
    .ok_or("Invalid level")?;
    if cells.is_empty() || cells.len() > 256 || cells.len() != stats.object_count {
        return Err(format!("{} distinct plain blocks / {} objects. Requires 1..256 unique grid blocks, layer 1, default properties. Nothing placed.",cells.len(),stats.object_count).into());
    }
    Ok(cells
        .into_iter()
        .map(|(x, y)| {
            [
                x,
                y,
                (origin[0] + step * x as f64).round() as i32,
                (origin[1] - step * y as f64).round() as i32,
            ]
        })
        .collect())
}

pub fn run(args: &[String]) -> Result<()> {
    if !(args.len() == 4 || (args.len() == 5 && args[4] == "--place")) {
        return Err("Usage: --import-blocks FILE CENTER_X0 CENTER_Y0 CELL_PX [--place]".into());
    }
    let file = std::fs::File::open(&args[0])?;
    use std::io::Read;
    let mut bytes = Vec::new();
    file.take(128 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 128 * 1024 * 1024 {
        return Err("Bundle exceeds 128 MiB".into());
    }
    let b = bundle::decode_bundle(&bytes)?;
    if b.meta.sha256.is_empty() {
        return Err("Missing level checksum".into());
    }
    let points = plan(
        &b.level_raw,
        [args[1].parse()?, args[2].parse()?],
        args[3].parse()?,
    )?;
    println!("{}", serde_json::to_string(&points)?);
    if args.len() == 5 {
        place(&points)?
    }
    Ok(())
}

#[repr(C)]
#[derive(Default, Copy, Clone, PartialEq)]
struct Point {
    x: i32,
    y: i32,
}
#[link(name = "user32")]
unsafe extern "system" {
    fn GetForegroundWindow() -> isize;
    fn GetWindowThreadProcessId(hwnd: isize, pid: *mut u32) -> u32;
    fn GetAsyncKeyState(v: i32) -> i16;
    fn GetSystemMetrics(index: i32) -> i32;
    fn GetCursorPos(p: *mut Point) -> i32;
    fn WindowFromPoint(p: Point) -> isize;
    fn ClientToScreen(hwnd: isize, p: *mut Point) -> i32;
    fn GetClientRect(hwnd: isize, r: *mut [i32; 4]) -> i32;
    fn mouse_event(flags: u32, x: u32, y: u32, data: u32, extra: usize);
    fn SetProcessDPIAware() -> i32;
    fn GetDC(hwnd: isize) -> isize;
    fn ReleaseDC(hwnd: isize, dc: isize) -> i32;
}
#[link(name = "gdi32")]
unsafe extern "system" {
    fn GetPixel(dc: isize, x: i32, y: i32) -> u32;
}
fn pixel(p: Point) -> Result<u32> {
    unsafe {
        let dc = GetDC(0);
        if dc == 0 {
            return Err("No display context".into());
        }
        let color = GetPixel(dc, p.x, p.y);
        ReleaseDC(0, dc);
        if color == u32::MAX {
            return Err("Unreadable screen point".into());
        }
        Ok(color)
    }
}
fn place(points: &[[i32; 4]]) -> Result<()> {
    let pids = win32_mem::find_roblox_pids();
    if pids.len() != 1 {
        return Err("Open exactly one Roblox client".into());
    }
    println!("Select Block, layer 1. Focus Roblox and press Insert within 60 s. Hold F9 to stop.");
    let start = Instant::now();
    unsafe {
        SetProcessDPIAware();
        let stop = || GetAsyncKeyState(0x78) < 0;
        GetAsyncKeyState(0x2d);
        while GetAsyncKeyState(0x2d) == 0 {
            if stop() || start.elapsed() > Duration::from_secs(60) {
                return Err("Cancelled".into());
            }
            sleep(Duration::from_millis(2));
        }
        let hwnd = GetForegroundWindow();
        let mut pid = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != pids[0] {
            return Err("Roblox must be foreground".into());
        }
        let geometry = || -> Result<_> {
            let mut rect = [0; 4];
            let mut origin = Point::default();
            let mut current = 0;
            GetWindowThreadProcessId(hwnd, &mut current);
            if stop()
                || current != pid
                || GetForegroundWindow() != hwnd
                || GetClientRect(hwnd, &mut rect) == 0
                || ClientToScreen(hwnd, &mut origin) == 0
            {
                return Err("Stopped: focus lost, invalid window or F9".into());
            }
            Ok((origin, rect))
        };
        let (base, rect) = geometry()?;
        println!("Client {:?}, origin {},{}", rect, base.x, base.y);
        let mut targets = Vec::new();
        for &[x, y, u, v] in points {
            if u < rect[2] / 5 || u >= rect[2] * 9 / 10 || v < rect[3] / 7 || v >= rect[3] * 2 / 3 {
                return Err(format!("Cell {x},{y} outside safe canvas").into());
            }
            let p = Point {
                x: base.x + u,
                y: base.y + v,
            };
            if WindowFromPoint(p) != hwnd {
                return Err("Canvas obstructed".into());
            }
            targets.push(p);
        }
        let move_to = |x: i32, y: i32| {
            // Absolute mouse motion updates the in-game pointer as well as the OS cursor.
            let axis = |v: i32, origin: i32, size: i32| -> Result<u32> {
                let (min, len) = (GetSystemMetrics(origin), GetSystemMetrics(size));
                if len <= 0 || !(min..min + len).contains(&v) {
                    return Err("Outside virtual screen".into());
                }
                Ok((((v - min) as i64 * 65536 + 32768) / len as i64) as u32)
            };
            mouse_event(0xc001, axis(x, 76, 78)?, axis(y, 77, 79)?, 0, 0);
            Ok::<(), Box<dyn Error>>(())
        };
        let park = || move_to(base.x + rect[2] / 2, base.y + rect[3] * 3 / 4);
        for (i, p) in targets.into_iter().enumerate() {
            let check = || -> Result<()> {
                if geometry()? != (base, rect)
                    || WindowFromPoint(p) != hwnd
                    || GetAsyncKeyState(1) < 0
                {
                    return Err("Window or mouse state changed".into());
                }
                Ok(())
            };
            check()?;
            park()?;
            sleep(Duration::from_millis(320));
            let before = pixel(p)?;
            if before >> 16 < 65 || (before & 255) > 80 {
                return Err(format!("Cell {} not empty blue grid", i + 1).into());
            }
            check()?;
            // The editor can consume the previous pointer sample on mouse-down.
            // Finish motion with several samples inside the same grid cell.
            for dx in [-2, 1, -1, 2, 0] {
                check()?;
                move_to(p.x + dx, p.y)?;
                sleep(Duration::from_millis(75));
            }
            sleep(Duration::from_millis(320));
            check()?;
            let mut pos = Point::default();
            if GetCursorPos(&mut pos) == 0 || pos != p {
                return Err("Cursor moved".into());
            }
            mouse_event(2, 0, 0, 0, 0);
            sleep(Duration::from_millis(80));
            let moved = GetCursorPos(&mut pos) == 0 || pos != p;
            mouse_event(4, 0, 0, 0, 0);
            sleep(Duration::from_millis(180));
            if moved {
                return Err("Pointer moved during placement".into());
            }
            check()?;
            park()?;
            sleep(Duration::from_millis(240));
            check()?;
            let after = pixel(p)?;
            println!("Cell {} colors {before:06x} -> {after:06x}", i + 1);
            if after >> 16 >= 65 || ((after >> 8) & 255) > 65 || (after & 255) > 225 {
                return Err(
                    format!("Check placement {} manually. Stopped without retry.", i + 1).into(),
                );
            }
            println!(
                "{} / {} dark or selected cell centers confirmed",
                i + 1,
                points.len()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn corner_and_invalid_plans() {
        let fixture = include_bytes!("../block-corner.bblvl");
        let mut level = bundle::decode_bundle(fixture).unwrap();
        let grid = |raw: &[u8]| plan(raw, [778., 383.], 20.75);
        assert_eq!(
            grid(&level.level_raw).unwrap(),
            [[13, 3, 1048, 321], [14, 3, 1069, 321], [14, 4, 1069, 300]]
        );
        let packed = bundle::encode_bundle(&level.meta, &level.level_raw, None).unwrap();
        assert_eq!(
            grid(&bundle::decode_bundle(&packed).unwrap().level_raw)
                .unwrap()
                .len(),
            3
        );
        assert!(grid(&level.level_raw[..87]).is_err());
        assert!(plan(&level.level_raw, [0., 0.], f64::NAN).is_err());
        for index in [43, 45, 53, 55, 57] {
            level.level_raw[index] = 1;
            assert!(grid(&level.level_raw).is_err());
            level.level_raw[index] = 0;
        }
        let mut damaged = *fixture;
        damaged[fixture.len() - 2] ^= 1;
        assert!(bundle::decode_bundle(&damaged).is_err());
    }
}
