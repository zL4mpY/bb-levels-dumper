#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[macro_use]
mod language;
mod desktop;
mod library;
mod bundle;
mod export_v11;
mod block_import;
mod level_format;
mod level_card;
mod storage_cover;
mod cover_job;
mod rbx_storage;
mod song_fetch;
mod win32_mem;

use bundle::{decode_bundle, encode_bundle};
use egui::{Color32, RichText, vec2};
use level_format::{
    LevelMeta, decode_b64_any, encode_b64_zstd,
    make_file_stem,
};
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use win32_mem::{
    CapturedMusic, MemoryBaseline, OutputFormat, find_roblox_pids, load_known_music_hashes,
    scan_process_once,
};
use winit::{
    application::ApplicationHandler,
    dpi::LogicalSize,
    event::WindowEvent,
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop},
    window::{Window, WindowId},
};

fn default_dump_dir() -> PathBuf {
    let base = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_owned))
        .unwrap_or_else(|| PathBuf::from("."));
    let saved = base.join("saved");
    let old = base.join("dumped_levels");
    if old.is_dir() && !saved.exists() && std::fs::rename(&old, &saved).is_err() {
        return old;
    }
    saved
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.is_empty() {
        return run_cli(&args);
    }
    let event_loop = EventLoop::new()?;
    let mut app = App::new(default_dump_dir());
    event_loop.run_app(&mut app)?;
    Ok(())
}

fn parse_cli_path_arg(args: &[String], flag: &str) -> Option<PathBuf> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| PathBuf::from(&w[1]))
}

fn find_matching_song_on_disk(meta: &LevelMeta, music_dir: &Path) -> Option<(String, Vec<u8>)> {
    if !meta.song_file.is_empty() {
        let p = music_dir.join(&meta.song_file);
        if let Ok(bytes) = std::fs::read(&p)
            && !bytes.is_empty()
        {
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("ogg")
                .to_ascii_lowercase();
            return Some((ext, bytes));
        }
    }
    if meta.song > 0 {
        for ext in ["ogg", "mp3", "wav", "flac"] {
            let p = music_dir.join(format!("{}.{ext}", meta.song));
            if let Ok(bytes) = std::fs::read(&p)
                && !bytes.is_empty()
            {
                return Some((ext.to_owned(), bytes));
            }
        }
    }
    None
}

fn unpack_bundle_to_dirs(
    bundle_path: &Path,
    out_dir: &Path,
) -> Result<PathBuf, String> {
    let raw = std::fs::read(bundle_path).map_err(|e| format!("read {}: {e}", bundle_path.display()))?;
    let bundle = decode_bundle(&raw)?;
    std::fs::create_dir_all(out_dir).map_err(|e| format!("create {}: {e}", out_dir.display()))?;

    let stem = make_file_stem(&bundle.meta.id, &bundle.meta.name);
    if let Some(song) = &bundle.song {
        if song.ext.is_empty() || !song.ext.bytes().all(|c| c.is_ascii_alphanumeric()) {
            return Err("Invalid audio extension".into());
        }
    }
    let mut index = 1u32;
    let out_dir = loop {
        let path = out_dir.join(if index == 1 { stem.clone() } else { format!("{stem} ({index})") });
        match std::fs::create_dir(&path) {
            Ok(()) => break path,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => index += 1,
            Err(e) => return Err(e.to_string()),
        }
    };
    let b64 = encode_b64_zstd(&bundle.level_raw)?;
    std::fs::write(out_dir.join(format!("{stem}.bin")), &bundle.level_raw)
        .map_err(|e| format!("write .bin: {e}"))?;
    std::fs::write(out_dir.join(format!("{stem}.b64")), b64)
        .map_err(|e| format!("write .b64: {e}"))?;

    let mut meta = bundle.meta.clone();
    meta.file_stem = stem.clone();
    if let Some(song) = bundle.song {
        let fname = if meta.song > 0 {
            format!("{}.{}", meta.song, song.ext)
        } else {
            format!("{stem}.{}", song.ext)
        };
        std::fs::write(out_dir.join(&fname), &song.bytes)
            .map_err(|e| format!("write song: {e}"))?;
        meta.song_file = fname;
    }
    let meta_json =
        serde_json::to_vec_pretty(&meta).map_err(|e| format!("serialize meta.json: {e}"))?;
    std::fs::write(out_dir.join(format!("{stem}.meta.json")), meta_json)
        .map_err(|e| format!("write .meta.json: {e}"))?;

    Ok(out_dir)
}

fn pack_legacy_stem_to_bundle(
    dump_dir: &Path,
    stem: &str,
    music_dir: &Path,
) -> Result<(PathBuf, bool), String> {
    let bin_path = dump_dir.join(format!("{stem}.bin"));
    let b64_path = dump_dir.join(format!("{stem}.b64"));
    let level_raw = if bin_path.is_file() {
        std::fs::read(&bin_path).map_err(|e| format!("read .bin: {e}"))?
    } else if b64_path.is_file() {
        let txt = std::fs::read_to_string(&b64_path).map_err(|e| format!("read .b64: {e}"))?;
        decode_b64_any(&txt)?
    } else {
        return Err(format!("no .bin or .b64 found for {stem}"));
    };

    let meta_path = dump_dir.join(format!("{stem}.meta.json"));
    let mut meta: LevelMeta = std::fs::read(&meta_path)
        .map_err(|e| format!("read .meta.json: {e}"))
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| format!("parse .meta.json: {e}")))?;
    meta.file_stem = stem.to_owned();

    let song_opt = find_matching_song_on_disk(&meta, music_dir);
    let song_ref = song_opt
        .as_ref()
        .map(|(ext, bytes)| (ext.as_str(), bytes.as_slice()));
    let encoded = encode_bundle(&meta, &level_raw, song_ref)?;
    let out_path = dump_dir.join(format!("{stem}.bblvl"));
    std::fs::write(&out_path, encoded).map_err(|e| format!("write .bblvl: {e}"))?;
    Ok((out_path, song_opt.is_some()))
}

fn run_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.first().is_some_and(|s| s == "--import-blocks") {
        return block_import::run(&args[1..]);
    }
    if let Some(path) = parse_cli_path_arg(args, "--upgrade-cover") {
        let out = parse_cli_path_arg(args, "--out").ok_or("Specify --out <directory>")?;
        storage_cover::configure(&out);
        let mut bundle = decode_bundle(&std::fs::read(&path)?)?;
        let id = bundle.meta.thumbnail_id.filter(|id| *id != 0).ok_or("Missing thumbnail_id")?;
        let mut notices = Vec::new();
        let changed = level_card::enrich(&mut bundle.meta, Some(id), None, None, false, &mut notices);
        for note in notices { println!("{note}"); }
        if !changed { return Err("No higher resolution cover found, input unchanged".into()); }
        let song = bundle.song.as_ref().map(|s| (s.ext.as_str(), s.bytes.as_slice()));
        let bytes = encode_bundle(&bundle.meta, &bundle.level_raw, song)?;
        let checked = decode_bundle(&bytes)?;
        if checked.level_raw != bundle.level_raw ||
            checked.song.as_ref().map(|s| (s.ext.as_str(), s.bytes.as_slice())) != song {
            return Err("Cover upgrade changed level or song".into());
        }
        std::fs::create_dir_all(&out)?;
        let dest = out.join(path.file_name().ok_or("Invalid bundle path")?);
        let mut file = std::fs::File::create_new(&dest)?;
        std::io::Write::write_all(&mut file, &bytes)?;
        file.sync_all()?;
        println!("Saved {}", dest.display());
        return Ok(());
    }
    if let Some(path) = parse_cli_path_arg(args, "--fetch-song") {
        println!("{}", song_fetch::attach(&path)?);
        return Ok(());
    }
    let dump_dir = parse_cli_path_arg(args, "--out").unwrap_or_else(default_dump_dir);
    let music_dir = parse_cli_path_arg(args, "--music-dir").unwrap_or_else(|| dump_dir.clone());

    if args.iter().any(|a| a == "--export-v11") {
        let input = parse_cli_path_arg(args, "--export-v11").ok_or("Expected a .bblvl file")?;
        let mut dest = input.with_extension("v11.bin");
        if let Some(dir) = parse_cli_path_arg(args, "--out") {
            dest = dir.join(dest.file_name().ok_or("Invalid input path")?);
        }
        export_v11::export(&input, &dest)?;
        return Ok(());
    }

    if let Some(inspect_path) = parse_cli_path_arg(args, "--inspect") {
        let raw = std::fs::read(&inspect_path)?;
        let bundle = decode_bundle(&raw)?;
        println!("Bundle: {} ({} B)", inspect_path.display(), raw.len());
        let mut summary = bundle.meta.clone();
        if let Some(data) = summary.thumbnail_base64.take() {
            let (w,h) = level_card::dimensions(&data)?;
            println!("Embedded thumbnail: PNG {w}x{h} (sha256 OK)");
        }
        println!("{}", serde_json::to_string_pretty(&summary)?);
        println!(
            "Level binary: {} bytes (sha256 OK)",
            bundle.level_raw.len()
        );
        match bundle.song {
            Some(s) => println!("Embedded song: .{} ({} bytes, sha256 OK)", s.ext, s.bytes.len()),
            None => println!("Embedded song: none"),
        }
        return Ok(());
    }

    if let Some(unpack_path) = parse_cli_path_arg(args, "--unpack") {
        let folder = unpack_bundle_to_dirs(&unpack_path, &dump_dir)?;
        println!("[+] Unpacked into {}", folder.display());
        return Ok(());
    }

    if let Some(pack_path) = parse_cli_path_arg(args, "--pack") {
        let parent = pack_path.parent().unwrap_or(Path::new("."));
        let fname = pack_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("invalid --pack path")?;
        let stem = fname
            .strip_suffix(".meta.json")
            .or_else(|| fname.strip_suffix(".b64"))
            .or_else(|| fname.strip_suffix(".bin"))
            .unwrap_or(fname);
        let (out_path, has_song) = pack_legacy_stem_to_bundle(parent, stem, parse_cli_path_arg(args, "--music-dir").as_deref().unwrap_or(parent))?;
        println!(
            "[+] Packed {} (song embedded: {})",
            out_path.display(),
            has_song
        );
        return Ok(());
    }

    storage_cover::configure(&dump_dir);
    let include_official = args.iter().any(|a| a == "--include-official");
    let include_thumbnails = !args.iter().any(|a| a == "--no-thumbnails");
    let no_music = args.iter().any(|a| a == "--no-music");
    let mut baseline = MemoryBaseline {
        progress:Default::default(), defer_covers:false, cover_jobs:Vec::new(),
        private_dir: dump_dir.join("private"),
        nickname: String::new(),
        title_failures: Default::default(),
        download_failures: Default::default(),
        notices: Vec::new(),
        already_saved: None,
        level_hashes: Default::default(),
        excluded: win32_mem::excluded_hashes(include_official),
        music_hashes: load_known_music_hashes(&music_dir),
    };
    let watch = args.iter().any(|a| a == "--watch");
    let fmt = if args.iter().any(|a| a == "--all") {
        OutputFormat::All
    } else if args.iter().any(|a| a == "--both") {
        OutputFormat::Both
    } else if args.iter().any(|a| a == "--bin") {
        OutputFormat::Bin
    } else if args.iter().any(|a| a == "--b64") {
        OutputFormat::B64
    } else {
        OutputFormat::Bundle
    };

    loop {
        let pids = find_roblox_pids();
        if pids.is_empty() {
            println!("RobloxPlayerBeta.exe not found.");
            if !watch {
                return Err("RobloxPlayerBeta.exe not found".into());
            }
        } else {
            for pid in pids {
                let m_opt = (!no_music).then_some(music_dir.as_path());
                match scan_process_once(pid, &mut baseline, &dump_dir, fmt, m_opt, include_thumbnails, false) {
                    Ok((items, music)) => {
                        for note in &baseline.notices { println!("[*] {note}"); }
                        for m in items {
                            let song_info = if m.song > 0 {
                                if m.has_song {
                                    format!("song={} (embedded .{})", m.song, m.song_ext)
                                } else if !m.song_file.is_empty() {
                                    format!("song={} ({})", m.song, m.song_file)
                                } else {
                                    format!("song={} (audio not saved)", m.song)
                                }
                            } else {
                                "song=0".to_owned()
                            };
                            println!(
                                "[+] Captured {} ({}) by {} [{}]: {}, v{} (phys v{}), {} objects, offset={:.2}s, {} bytes",
                                m.id,
                                m.name,
                                m.creator,
                                m.difficulty,
                                song_info,
                                m.data_version,
                                m.physics_version,
                                m.objects,
                                m.song_offset,
                                m.size_bytes
                            );
                        }
                        for tr in music {
                            println!(
                                "[+] Music {} (asset {}): {} bytes",
                                tr.file_name, tr.asset_id, tr.size_bytes
                            );
                        }
                    }
                    Err(e) => eprintln!("Scan error (PID {pid}): {e}"),
                }
            }
        }
        if !watch {
            break;
        }
        std::thread::sleep(Duration::from_millis(1500));
    }
    Ok(())
}

enum BgEvent {
    Cover(Result<Option<cover_job::Update>,String>),
    Folder(bool,Result<Option<PathBuf>,String>),
    SongFinished(String),
    Captured(Vec<LevelMeta>, Vec<CapturedMusic>, MemoryBaseline),
    Notices(Vec<String>, bool),
    AlreadySaved(String),
    ScanFinished,
}

struct EditModal {
    dir: PathBuf,
    old_stem: String,
    id: String,
    name: String,
    creator: String,
    difficulty: String,
    song: String,
}

struct GpuState {
    startup: Option<(PathBuf, &'static str)>,
    window: Arc<Window>,
    input: egui_winit::State,
    context: egui::Context,
    surface: wgpu::Surface<'static>,
    device: wgpu::Device,
    queue: wgpu::Queue,
    config: wgpu::SurfaceConfiguration,
    renderer: egui_wgpu::Renderer,
}

impl GpuState {
    fn new(window: Window, dir: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let window = Arc::new(window);
        let metadata = dir.join(".metadata");
        let _ = std::fs::create_dir_all(&metadata);
        let marker = metadata.join("graphics-startup.txt");
        let previous = std::fs::read_to_string(&marker).unwrap_or_default();
        let mut apis = [
            ("dx12", wgpu::Backends::DX12, false),
            ("vulkan", wgpu::Backends::VULKAN, false),
            ("gl", wgpu::Backends::GL, false),
            ("software", wgpu::Backends::DX12, true),
        ];
        let preferred = std::env::var("BB_GRAPHICS").unwrap_or(previous);
        if let Some(i) = apis.iter().position(|a| preferred == format!("starting {}", a.0)) {
            apis.rotate_left((i + 1) % 4);
        } else if let Some(i) = apis.iter().position(|a| a.0.eq_ignore_ascii_case(&preferred)) {
            apis.swap(0, i);
        }
        let mut log = String::new();
        for (api, backend, software) in apis {
            let _ = std::fs::write(&marker, format!("starting {api}"));
            log.push_str(&format!("Trying {api}\n"));
            let _ = std::fs::write(metadata.join("graphics.log"), &log);
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(||
                Self::try_backend(window.clone(), backend, software))) {
                Ok(Ok(mut gpu)) => {
                    gpu.startup = Some((marker, api));
                    return Ok(gpu);
                }
                Ok(Err(e)) => log.push_str(&format!("{api}: {e}\n")),
                Err(_) => log.push_str(&format!("{api}: initialization panic\n")),
            }
        }
        let _ = std::fs::write(metadata.join("graphics.log"), &log);
        Err(log.into())
    }

    fn try_backend(window: Arc<Window>, backends: wgpu::Backends, software: bool)
        -> Result<Self, Box<dyn std::error::Error>> {
        let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor { backends, ..Default::default() });
        let surface = instance.create_surface(window.clone())?;
        let adapter = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::LowPower,
            compatible_surface: Some(&surface),
            force_fallback_adapter: software,
            ..Default::default()
        }))
        .ok_or("no graphics adapter")?;
        let (device, queue) = pollster::block_on(adapter.request_device(
            &wgpu::DeviceDescriptor {
                label: Some("BeatBounceDumper"),
                required_limits: wgpu::Limits::downlevel_defaults().using_resolution(adapter.limits()),
                ..Default::default()
            },
            None,
        ))?;
        let size = window.inner_size();
        let mut config = surface
            .get_default_config(&adapter, size.width.max(1), size.height.max(1))
            .ok_or("incompatible surface")?;
        let caps = surface.get_capabilities(&adapter);
        if let Some(fmt) = caps.formats.into_iter().find(|f| !f.is_srgb()) {
            config.format = fmt;
        }
        surface.configure(&device, &config);
        let renderer = egui_wgpu::Renderer::new(&device, config.format, None, 1, false);
        let context = egui::Context::default();
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = Color32::from_rgb(20, 20, 24);
        visuals.extreme_bg_color = Color32::from_rgb(14, 14, 18);
        context.set_visuals(visuals);
        let input = egui_winit::State::new(
            context.clone(),
            egui::ViewportId::ROOT,
            window.as_ref(),
            Some(window.scale_factor() as f32),
            window.theme(),
            Some(device.limits().max_texture_dimension_2d as usize),
        );
        Ok(Self {
            startup: None,
            window,
            input,
            context,
            surface,
            device,
            queue,
            config,
            renderer,
        })
    }

    fn resize(&mut self, width: u32, height: u32) {
        if width > 0 && height > 0 {
            self.config.width = width;
            self.config.height = height;
            self.surface.configure(&self.device, &self.config);
        }
    }
}

struct App {
    desktop: desktop::Desktop,
    home: PathBuf,
    settings: library::Settings,
    draft: Option<library::Settings>,
    settings_error: String,
    choosing: bool,
    query: String,
    info: Option<PathBuf>,
    deleting: Option<PathBuf>,
    cover_tx: mpsc::Sender<cover_job::Request>,
    pending_covers: usize,
    ready_covers: Vec<cover_job::Update>,
    last_scan: Instant,
    last_notices: Vec<String>,
    dump_dir: PathBuf,
    gpu: Option<GpuState>,
    levels: Vec<library::Saved>,
    selected: Option<PathBuf>,
    baseline: MemoryBaseline,
    roblox_pids: Vec<u32>,
    last_pid_check: Instant,
    fmt: OutputFormat,
    scanning: bool,
    edit_modal: Option<EditModal>,
    logs: Vec<String>,
    tx: mpsc::Sender<BgEvent>,
    rx: mpsc::Receiver<BgEvent>,
}

impl App {
    fn new(home: PathBuf) -> Self {
        let settings = library::Settings::load(&home);
        storage_cover::configure(&home);
        if settings.thumbnails { storage_cover::warm_up(); }
        let dump_dir = settings.root(&home);
        let _ = std::fs::create_dir_all(&dump_dir);
        let baseline = MemoryBaseline {
            progress:Default::default(), defer_covers:true, cover_jobs:Vec::new(),
            private_dir: settings.private(&home),
            nickname: settings.nickname.clone(),
            title_failures: Default::default(),
            download_failures: Default::default(),
            notices: Vec::new(),
            already_saved: None,
            level_hashes: Default::default(),
            excluded: win32_mem::excluded_hashes(false),
            music_hashes: load_known_music_hashes(&dump_dir),
        };
        let levels = library::index(&dump_dir, &settings.private(&home), &settings.nickname);
        let (tx, rx) = mpsc::channel();
        let roblox_pids = find_roblox_pids();
        let (cover_tx, jobs) = mpsc::channel::<cover_job::Request>();
        let updates = tx.clone();
        std::thread::spawn(move || {
            for job in jobs {
                if updates.send(BgEvent::Cover(job.prepare())).is_err() { break; }
            }
        });
        Self {
            cover_tx, pending_covers: 0, ready_covers: Vec::new(),
            dump_dir,
            gpu: None,
            levels,
            desktop: Default::default(),
            choosing: false,
            home, settings, draft: None, settings_error: String::new(),
            query: String::new(), info: None, deleting: None,
            last_scan: Instant::now(), last_notices: Vec::new(), selected: None,
            baseline,
            roblox_pids,
            last_pid_check: Instant::now(),
            fmt: OutputFormat::Bundle,
            scanning: false,
            edit_modal: None,
            logs: Vec::new(),
            tx,
            rx,
        }
    }

    fn push_log(&mut self, msg: impl Into<String>) {
        self.logs.push(msg.into());
        if self.logs.len() > 200 {
            self.logs.drain(0..self.logs.len() - 200);
        }
    }

    fn refresh_levels(&mut self) {
        self.levels = library::index(
            &self.dump_dir,
            &self.settings.private(&self.home),
            &self.settings.nickname,
        );
        self.selected = self
            .selected
            .take()
            .filter(|key| self.levels.iter().any(|m| m.key == *key));
    }

    fn start_scan(&mut self, automatic: bool) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        let tx = self.tx.clone();
        let dir = self.dump_dir.clone();
        let settings = self.settings.clone();
        let mut baseline = self.baseline.clone();
        baseline.private_dir = settings.private(&self.home);
        baseline.nickname.clone_from(&settings.nickname);
        let fmt = self.fmt;
        std::thread::spawn(move || {
            let started = Instant::now();
            let pids = find_roblox_pids();
            let mut messages = Vec::new();
            if pids.is_empty() {
                messages.push(
                    tr!(
                        "RobloxPlayerBeta.exe not found.",
                        "RobloxPlayerBeta.exe не найден."
                    )
                    .into(),
                );
            }
            let mut any = Vec::new();
            let mut audio = Vec::new();
            for pid in pids {
                let music = settings.music.then_some(dir.as_path());
                match scan_process_once(
                    pid,
                    &mut baseline,
                    &dir,
                    fmt,
                    music,
                    settings.thumbnails,
                    false,
                ) {
                    Ok((items, tracks)) => {
                        if !automatic && items.is_empty() {
                            if let Some(level) = baseline.already_saved.take() {
                                let _ = tx.send(BgEvent::AlreadySaved(level));
                            }
                        }
                        messages.extend(baseline.notices.iter().cloned());
                        any.extend(items);
                        audio.extend(tracks);
                    }
                    Err(e) => messages.push(format!("PID {pid}: {e}")),
                }
            }
            if !automatic && any.is_empty() && audio.is_empty() && messages.is_empty() {
                messages.push(
                    tr!(
                        "No active level to save.",
                        "Нет активного уровня для сохранения."
                    )
                    .into(),
                );
            }
            if !any.is_empty() {
                messages.push(tr_fmt!("Saved in {:.2} s", "Сохранено за {:.2} с", started.elapsed().as_secs_f64()));
            }
            let _ = tx.send(BgEvent::Notices(messages, automatic));
            let _ = tx.send(BgEvent::Captured(any, audio, baseline));
            let _ = tx.send(BgEvent::ScanFinished);
        });
    }

    fn poll_events(&mut self) {
        if !self.scanning && self.edit_modal.is_none() && self.deleting.is_none()
            && let Some(update) = self.ready_covers.pop() {
            match update.commit() {
                Ok(Some(note)) => { self.push_log(note); self.refresh_levels(); }
                Ok(None) => {}
                Err(e) => self.push_log(format!("[!] {e}")),
            }
        }
        if self.last_pid_check.elapsed() >= Duration::from_millis(1500) {
            self.roblox_pids = find_roblox_pids();
            self.last_pid_check = Instant::now();
        }
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                BgEvent::Folder(private, result) => {
                    self.choosing = false;
                    if let Some(draft) = &mut self.draft {
                        match result {
                            Ok(Some(p)) => {
                                let field = if private {
                                    &mut draft.private
                                } else {
                                    &mut draft.root
                                };
                                *field = p.display().to_string();
                            }
                            Ok(None) => {}
                            Err(e) => self.settings_error = e,
                        }
                    }
                }
                BgEvent::SongFinished(message) => {
                    self.scanning = false;
                    self.refresh_levels();
                    self.push_log(message);
                }
                BgEvent::ScanFinished => {
                    self.baseline.progress.store(0,std::sync::atomic::Ordering::Relaxed);
                    self.scanning = false;
                    self.last_scan = Instant::now();
                }
                BgEvent::AlreadySaved(level) => {
                    self.notify_level(tr!("Level already saved", "Уровень уже сохранён"), &level);
                }
                BgEvent::Notices(messages, automatic) => {
                    if !automatic || messages != self.last_notices {
                        for msg in &messages {
                            self.push_log(format!("[*] {msg}"));
                        }
                        self.last_notices = messages;
                    }
                }
                BgEvent::Cover(result) => {
                    self.pending_covers = self.pending_covers.saturating_sub(1);
                    match result {
                        Ok(Some(update)) => self.ready_covers.push(update),
                        Ok(None) => {}
                        Err(e) => self.push_log(format!("[!] {e}")),
                    }
                }
                BgEvent::Captured(items, music, mut b) => {
                    for job in b.cover_jobs.drain(..) {
                        if self.cover_tx.send(job).is_ok() { self.pending_covers += 1; }
                    }
                    self.baseline = b;
                    for m in &items {
                        self.notify_level(tr!("Level saved", "Уровень сохранён"), &format!("{} ({})", m.name, m.id));
                        let song_str = if m.song > 0 {
                            if m.has_song {
                                tr_fmt!(
                                    "song {} (embedded .{})",
                                    "song {} (в .bblvl .{})",
                                    m.song,
                                    m.song_ext
                                )
                            } else if !m.song_file.is_empty() {
                                format!("song {} ({})", m.song, m.song_file)
                            } else {
                                tr_fmt!(
                                    "song {} (audio not saved)",
                                    "song {} (аудио не сохранено)",
                                    m.song
                                )
                            }
                        } else {
                            tr!("no song", "без трека").to_owned()
                        };
                        self.push_log(tr_fmt!(
                            "[+] Level {} ({}, {}, [{}], {}): v{}, {} objects ({} B)",
                            "[+] Уровень {} ({}, {}, [{}], {}): v{}, {} объектов ({} B)",
                            m.id,
                            m.name,
                            m.creator,
                            m.difficulty,
                            song_str,
                            m.data_version,
                            m.objects,
                            m.size_bytes
                        ));
                    }
                    for tr in &music {
                        self.push_log(tr_fmt!(
                            "[+] Music: {} (asset {}, {} B)",
                            "[+] Музыка: {} (asset {}, {} B)",
                            tr.file_name,
                            tr.asset_id,
                            tr.size_bytes
                        ));
                    }
                    if !items.is_empty() {
                        self.refresh_levels();
                    }
                }
            }
        }
    }

    fn notify_level(&mut self, title: &str, level: &str) {
        if !self.desktop.notify(title, level) {
            self.push_log(tr!("Windows notification failed", "Не удалось показать уведомление Windows"));
        }
    }

    fn dialogs(&mut self, ctx: &egui::Context) {
        if let Some(mut draft) = self.draft.take() {
            let mut open = true;
            let mut done = false;
            egui::Window::new(tr!("Settings", "Настройки"))
                .id(egui::Id::new("settings"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    if let Some((private, initial)) = draft.draw(ui, &self.home) {
                        self.choosing = true;
                        self.settings_error.clear();
                        let tx = self.tx.clone();
                        // The shell picker runs its own STA message loop outside winit's redraw callback.
                        std::thread::spawn(move || {
                            let result =
                                desktop::choose(&initial, private).map_err(|e| e.to_string());
                            let _ = tx.send(BgEvent::Folder(private, result));
                        });
                    }
                    if !self.settings_error.is_empty() {
                        ui.colored_label(Color32::LIGHT_RED, &self.settings_error);
                    }
                    if self.scanning {
                        ui.label(tr!(
                            "Waiting for scan to finish…",
                            "Ожидание завершения сканирования…"
                        ));
                    }
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(
                                !self.scanning,
                                egui::Button::new(tr!("Apply", "Применить")),
                            )
                            .clicked()
                        {
                            match draft.save(&self.home) {
                                Err(e) => self.settings_error = e.to_string(),
                                Ok(()) => {
                                    if draft.thumbnails && !self.settings.thumbnails { storage_cover::warm_up(); }
                                    self.settings = draft.clone();
                                    self.dump_dir = draft.root(&self.home);
                                    self.baseline.music_hashes =
                                        load_known_music_hashes(&self.dump_dir);
                                    self.last_notices.clear();
                                    self.info = None;
                                    self.deleting = None;
                                    self.edit_modal = None;
                                    self.refresh_levels();
                                    done = true;
                                }
                            }
                        }
                        if ui.button(tr!("Cancel", "Отмена")).clicked() {
                            done = true;
                        }
                    });
                });
            if open && !done {
                self.draft = Some(draft);
            }
        }
        if self.choosing {
            egui::Modal::new(egui::Id::new("folder_picker")).show(ctx, |ui| {
                ui.label(tr!(
                    "Choose a folder in the Windows dialog…",
                    "Выберите папку в окне Windows…"
                ));
            });
        }
        if let Some(key) = self.info.take()
            && let Some(m) = self.levels.iter().find(|m| m.key == key)
        {
            let mut open = true;
            egui::Window::new(tr!("Level info", "Информация об уровне"))
                .open(&mut open)
                .default_width(540.)
                .vscroll(true)
                .max_height(ctx.screen_rect().height() * 0.76)
                .show(ctx, |ui| m.info(ui));
            if open {
                self.info = Some(key);
            }
        }
        if let Some(key) = self.deleting.take()
            && let Some(m) = self.levels.iter().find(|m| m.key == key)
        {
            let files = m.files();
            let mut delete = false;
            let mut cancel = false;
            egui::Modal::new(egui::Id::new("delete")).show(ctx, |ui| {
                ui.set_max_width(490.);
                ui.heading(tr!("Move to Recycle Bin?", "Переместить в корзину?"));
                for file in &files {
                    ui.label(file.display().to_string());
                }
                ui.horizontal(|ui| {
                    cancel = ui.button(tr!("Cancel", "Отмена")).clicked();
                    delete = ui
                        .add_enabled(
                            !self.scanning && !self.settings.auto && !files.is_empty(),
                            egui::Button::new(tr!("Delete", "Удалить"))
                                .fill(Color32::from_rgb(157, 40, 52)),
                        )
                        .clicked();
                });
            });
            if delete {
                match desktop::recycle(self.desktop.owner, &files) {
                    Ok(()) => self.push_log(tr!("Level deleted.", "Уровень удалён.")),
                    Err(e) => self.push_log(e),
                }
                self.refresh_levels();
            } else if !cancel && !ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.deleting = Some(key);
            }
        }
    }

    fn ui(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Beat Bounce Level Dumper").size(19.0).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(tr!("Settings", "Настройки")).clicked() {
                        self.settings_error.clear();
                        self.draft = Some(self.settings.clone());
                    }
                    if self.settings.auto { ui.label(tr!("Auto capture on", "Автосохранение вкл.")); }
                    if let Some(&pid) = self.roblox_pids.first() {
                        ui.colored_label(
                            Color32::from_rgb(80, 220, 120),
                            format!("RobloxPlayerBeta.exe: PID {pid}"),
                        );
                    } else {
                        ui.colored_label(
                            Color32::from_rgb(235, 110, 110),
                            tr!("RobloxPlayerBeta.exe: not found", "RobloxPlayerBeta.exe: не найден"),
                        );
                    }
                });
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        !self.scanning && !self.settings.auto,
                        egui::Button::new(if self.scanning {
                            match self.baseline.progress.load(std::sync::atomic::Ordering::Relaxed) {
                                2 => tr!("Level details…","Данные уровня…"),
                                3 => tr!("Audio and cover…","Музыка и обложка…"),
                                4 => tr!("Writing…","Запись…"),
                                _ => tr!("Scanning…","Сканирование…"),
                            }
                        } else {
                            tr!("Save active level", "Сохранить активный уровень")
                        })
                        .fill(Color32::from_rgb(78, 69, 228))
                        .min_size(vec2(145.0, 28.0)),
                    )
                    .clicked()
                {
                    self.start_scan(false);
                }
                if ui.button(tr!("Open saves folder", "Открыть папку сохранений")).clicked() {
                    let _ = std::fs::create_dir_all(&self.dump_dir);
                    let _ = std::process::Command::new("explorer")
                        .arg(&self.dump_dir)
                        .spawn();
                }
                ui.separator();
                ui.label(tr!("Format:", "Формат:"));
                egui::ComboBox::from_id_salt("fmt_combo")
                    .selected_text(match self.fmt {
                        OutputFormat::Bundle => "bblvl",
                        OutputFormat::B64 => "b64",
                        OutputFormat::Bin => "bin",
                        OutputFormat::Both => tr!("both", "оба"),
                        OutputFormat::All => tr!("all", "все"),
                    })
                    .width(68.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.fmt, OutputFormat::Bundle, tr!("bblvl (bundle)", "bblvl (единый)"));
                        ui.selectable_value(&mut self.fmt, OutputFormat::B64, "b64");
                        ui.selectable_value(&mut self.fmt, OutputFormat::Bin, "bin");
                        ui.selectable_value(&mut self.fmt, OutputFormat::Both, tr!("both", "оба"));
                        ui.selectable_value(&mut self.fmt, OutputFormat::All, tr!("all", "все"));
                    });
            });
            ui.add_space(4.0);
        });

        egui::TopBottomPanel::bottom("log_panel")
            .min_height(110.0)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui|{
                    ui.strong(tr!("Log", "Лог"));
                    if self.pending_covers > 0 {
                        ui.spinner();
                        ui.label(tr!("Looking for original covers in the background…", "Поиск оригинальных обложек в фоне…"));
                    }
                });
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .max_height(95.0)
                    .show(ui, |ui| {
                        if self.logs.is_empty() {
                            ui.label(tr!("Open a level in Beat Bounce (Roblox), then click Save active level or turn on Auto capture.",
                                "Открой уровень в Beat Bounce (Roblox) и нажми «Сохранить активный уровень» или включи авто-отлов."));
                        }
                        for line in &self.logs {
                            ui.label(
                                RichText::new(line)
                                    .monospace()
                                    .size(11.5)
                                    .color(Color32::from_rgb(190, 195, 205)),
                            );
                        }
                    });
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui|{
                ui.add(egui::TextEdit::singleline(&mut self.query)
                    .hint_text(tr!("Search by level, ID, creator or track", "Поиск по уровню, ID, автору или треку"))
                    .desired_width(340.));
                if !self.query.is_empty() && ui.button(tr!("Clear","Очистить")).clicked(){self.query.clear();}
                if ui.button(tr!("Refresh", "Обновить")).clicked() { self.refresh_levels(); }
            });
            let query = self.query.to_lowercase();
            let count = self.levels.iter().filter(|m|m.matches(&query)).count();
            ui.horizontal_wrapped(|ui| {
                ui.strong(tr_fmt!("Saved levels ({count}/{})", "Сохранённые уровни ({count}/{})", self.levels.len()));
                if let Some(key) = self.selected.clone()
                    && let Some(entry) = self.levels.iter().find(|m| m.key == key && m.matches(&query))
                {
                    let dir = entry.dir.clone();
                    let meta = &entry.meta;
                    let stem = meta.file_stem.clone();
                    if ui.button(tr!("Info", "Информация")).clicked() { self.info = Some(key.clone()); }
                    if ui.add_enabled(!self.scanning && !self.settings.auto, egui::Button::new(tr!("Delete","Удалить")))
                        .on_disabled_hover_text(tr!("Stop auto capture and wait for saving to finish.", "Отключите автосохранение и дождитесь завершения записи.")).clicked() {
                        self.deleting = Some(key);
                    }
                    if ui.add_enabled(!self.scanning, egui::Button::new(tr!("Edit level", "Изменить"))).clicked() {
                        self.edit_modal = Some(EditModal {
                            dir: dir.clone(),
                            old_stem: meta.file_stem.clone(),
                            id: meta.id.clone(),
                            name: meta.name.clone(),
                            creator: meta.creator.clone(),
                            difficulty: meta.difficulty.clone(),
                            song: meta.song.to_string(),
                        });
                    }
                    let bundle_path = dir.join(format!("{stem}.bblvl"));
                    if bundle_path.is_file() {
                        if !meta.has_song && meta.song > 0 && ui
                            .add_enabled(!self.scanning && !self.settings.auto, egui::Button::new(tr!("Download song", "Скачать трек")))
                            .on_hover_text(tr!("Find the song by ID and embed it in the .bblvl file. Stop auto capture first.", "Запросить трек по Song ID у Roblox и встроить в .bblvl. Остановите авто-отлов перед загрузкой."))
                            .clicked()
                        {
                            let path = bundle_path.clone();
                            let tx = self.tx.clone();
                            self.scanning = true;
                            self.push_log(format!("[*] Roblox Audio {}", meta.song));
                            std::thread::spawn(move || {
                                let message = song_fetch::attach(&path)
                                    .unwrap_or_else(|e| format!("[!] {e}"));
                                let _ = tx.send(BgEvent::SongFinished(message));
                            });
                        }
                        if ui.button(tr!("Unpack level", "Распаковать уровень")).clicked() {
                            match unpack_bundle_to_dirs(&bundle_path, &dir) {
                                Ok(folder) => {
                                    self.push_log(tr_fmt!("[+] Unpacked into {}", "[+] Распаковано в {}", folder.display()));
                                    if let Err(e) = std::process::Command::new("explorer.exe").arg(folder).spawn() {
                                        self.push_log(format!("[!] Explorer: {e}"));
                                    }
                                }
                                Err(e) => self.push_log(tr_fmt!("[!] Unpack failed: {e}", "[!] Ошибка распаковки: {e}")),
                            }
                        }
                    } else if ui.button(tr!("Pack .bblvl", "Собрать .bblvl")).clicked() {
                        match pack_legacy_stem_to_bundle(&dir, &stem, &dir) {
                            Ok((out_path, has_song)) => {
                                self.push_log(tr_fmt!(
                                    "[+] Packed {} (music: {})", "[+] Собран {} (музыка: {})",
                                    out_path.display(),
                                    if has_song { tr!("yes", "да") } else { tr!("no", "нет") }
                                ));
                                self.refresh_levels();
                            }
                            Err(e) => self.push_log(tr_fmt!("[!] Could not pack .bblvl: {e}", "[!] Ошибка сборки .bblvl: {e}")),
                        }
                    }
                }
            });
            ui.separator();

            egui::ScrollArea::both().show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                let mut row = |cells: [&str; 10], selected: bool, header: bool| {
                    let widths = [87., 163., 119., 107., 104., 77., 138., 72., 60., 86.];
                    let width = ui.available_width().max(widths.iter().sum());
                    let (rect, response) = ui.allocate_exact_size(vec2(width, 25.), egui::Sense::click());
                    if selected || response.hovered() || header {
                        let color = if selected { ui.visuals().selection.bg_fill }
                            else { ui.visuals().widgets.hovered.bg_fill };
                        ui.painter().rect_filled(rect, 3., color);
                    }
                    let mut x = rect.left();
                    for (text, w) in cells.into_iter().zip(widths) {
                        let cell = egui::Rect::from_min_size(egui::pos2(x, rect.top()), vec2(w, rect.height()));
                        let painted = ui.painter().with_clip_rect(cell.shrink2(vec2(3., 0.))).text(cell.left_center() + vec2(4.,0.),
                            egui::Align2::LEFT_CENTER, text, egui::FontId::proportional(13.),
                            if selected || header { Color32::WHITE } else { ui.visuals().text_color() });
                        if painted.right() > cell.right() - 3. && ui.rect_contains_pointer(cell) {
                            response.clone().on_hover_text(text);
                        }
                        x += w;
                    }
                    response.clicked()
                };
                row(["Level ID", tr!("Name","Название"), tr!("Creator","Автор"), tr!("Difficulty","Сложность"),
                    tr!("Rating","Рейтинг"), tr!("Verified","Проверен"), "Song ID", tr!("Objects","Объекты"),
                    tr!("Version","Версия"), tr!("Size","Размер")], false, true);
                for meta in self.levels.iter().filter(|m|m.matches(&query)) {
                    let selected = self.selected.as_ref() == Some(&meta.key);
                    let song_label = if meta.song > 0 {
                        if meta.has_song {
                            format!("{} [+]", meta.song)
                        } else if !meta.song_file.is_empty()
                            && meta.dir.join(&meta.song_file).is_file()
                        {
                            format!("{} [file]", meta.song)
                        } else {
                            meta.song.to_string()
                        }
                    } else {
                        "-".to_owned()
                    };
                    let rating = match meta.rating.as_str() {
                        "rated" | "rate" => "Rate",
                        "featured" => "Featured",
                        "epic" => "Epic",
                        "legendary" => "Legendary",
                        "mythic" => "Mythic",
                        other => other,
                    };
                    let tier = match meta.stars {
                        Some(n) => format!("{rating} {n}★"),
                        None => rating.to_owned(),
                    };
                    if row([&meta.id, &meta.name, &meta.creator, &meta.difficulty, &tier,
                        if meta.verified { tr!("Yes","Да") } else { "-" }, &song_label,
                        &meta.objects.to_string(), &format!("v{}", meta.data_version),
                        &format!("{:.3} MB", meta.size_bytes as f64 / 1_000_000.)], selected, false) {
                        self.selected = Some(meta.key.clone());
                    }
                }
            });
        });

        self.dialogs(ctx);
        let mut close_modal = false;
        let mut save_modal: Option<(String, String, String, String, String, u64)> = None;
        if let Some(modal) = &mut self.edit_modal {
            egui::Window::new(tr!("Edit level", "Редактировать уровень"))
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    egui::Grid::new("edit_meta_grid")
                        .num_columns(2)
                        .spacing([10.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Level ID:");
                            ui.text_edit_singleline(&mut modal.id);
                            ui.end_row();
                            ui.label(tr!("Name:", "Название:"));
                            ui.text_edit_singleline(&mut modal.name);
                            ui.end_row();
                            ui.label(tr!("Creator:", "Автор:"));
                            ui.text_edit_singleline(&mut modal.creator);
                            ui.end_row();
                            ui.label(tr!("Difficulty:", "Сложность:"));
                            ui.text_edit_singleline(&mut modal.difficulty);
                            ui.end_row();
                            ui.label("Song ID:");
                            ui.text_edit_singleline(&mut modal.song);
                            ui.end_row();
                        });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button(tr!("Save", "Сохранить")).clicked() {
                            let song = modal.song.trim().parse::<u64>().unwrap_or(0);
                            save_modal = Some((
                                modal.old_stem.clone(),
                                modal.id.trim().to_owned(),
                                modal.name.trim().to_owned(),
                                modal.creator.trim().to_owned(),
                                modal.difficulty.trim().to_owned(),
                                song,
                            ));
                            close_modal = true;
                        }
                        if ui.button(tr!("Cancel", "Отмена")).clicked() {
                            close_modal = true;
                        }
                    });
                });
        }
        if let Some((old_stem, id, name, creator, difficulty, song)) = save_modal {
            let dir = self.edit_modal.as_ref().unwrap().dir.clone();
            let new_stem = make_file_stem(&id, &name);
            if new_stem != old_stem && ["bblvl","bin","b64","meta.json"].iter().any(|ext|
                dir.join(format!("{new_stem}.{ext}")).exists()) {
                self.push_log(tr!("That file name already exists.", "Файл с таким именем уже существует."));
                return;
            }
            let old_bundle = dir.join(format!("{old_stem}.bblvl"));
            let old_meta = dir.join(format!("{old_stem}.meta.json"));
            let mut updated_any = false;

            if old_bundle.is_file()
                && let Ok(bytes) = std::fs::read(&old_bundle)
                && let Ok(mut b) = decode_bundle(&bytes)
            {
                b.meta.id = id.clone();
                b.meta.name = name.clone();
                b.meta.creator = creator.clone();
                b.meta.difficulty = difficulty.clone();
                if b.meta.song != song { b.meta.song_name.clear(); }
                b.meta.song = song;
                b.meta.file_stem = new_stem.clone();
                let song_ref = b
                    .song
                    .as_ref()
                    .map(|s| (s.ext.as_str(), s.bytes.as_slice()));
                if let Ok(encoded) = encode_bundle(&b.meta, &b.level_raw, song_ref) {
                    let new_bundle = dir.join(format!("{new_stem}.bblvl"));
                    if std::fs::write(&new_bundle, encoded).is_ok() {
                        if old_bundle != new_bundle && old_bundle.is_file() {
                            let _ = std::fs::remove_file(&old_bundle);
                        }
                        updated_any = true;
                    }
                }
            }

            if old_meta.is_file()
                && let Ok(bytes) = std::fs::read(&old_meta)
                && let Ok(mut meta) = serde_json::from_slice::<LevelMeta>(&bytes)
            {
                meta.id = id;
                meta.name = name;
                meta.creator = creator;
                meta.difficulty = difficulty;
                meta.sync_badges();
                if meta.song != song { meta.song_name.clear(); }
                meta.song = song;
                meta.file_stem = new_stem.clone();
                if new_stem != old_stem {
                    for ext in ["b64", "bin", "meta.json"] {
                        let from = dir.join(format!("{old_stem}.{ext}"));
                        let to = dir.join(format!("{new_stem}.{ext}"));
                        if from.is_file() {
                            let _ = std::fs::rename(from, to);
                        }
                    }
                }
                if let Ok(out) = serde_json::to_vec_pretty(&meta) {
                    let _ = std::fs::write(
                        dir.join(format!("{new_stem}.meta.json")),
                        out,
                    );
                    updated_any = true;
                }
            }

            if updated_any {
                if new_stem != old_stem {
                    self.selected = Some(dir.join(new_stem));
                }
                self.refresh_levels();
            }
        }
        if close_modal {
            self.edit_modal = None;
        }
    }
}

impl ApplicationHandler for App {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.gpu.is_none() {
            let attrs = Window::default_attributes()
                .with_title("Beat Bounce Level Dumper")
                .with_inner_size(LogicalSize::new(1040.0, 600.0));
            match event_loop.create_window(attrs) {
                Ok(win) => match GpuState::new(win, &self.home) {
                    Ok(gpu) => {
                        self.desktop.owner = desktop::handle(&gpu.window);
                        self.gpu = Some(gpu);
                    }
                    Err(e) => {
                        eprintln!("GPU init failed: {e}");
                        event_loop.exit();
                    }
                },
                Err(e) => {
                    eprintln!("Window init failed: {e}");
                    event_loop.exit();
                }
            }
        }
    }

    fn window_event(&mut self, event_loop: &ActiveEventLoop, _: WindowId, event: WindowEvent) {
        let Some(gpu) = &mut self.gpu else {
            return;
        };
        let resp = gpu.input.on_window_event(&gpu.window, &event);
        if resp.repaint {
            gpu.window.request_redraw();
        }
        match event {
            WindowEvent::CloseRequested => event_loop.exit(),
            WindowEvent::Resized(size) => gpu.resize(size.width, size.height),
            WindowEvent::RedrawRequested => {
                self.poll_events();
                let Some(mut gpu) = self.gpu.take() else {
                    return;
                };
                let raw_input = gpu.input.take_egui_input(&gpu.window);
                let full_output = gpu.context.run(raw_input, |ctx| self.ui(ctx));
                gpu.input
                    .handle_platform_output(&gpu.window, full_output.platform_output);
                let paint_jobs = gpu
                    .context
                    .tessellate(full_output.shapes, full_output.pixels_per_point);
                let screen_desc = egui_wgpu::ScreenDescriptor {
                    size_in_pixels: [gpu.config.width, gpu.config.height],
                    pixels_per_point: full_output.pixels_per_point,
                };
                for (id, delta) in &full_output.textures_delta.set {
                    gpu.renderer.update_texture(&gpu.device, &gpu.queue, *id, delta);
                }
                let mut encoder = gpu
                    .device
                    .create_command_encoder(&wgpu::CommandEncoderDescriptor { label: None });
                gpu.renderer.update_buffers(
                    &gpu.device,
                    &gpu.queue,
                    &mut encoder,
                    &paint_jobs,
                    &screen_desc,
                );
                if let Ok(frame) = gpu.surface.get_current_texture() {
                    let view = frame
                        .texture
                        .create_view(&wgpu::TextureViewDescriptor::default());
                    {
                        let rpass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                            label: None,
                            color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                                view: &view,
                                resolve_target: None,
                                ops: wgpu::Operations {
                                    load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                                    store: wgpu::StoreOp::Store,
                                },
                            })],
                            depth_stencil_attachment: None,
                            occlusion_query_set: None,
                            timestamp_writes: None,
                        });
                        let mut rpass = rpass.forget_lifetime();
                        gpu.renderer.render(&mut rpass, &paint_jobs, &screen_desc);
                    }
                    gpu.queue.submit(Some(encoder.finish()));
                    frame.present();
                    if let Some((marker, api)) = gpu.startup.take() {
                        let _ = std::fs::write(marker, api);
                        self.push_log(format!("[+] Graphics: {api}"));
                    }
                }
                for id in &full_output.textures_delta.free {
                    gpu.renderer.free_texture(id);
                }
                self.gpu = Some(gpu);
            }
            _ => {}
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        self.poll_events();
        if self.settings.auto && !self.scanning && !self.roblox_pids.is_empty()
            && self.last_scan.elapsed() >= Duration::from_millis(1500)
            && self.draft.is_none() && self.deleting.is_none() && self.edit_modal.is_none() {
            self.start_scan(true);
        }
        if let Some(gpu) = &self.gpu {
            gpu.window.request_redraw();
        }
        event_loop.set_control_flow(ControlFlow::WaitUntil(
            Instant::now() + Duration::from_millis(100),
        ));
    }
}
