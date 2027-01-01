//! Read-only Win32 memory scanner for Beat Bounce levels, Luau metadata, and Roblox cached audio.
//!
//! Verified against live `RobloxPlayerBeta.exe` build `0.750.0.7502041` (Windows x64).
//! Build-dependent Luau and Roblox C++ layout constants are isolated in [`MemoryLayout`] below
//! and dynamically validated against live markers before use.

use crate::bundle::{decode_bundle, encode_bundle, read_bundle_meta};
use crate::level_format::{
    LevelMeta, LevelStats, difficulty_from_index, encode_b64_zstd, make_file_stem,
    parse_and_validate, sha256_hex,
};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const PROCESS_VM_READ: u32 = 0x0010;
const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const MEM_COMMIT: u32 = 0x1000;
const MEM_PRIVATE: u32 = 0x0002_0000;
const PAGE_GUARD: u32 = 0x100;
const READWRITE_PROTECT: u32 = 0x04 | 0x08 | 0x40 | 0x80;

const LEVEL_NEEDLE: &[u8] = b"\x07default";
const MAX_REGION_SIZE: usize = 1024 * 1024 * 1024; // 1 GiB chunked upper bound
const MAX_LUAU_ARENA_BYTES: usize = 512 * 1024 * 1024; // 512 MiB per Luau arena
const READ_CHUNK_SIZE: usize = 16 * 1024 * 1024;
const CHUNK_OVERLAP: usize = 4096;
const MIN_USER_ADDR: usize = 0x1_0000;
const MAX_USER_ADDR: usize = 0x7FFF_FFFF_FFFF;

/// Build-dependent Luau & Roblox C++ struct layout offsets.
/// Object-relative byte offsets, x64. Base layout from 0.750.0.7502041.
/// 0.751.0.7511591: observed type at +0 on both Beat Bounce string anchors
/// and eight level buffers. Byte +2 varied with GC state (1, 2, 4 observed).
struct MemoryLayout;

impl MemoryLayout {
    // Luau GCObject type tags
    const LUA_TBOOLEAN: u32 = 1;
    const LUA_TNUMBER: u32 = 3;
    const LUA_TSTRING: u32 = 5;
    const LUA_TTABLE: u32 = 6;
    const LUA_TFUNCTION: u32 = 7;
    const LUA_TBUFFER: u32 = 10;
    const LUA_TUPVAL: u32 = 15;

    const OBJ_TT_OFF: usize = 0;
    const OBJ_GC_FLAGS_OFF: usize = 2;

    // TString: +4 atom (i16, -1 for non-atoms), +20 len (u32), +24 data[]
    const TSTRING_HDR_SIZE: usize = 24;
    const TSTRING_LEN_OFF: usize = 20;

    // Buffer: +4 len (u32), +8 data[]
    const BUFFER_HDR_SIZE: usize = 8;

    // 0.751.0.7511591: +32 nodes resolved active state and level metadata,
    // +40 pointed to an array starting with "na" (size 12 at +8).
    const TABLE_SIZE: usize = 48;
    const TABLE_LSIZENODE_OFF: usize = 4;
    const TABLE_SIZEARRAY_OFF: usize = 8;
    const TABLE_NODE_OFF: usize = 32;
    const TABLE_ARRAY_OFF: usize = 40;

    // LuaNode (32 bytes): [0..16] TValue val (tt at +12), [16..32] TKey key (tt in low 4 bits of +28)
    const NODE_SIZE: usize = 32;
    const TVALUE_SIZE: usize = 16;

    // UpVal: +16 closed TValue (val at +16..+24, tt at +28..+32)
    const UPVAL_CLOSED_VAL_OFF: usize = 16;
    const UPVAL_CLOSED_TT_OFF: usize = 28;

    // version-dad5a61e875c45b3: +6 counts 7 and 13 captured values at +32 (Psychosis).
    const CLOSURE_NUPVALS_OFF: usize = 6;
    const CLOSURE_UPREFS_OFF: usize = 32;

    // Roblox SoundAsset & SoundCache MSVC std::string (32 bytes) pairing offsets:
    // - RobloxSoundAsset: +0x08 self_ptr == obj_base, +0x18 file_path, +0x40 asset_id
    // - SoundCache bucket (0x48 bytes): +0x00 asset_id, +0x20 file_path
    const MSVC_STR_SIZE: usize = 32;
    const SOUND_ASSET_FILE_OFF: usize = 0x18;
    const SOUND_ASSET_SELF_DELTA: usize = 0x10; // file_path (+0x18) - self_ptr (+0x08) = 0x10
    const SOUND_ASSET_ID_DELTA: usize = 0x28; // asset_id (+0x40) - file_path (+0x18) = 0x28 (40)
}

#[repr(C)]
struct MemoryBasicInformation {
    base_address: usize,
    allocation_base: usize,
    allocation_protect: u32,
    partition_id: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    mtype: u32,
}

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
    fn Process32FirstW(snapshot: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snapshot: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn VirtualQueryEx(
        process: *mut c_void,
        address: *const c_void,
        buffer: *mut MemoryBasicInformation,
        length: usize,
    ) -> usize;
    fn ReadProcessMemory(
        process: *mut c_void,
        base_address: *const c_void,
        buffer: *mut c_void,
        size: usize,
        bytes_read: *mut usize,
    ) -> i32;
    fn GetLastError() -> u32;
}

struct ProcessHandle(*mut c_void);

impl ProcessHandle {
    fn open(pid: u32) -> Result<Self, String> {
        let h = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
        if h.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format!("OpenProcess failed for PID {pid} (err={err})"));
        }
        Ok(Self(h))
    }

    fn read_exact(&self, addr: usize, buf: &mut [u8]) -> bool {
        if addr < MIN_USER_ADDR || addr > MAX_USER_ADDR || buf.is_empty() {
            return false;
        }
        let mut nread = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                self.0,
                addr as *const c_void,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                &mut nread,
            )
        };
        ok != 0 && nread == buf.len()
    }

    fn read_partial(&self, addr: usize, buf: &mut [u8]) -> usize {
        if addr < MIN_USER_ADDR || addr > MAX_USER_ADDR || buf.is_empty() {
            return 0;
        }
        let mut nread = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                self.0,
                addr as *const c_void,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                &mut nread,
            )
        };
        if ok != 0 { nread } else { 0 }
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Bundle,
    B64,
    Bin,
    Both,
    All,
}

impl OutputFormat {
    pub fn writes_bundle(self) -> bool {
        matches!(self, Self::Bundle | Self::All)
    }

    pub fn writes_b64(self) -> bool {
        matches!(self, Self::B64 | Self::Both | Self::All)
    }

    pub fn writes_bin(self) -> bool {
        matches!(self, Self::Bin | Self::Both | Self::All)
    }

    pub fn writes_sidecar_meta(self) -> bool {
        !matches!(self, Self::Bundle)
    }

    pub fn writes_standalone_music(self) -> bool {
        !matches!(self, Self::Bundle)
    }
}

#[derive(Clone, Debug)]
pub struct CapturedMusic {
    pub asset_id: u64,
    pub file_name: String,
    pub size_bytes: usize,
}

pub fn detect_audio_ext(data: &[u8]) -> Option<&'static str> {
    if data.len() < 16 {
        return None;
    }
    if data.starts_with(b"OggS") && data.len() >= 27 {
        return Some("ogg");
    }
    if data.starts_with(b"ID3") && data[3] <= 4 && data[4] == 0 {
        return Some("mp3");
    }
    if data.starts_with(b"RIFF") && &data[8..12] == b"WAVE" {
        return Some("wav");
    }
    if data.starts_with(b"fLaC") {
        return Some("flac");
    }
    if data[0] == 0xFF
        && (data[1] & 0xE0) == 0xE0
        && (data[1] & 0x18) != 0x08
        && (data[1] & 0x06) != 0x00
    {
        return Some("mp3");
    }
    None
}

pub fn load_known_music_hashes(music_dir: &Path) -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(entries) = std::fs::read_dir(music_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let ext = path.extension().and_then(|s| s.to_str());
            if matches!(ext, Some("ogg" | "mp3" | "wav" | "flac"))
                && let Ok(raw) = std::fs::read(&path)
            {
                set.insert(sha256_hex(&raw));
            }
        }
    }
    set
}

pub fn walk_ogg_stream(data: &[u8]) -> Option<usize> {
    let mut off = 0usize;
    while off + 27 <= data.len() {
        if &data[off..off + 4] != b"OggS" {
            return None;
        }
        let hdr_type = data[off + 5];
        let seg_count = usize::from(data[off + 26]);
        if off + 27 + seg_count > data.len() {
            return None;
        }
        let body_len: usize = data[off + 27..off + 27 + seg_count]
            .iter()
            .map(|&b| usize::from(b))
            .sum();
        let page_len = 27 + seg_count + body_len;
        if off + page_len > data.len() {
            return None;
        }
        off += page_len;
        if hdr_type & 0x04 != 0 {
            return Some(off);
        }
    }
    None
}

pub fn find_roblox_pids() -> Vec<u32> {
    let mut pids = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap as isize == -1 {
        return pids;
    }
    let mut entry = ProcessEntry32W {
        dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
        cnt_usage: 0,
        th32_process_id: 0,
        th32_default_heap_id: 0,
        th32_module_id: 0,
        cnt_threads: 0,
        th32_parent_process_id: 0,
        pc_pri_class_base: 0,
        dw_flags: 0,
        sz_exe_file: [0; 260],
    };
    unsafe {
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .sz_exe_file
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.sz_exe_file.len());
                let name = String::from_utf16_lossy(&entry.sz_exe_file[..len]);
                if name.eq_ignore_ascii_case("RobloxPlayerBeta.exe") {
                    pids.push(entry.th32_process_id);
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    pids
}

#[derive(Default, Clone)]
pub struct MemoryBaseline {
    pub progress: std::sync::Arc<std::sync::atomic::AtomicU8>,
    pub defer_covers: bool,
    pub cover_jobs: Vec<crate::cover_job::Request>,
    pub private_dir: PathBuf,
    pub nickname: String,
    pub title_failures: HashMap<u64, std::time::Instant>,
    pub download_failures: HashMap<u64, std::time::Instant>,
    pub notices: Vec<String>,
    pub already_saved: Option<String>,
    pub level_hashes: HashSet<String>,
    pub excluded: HashSet<String>,
    pub music_hashes: HashSet<String>,
}

pub fn excluded_hashes(include_official: bool) -> HashSet<String> {
    if include_official { return HashSet::new(); }
    crate::level_format::OFFICIAL_HASHES.into_iter().map(String::from).collect()
}

impl MemoryBaseline {
    fn refresh_files(&mut self, dir: &Path) {
        self.level_hashes = crate::level_format::load_known_hashes(dir, true);
        self.level_hashes.extend(self.excluded.iter().cloned());
    }
}

// None of these fixed markers overlaps itself. Reuse memchr's vectorized
// searchers across regions and snapshots, including regions under one page.
static LEVEL_SEARCH: std::sync::LazyLock<memchr::memmem::Finder<'static>> =
    std::sync::LazyLock::new(|| memchr::memmem::Finder::new(LEVEL_NEEDLE));

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// Parse numeric Roblox asset ID from `rbxassetid://<digits>` or `...asset?id=<digits>...`.
pub fn parse_roblox_asset_id(s: &str) -> Option<u64> {
    let digits_start = if let Some(rest) = s.strip_prefix("rbxassetid://") {
        rest
    } else if let Some((_, rest)) = s.split_once("asset?id=") {
        rest
    } else {
        return None;
    };
    let digits: String = digits_start
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok().filter(|&v| v > 0)
}

fn read_msvc_string(proc: &ProcessHandle, s: &[u8]) -> Option<String> {
    if s.len() < MemoryLayout::MSVC_STR_SIZE {
        return None;
    }
    let len = read_u64_le(s, 16) as usize;
    let cap = read_u64_le(s, 24) as usize;
    if len == 0 || len > 512 || cap < len || cap > 4096 {
        return None;
    }
    if cap <= 15 {
        std::str::from_utf8(&s[..len]).ok().map(|v| v.to_owned())
    } else {
        let ptr = read_u64_le(s, 0) as usize;
        if ptr < MIN_USER_ADDR || ptr > MAX_USER_ADDR {
            return None;
        }
        let mut buf = vec![0u8; len];
        if !proc.read_exact(ptr, &mut buf) {
            return None;
        }
        std::str::from_utf8(&buf).ok().map(|v| v.to_owned())
    }
}

fn is_valid_sound_cache_path(p: &str) -> bool {
    (p.contains("\\sounds\\RBX") || p.contains("/sounds/RBX"))
        && p.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

/// Scan a memory chunk for verified Roblox `asset_id -> cached sound file` entries.
///
/// Two verified structures are checked without cross-bucket false positives:
/// 1. `RobloxSoundAsset`: `self_ptr` at `-0x10` equals `obj_base` (`va - 0x18`), `file_path` at `0`, `asset_id` at `+0x28`.
/// 2. `SoundCache` hash bucket: `asset_id` at `-0x20`, `file_path` at `0` (mutually exclusive with #1).
fn scan_chunk_for_sound_mappings(
    proc: &ProcessHandle,
    chunk_base: usize,
    chunk: &[u8],
    sound_map: &mut HashMap<u64, PathBuf>,
    verified_obj_ids: &mut HashSet<u64>,
) {
    if chunk.len() < 96 {
        return;
    }
    let mut i = MemoryLayout::MSVC_STR_SIZE;
    let end = chunk.len() - MemoryLayout::MSVC_STR_SIZE;
    while i <= end {
        let len = read_u64_le(chunk, i + 16);
        let cap = read_u64_le(chunk, i + 24);
        if (40..=260).contains(&len) && cap >= len && cap <= 512 && (cap & 0xF) == 0xF {
            let ptr = read_u64_le(chunk, i) as usize;
            if (MIN_USER_ADDR..=MAX_USER_ADDR).contains(&ptr) {
                // Pattern 1 (strongest): RobloxSoundAsset verified via 64-bit self-pointer invariant
                let is_sound_asset_obj = i >= MemoryLayout::SOUND_ASSET_FILE_OFF
                    && i + MemoryLayout::SOUND_ASSET_ID_DELTA + MemoryLayout::MSVC_STR_SIZE
                        <= chunk.len()
                    && {
                        let expected_obj_va =
                            (chunk_base + i) - MemoryLayout::SOUND_ASSET_FILE_OFF;
                        let self_ptr =
                            read_u64_le(chunk, i - MemoryLayout::SOUND_ASSET_SELF_DELTA) as usize;
                        if self_ptr != expected_obj_va {
                            false
                        } else {
                            let nlen =
                                read_u64_le(chunk, i + MemoryLayout::SOUND_ASSET_ID_DELTA + 16);
                            let ncap =
                                read_u64_le(chunk, i + MemoryLayout::SOUND_ASSET_ID_DELTA + 24);
                            (15..=120).contains(&nlen)
                                && ncap >= nlen
                                && ncap <= 256
                                && (ncap & 0xF) == 0xF
                        }
                    };

                // Pattern 2: SoundCache hash map bucket [asset_id (-32), file_path (0)]
                let is_cache_bucket = !is_sound_asset_obj && {
                    let plen = read_u64_le(chunk, i - 16);
                    let pcap = read_u64_le(chunk, i - 8);
                    (15..=120).contains(&plen)
                        && pcap >= plen
                        && pcap <= 256
                        && (pcap & 0xF) == 0xF
                };

                if (is_sound_asset_obj || is_cache_bucket)
                    && let Some(path_str) =
                        read_msvc_string(proc, &chunk[i..i + MemoryLayout::MSVC_STR_SIZE])
                    && is_valid_sound_cache_path(&path_str)
                {
                    if is_sound_asset_obj {
                        if let Some(key_str) = read_msvc_string(
                            proc,
                            &chunk[i + MemoryLayout::SOUND_ASSET_ID_DELTA
                                ..i + MemoryLayout::SOUND_ASSET_ID_DELTA
                                    + MemoryLayout::MSVC_STR_SIZE],
                        ) && let Some(aid) = parse_roblox_asset_id(&key_str)
                        {
                            // Verified RobloxSoundAsset takes precedence over any cache bucket entry
                            sound_map.insert(aid, PathBuf::from(&path_str));
                            verified_obj_ids.insert(aid);
                        }
                    } else if let Some(key_str) = read_msvc_string(
                        proc,
                        &chunk[i - MemoryLayout::MSVC_STR_SIZE..i],
                    ) && let Some(aid) = parse_roblox_asset_id(&key_str)
                        && !verified_obj_ids.contains(&aid)
                    {
                        sound_map.insert(aid, PathBuf::from(&path_str));
                    }
                }
            }
        }
        i += 8;
    }
}

fn chunk_has_luau_tstring_anchor(chunk: &[u8]) -> bool {
    static ANCHORS: std::sync::LazyLock<[memchr::memmem::Finder<'static>; 2]> =
        std::sync::LazyLock::new(|| [
            memchr::memmem::Finder::new(b"physicsVersion\0"),
            memchr::memmem::Finder::new(b"nextObject_\0"),
        ]);
    for anchor in ANCHORS.iter() {
        for i in anchor.find_iter(chunk) {
            if i < MemoryLayout::TSTRING_HDR_SIZE || i % 8 != 0 { continue; }
            let hdr = i - MemoryLayout::TSTRING_HDR_SIZE;
            if chunk[hdr + MemoryLayout::OBJ_TT_OFF] == MemoryLayout::LUA_TSTRING as u8
                && read_u32_le(chunk, hdr + MemoryLayout::TSTRING_LEN_OFF) as usize == anchor.needle().len() - 1
            {
                return true;
            }
        }
    }
    false
}

/// Multi-segment snapshot of a Luau GC arena (handles fragmented `MEM_COMMIT` sub-regions
/// sharing an `allocation_base` after Luau GC decommits intermediate pages).
struct LuauArena {
    segments: Vec<(usize, Vec<u8>)>, // sorted by base_address
}

impl LuauArena {
    fn read_from_process(proc: &ProcessHandle, regions: &[(usize, usize)]) -> Self {
        let mut sorted: Vec<(usize, usize)> = regions.to_vec();
        sorted.sort_unstable_by_key(|&(base, _)| base);

        let mut segments = Vec::with_capacity(sorted.len());
        let mut total_bytes = 0usize;
        const SUB_CHUNK: usize = 1024 * 1024;

        for (base, size) in sorted {
            if size < 4096 || total_bytes + size > MAX_LUAU_ARENA_BYTES {
                continue;
            }
            let mut buf = vec![0u8; size];
            let mut got = 0usize;
            let mut off = 0usize;
            while off < size {
                let len = (size - off).min(SUB_CHUNK);
                got += proc.read_partial(base + off, &mut buf[off..off + len]);
                off += len;
            }
            if got >= MemoryLayout::TABLE_SIZE {
                total_bytes += size;
                segments.push((base, buf));
            }
        }
        Self { segments }
    }

    fn slice(&self, addr: usize, len: usize) -> Option<&[u8]> {
        if len == 0 || addr < MIN_USER_ADDR || addr > MAX_USER_ADDR {
            return None;
        }
        let idx = self.segments.partition_point(|(base, _)| *base <= addr);
        if idx == 0 {
            return None;
        }
        let (seg_base, seg_data) = &self.segments[idx - 1];
        let off = addr.checked_sub(*seg_base)?;
        let end = off.checked_add(len)?;
        if end <= seg_data.len() {
            Some(&seg_data[off..end])
        } else {
            None
        }
    }

    fn read_tstring(&self, ptr: u64) -> Option<&str> {
        let p = ptr as usize;
        if (p & 7) != 0 {
            return None;
        }
        let hdr = self.slice(p, MemoryLayout::TSTRING_HDR_SIZE)?;
        if hdr[MemoryLayout::OBJ_TT_OFF] != MemoryLayout::LUA_TSTRING as u8 {
            return None;
        }
        let len = read_u32_le(hdr, MemoryLayout::TSTRING_LEN_OFF) as usize;
        if len > 512 {
            return None;
        }
        let bytes = self.slice(p.checked_add(MemoryLayout::TSTRING_HDR_SIZE)?, len)?;
        std::str::from_utf8(bytes).ok()
    }
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct ResolvedMeta {
    #[serde(default)]
    verified: bool,
    #[serde(default)]
    thumbnail_id: Option<u64>,
    #[serde(default)]
    verifier_id: Option<u64>,
    id: Option<String>,
    name: Option<String>,
    creator_name: Option<String>,
    creator_id: u64,
    difficulty_str: Option<String>,
    difficulty_idx: Option<i64>,
    rating: Option<String>,
    song_id: u64,
    object_count: Option<usize>,
    is_official: bool,
}

#[derive(Clone, Debug)]
struct ActiveLevelLink {
    config_table_addr: usize,
    object_count: usize,
    physics_version: u32,
    song_offset: f64,
    start_mini: Option<bool>,
}

#[derive(Default)]
struct LuauKnowledge {
    arena_scanned: bool,
    difficulty_names: Vec<String>,
    user_cache: HashMap<u64, String>,
    song_name_cache: HashMap<u64, String>,
    meta_by_table: HashMap<usize, ResolvedMeta>,
    official_by_buf: HashMap<usize, usize>, // Buffer* -> table_addr
    active_links: Vec<ActiveLevelLink>,
    open_levels: HashSet<usize>,
    song_by_buffer: HashMap<usize, u64>,
    level_settings: HashMap<usize, (u64, u64, f64, bool)>,
    closure_buf_to_meta: HashMap<usize, usize>, // Buffer* -> table_addr
    live_buf_addrs: HashSet<usize>,             // Buffer* still referenced anywhere in live Luau GC heap
}

impl LuauKnowledge {
    fn link_current_levels<'a>(&mut self, levels: impl Iterator<Item = &'a DiscoveredLevel>) {
        if !self.active_links.is_empty() { return; }
        for level in levels {
            let stats = &level.stats;
            for b in &level.buf_addrs {
                let Some(&cfg) = self.official_by_buf.get(b).or_else(|| self.closure_buf_to_meta.get(b)) else { continue };
                let Some(meta) = self.meta_by_table.get(&cfg) else { continue };
                // Legacy payloads (e.g. RARE v9) carry the song only in linked metadata.
                // Keep checking the embedded ID when present, including an explicit zero.
                let song = match self.song_by_buffer.get(b) {
                    Some(&id) if id == meta.song_id => id,
                    None if meta.song_id != 0 => meta.song_id,
                    _ => continue,
                };
                let mut open = self.open_levels.iter().filter_map(|addr| self.level_settings.get(addr));
                if !open.any(|&(id, physics, offset, mini)| {
                    id == song && physics == u64::from(stats.physics_version)
                        && (offset - stats.song_offset).abs() < 1e-6 && mini == stats.start_mini
                }) {
                    continue;
                }
                if meta.object_count.is_some_and(|n| n != stats.object_count)
                    || self.active_links.iter().any(|a| a.config_table_addr == cfg && a.object_count == stats.object_count)
                { continue; }
                self.active_links.push(ActiveLevelLink {
                    config_table_addr: cfg, object_count: stats.object_count,
                    physics_version: stats.physics_version, song_offset: stats.song_offset,
                    start_mini: Some(stats.start_mini),
                });
            }
        }
    }
    fn resolve_difficulty(&self, meta: &ResolvedMeta) -> String {
        if let Some(ref s) = meta.difficulty_str
            && !s.is_empty()
        {
            return s.clone();
        }
        if let Some(idx) = meta.difficulty_idx {
            if let Ok(u) = usize::try_from(idx)
                && let Some(dyn_name) = self.difficulty_names.get(u)
            {
                return dyn_name.clone();
            }
            return difficulty_from_index(idx).to_owned();
        }
        "na".to_owned()
    }

    fn resolve_creator(&self, meta: &ResolvedMeta) -> String {
        if let Some(ref c) = meta.creator_name
            && !c.is_empty()
        {
            return c.clone();
        }
        if meta.creator_id > 0 {
            if let Some(username) = self.user_cache.get(&meta.creator_id) {
                return username.clone();
            }
            return format!("user_{}", meta.creator_id);
        }
        if meta.is_official {
            return "Official".to_owned();
        }
        "Roblox".to_owned()
    }

    fn resolve_song_name(&self, song_id: u64) -> String {
        if song_id == 0 {
            return String::new();
        }
        self.song_name_cache
            .get(&song_id)
            .filter(|s| !s.eq_ignore_ascii_case("no song"))
            .cloned()
            .unwrap_or_default()
    }

    fn match_level(&self, buf_addrs: &[usize], stats: &LevelStats) -> (Option<&ResolvedMeta>, &'static str) {
        // Priority 1: Direct `data => Buffer*` table (official & inline level tables)
        for &baddr in buf_addrs {
            if let Some(&taddr) = self.official_by_buf.get(&baddr)
                && let Some(meta) = self.meta_by_table.get(&taddr)
            {
                return (Some(meta), "direct");
            }
        }

        // Priority 2: Direct Active Playable Level Table (`config` + `nextObject_` + `physicsVersion` + `songOffset`)
        let mut active_candidates: Vec<&ResolvedMeta> = Vec::new();
        for link in &self.active_links {
            if link.object_count == stats.object_count
                && link.physics_version == stats.physics_version
                && (link.song_offset - stats.song_offset).abs() < 1e-2
                && link.start_mini.is_none_or(|m| m == stats.start_mini)
                && let Some(meta) = self.meta_by_table.get(&link.config_table_addr)
            {
                active_candidates.push(meta);
            }
        }
        if let Some(first) = active_candidates.first()
            && (active_candidates.len() == 1
                || active_candidates
                    .iter()
                    .all(|m| m.id == first.id && m.name == first.name && m.song_id == first.song_id))
        {
            return (Some(first), "active");
        }

        // Priority 3: Direct Luau Closure UpValue link
        for &baddr in buf_addrs {
            if let Some(&taddr) = self.closure_buf_to_meta.get(&baddr)
                && let Some(meta) = self.meta_by_table.get(&taddr)
            {
                return (Some(meta), "closure");
            }
        }

        // Priority 4: Unique `object_count` match among Explore/Public level tables in memory
        if stats.object_count > 0 {
            let matches: Vec<&ResolvedMeta> = self
                .meta_by_table
                .values()
                .filter(|m| !m.is_official && m.object_count == Some(stats.object_count))
                .collect();
            if let Some(first) = matches.first()
                && (matches.len() == 1
                    || matches
                        .iter()
                        .all(|m| m.id == first.id && m.song_id == first.song_id))
            {
                return (Some(first), "object_count");
            }
            if !matches.is_empty() {
                return (None, "ambiguous_object_count");
            }
        }

        (None, if active_candidates.is_empty() { "no_match" } else { "ambiguous_active" })
    }
}

fn f64_to_u64(bits: u64) -> Option<u64> {
    let v = f64::from_bits(bits);
    if v.is_finite() && v >= 0.0 && v <= 9_007_199_254_740_992.0 && v.fract() == 0.0 {
        Some(v as u64)
    } else {
        None
    }
}

fn f64_to_i64(bits: u64) -> Option<i64> {
    let v = f64::from_bits(bits);
    if v.is_finite() && v >= -1_000_000_000.0 && v <= 9_007_199_254_740_992.0 && v.fract() == 0.0 {
        Some(v as i64)
    } else {
        None
    }
}

fn parse_luau_arena(
    arena: &LuauArena,
    target_buf_addrs: &HashSet<usize>,
    knowledge: &mut LuauKnowledge,
) {
    if arena.segments.is_empty() {
        return;
    }
    knowledge.arena_scanned = true;
    // Pass 0: Identify which candidate Buffer* pointers are still referenced in live Luau memory
    // (filters out freed/GC'd ghost level buffers sitting in unzeroed allocator free-list pages).
    if let (Some(&low), Some(&high)) = (target_buf_addrs.iter().min(), target_buf_addrs.iter().max()) {
        for &(_, ref seg_data) in &arena.segments {
            let words = seg_data.len() / 8;
            for w in 0..words {
                let ptr = read_u64_le(seg_data, w * 8) as usize;
                if (low..=high).contains(&ptr) && target_buf_addrs.contains(&ptr) {
                    knowledge.live_buf_addrs.insert(ptr);
                }
            }
        }
    }

    // Pass A: Walk LuaTable headers across all segments of the arena
    for &(seg_base, ref seg_data) in &arena.segments {
        let mut i = 0usize;
        while i + MemoryLayout::TABLE_SIZE <= seg_data.len() {
            if seg_data[i + MemoryLayout::OBJ_TT_OFF] == MemoryLayout::LUA_TTABLE as u8
                && seg_data[i + MemoryLayout::OBJ_GC_FLAGS_OFF] <= 16
            {
                let lsizenode = seg_data[i + MemoryLayout::TABLE_LSIZENODE_OFF] as u32;
                let sizearray =
                    read_u32_le(seg_data, i + MemoryLayout::TABLE_SIZEARRAY_OFF) as usize;
                let node_ptr = read_u64_le(seg_data, i + MemoryLayout::TABLE_NODE_OFF) as usize;
                let arr_ptr = read_u64_le(seg_data, i + MemoryLayout::TABLE_ARRAY_OFF) as usize;

                // 1. Dynamic difficulty array (1-indexed Luau array of difficulty strings)
                if knowledge.difficulty_names.is_empty()
                    && (10..=16).contains(&sizearray)
                    && (arr_ptr & 7) == 0
                    && let Some(arr_bytes) =
                        arena.slice(arr_ptr, sizearray * MemoryLayout::TVALUE_SIZE)
                {
                    let mut arr_strs = Vec::with_capacity(sizearray);
                    for k in 0..sizearray {
                        let ab = k * MemoryLayout::TVALUE_SIZE;
                        let tt = read_u32_le(arr_bytes, ab + 12);
                        if tt == MemoryLayout::LUA_TSTRING {
                            let vv = read_u64_le(arr_bytes, ab);
                            if let Some(s) = arena.read_tstring(vv) {
                                arr_strs.push(s.to_owned());
                            }
                        }
                    }
                    if arr_strs.len() >= 10
                        && arr_strs.first().map(|s| s.as_str()) == Some("na")
                        && arr_strs.iter().any(|s| s == "extreme_demon")
                        && arr_strs.iter().any(|s| s == "easy_demon")
                    {
                        knowledge.difficulty_names = arr_strs;
                    }
                }

                // 2. Hash tables (`lsizenode` in 1..=10 => 2..=1024 nodes)
                if (1..=10).contains(&lsizenode)
                    && (node_ptr & 7) == 0
                    && let Some(nodes_bytes) =
                        arena.slice(node_ptr, (1usize << lsizenode) * MemoryLayout::NODE_SIZE)
                {
                    let n_nodes = 1usize << lsizenode;
                    let mut fields: HashMap<&str, (u32, u64)> = HashMap::new();
                    let mut numeric_str_entries = 0usize;
                    let mut total_str_str = 0usize;
                    let mut valid = true;

                    for k in 0..n_nodes {
                        let nb = k * MemoryLayout::NODE_SIZE;
                        let v_tt = read_u32_le(nodes_bytes, nb + 12);
                        let k_tt = read_u32_le(nodes_bytes, nb + 28) & 0xF;
                        if v_tt > 15 || k_tt > 15 {
                            valid = false;
                            break;
                        }
                        if k_tt == MemoryLayout::LUA_TSTRING && v_tt != 0 {
                            let k_ptr = read_u64_le(nodes_bytes, nb + 16);
                            if let Some(ks) = arena.read_tstring(k_ptr) {
                                let v_val = read_u64_le(nodes_bytes, nb);
                                if v_tt == MemoryLayout::LUA_TSTRING {
                                    total_str_str += 1;
                                    if !ks.is_empty()
                                        && ks.len() <= 20
                                        && ks.bytes().all(|b| b.is_ascii_digit())
                                    {
                                        numeric_str_entries += 1;
                                    }
                                }
                                fields.insert(ks, (v_tt, v_val));
                            }
                        }
                    }

                    if !valid || fields.is_empty() {
                        i += 8;
                        continue;
                    }

                    let table_addr = seg_base + i;

                    // Playback and editor have different owners in the v11 client.
                    let table = |key: &str| fields.get(key).filter(|x| x.0 == MemoryLayout::LUA_TTABLE).map(|x| x.1 as usize);
                    let number = |key: &str| fields.get(key).filter(|x| x.0 == MemoryLayout::LUA_TNUMBER).map(|x| x.1);
                    if let Some(level) = table("_level")
                        && table("_physics").is_some() && table("_renderer").is_some()
                    {
                        knowledge.open_levels.insert(level);
                    }
                    if let Some(level) = table("level")
                        && table("_undoStack").is_some() && table("_redoStack").is_some()
                    {
                        knowledge.open_levels.insert(level);
                    }
                    if table("objects").is_some()
                        && let Some(song) = number("songId").and_then(f64_to_u64)
                        && let Some(physics) = number("physicsVersion").and_then(f64_to_u64)
                        && let Some(offset) = number("songOffset").map(f64::from_bits)
                        && let Some(&(MemoryLayout::LUA_TBOOLEAN, mini)) = fields.get("startMini")
                        && offset.is_finite()
                    {
                        knowledge.level_settings.insert(table_addr, (song, physics, offset, mini as u32 != 0));
                    }

                    // 2a. Active playable level state table
                    if fields.contains_key("config")
                        && fields.contains_key("nextObject_")
                        && fields.contains_key("physicsVersion")
                        && let Some(&(MemoryLayout::LUA_TTABLE, cfg_ptr)) = fields.get("config")
                        && let Some(&(MemoryLayout::LUA_TNUMBER, next_bits)) =
                            fields.get("nextObject_")
                        && let Some(&(MemoryLayout::LUA_TNUMBER, phys_bits)) =
                            fields.get("physicsVersion")
                        && let Some(next_obj) = f64_to_u64(next_bits)
                        && next_obj > 1
                        && let Some(phys_ver) = f64_to_u64(phys_bits)
                    {
                        let song_offset = fields
                            .get("songOffset")
                            .filter(|x| x.0 == MemoryLayout::LUA_TNUMBER)
                            .map(|x| f64::from_bits(x.1))
                            .filter(|v| v.is_finite())
                            .unwrap_or(0.0);
                        let start_mini = fields
                            .get("startMini")
                            .filter(|x| x.0 == MemoryLayout::LUA_TBOOLEAN)
                            .map(|x| (x.1 & 0xFFFF_FFFF) != 0);
                        knowledge.active_links.push(ActiveLevelLink {
                            config_table_addr: cfg_ptr as usize,
                            object_count: (next_obj - 1) as usize,
                            physics_version: phys_ver as u32,
                            song_offset,
                            start_mini,
                        });
                    }

                    // 2b. Numeric-string -> string cache tables (userId -> username OR songId -> songName)
                    if numeric_str_entries >= 2 && numeric_str_entries * 2 >= total_str_str {
                        let pairs: Vec<(u64, &str)> = fields
                            .iter()
                            .filter_map(|(&k, &(vt, vv))| {
                                if vt == MemoryLayout::LUA_TSTRING {
                                    let num = k.parse::<u64>().ok()?;
                                    let val = arena.read_tstring(vv)?;
                                    Some((num, val))
                                } else {
                                    None
                                }
                            })
                            .collect();
                        let is_song_cache = pairs
                            .iter()
                            .any(|(_, v)| v.eq_ignore_ascii_case("no song"));
                        if is_song_cache {
                            for (sid, sname) in pairs {
                                if !sname.is_empty() && !sname.eq_ignore_ascii_case("no song") {
                                    knowledge
                                        .song_name_cache
                                        .entry(sid)
                                        .or_insert_with(|| sname.to_owned());
                                }
                            }
                        } else {
                            let looks_like_users = pairs.iter().all(|(_, v)| {
                                !v.is_empty()
                                    && v.len() <= 32
                                    && v.bytes()
                                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                            });
                            if looks_like_users {
                                for (uid, uname) in pairs {
                                    knowledge
                                        .user_cache
                                        .entry(uid)
                                        .or_insert_with(|| uname.to_owned());
                                }
                            }
                        }
                    }

                    // 2c. Beat Bounce Level Metadata Tables (Official, Explore/Public, Private/Editor)
                    let has_song = fields.contains_key("song_id") || fields.contains_key("song");
                    let has_name = matches!(
                        fields.get("name"),
                        Some(&(MemoryLayout::LUA_TSTRING, _))
                    );
                    let has_data_buf = matches!(
                        fields.get("data"),
                        Some(&(MemoryLayout::LUA_TBUFFER, _))
                    );

                    if (has_song && has_name) || has_data_buf {
                        let name = fields
                            .get("name")
                            .filter(|x| x.0 == MemoryLayout::LUA_TSTRING)
                            .and_then(|x| arena.read_tstring(x.1))
                            .map(|s| s.to_owned());

                        let has_identity = fields.contains_key("id")
                            || fields.contains_key("published_id")
                            || fields.contains_key("private_id")
                            || has_data_buf;
                        if !has_identity {
                            i += 8;
                            continue;
                        }

                        let song_id = fields
                            .get("song_id")
                            .or_else(|| fields.get("song"))
                            .filter(|x| x.0 == MemoryLayout::LUA_TNUMBER)
                            .and_then(|x| f64_to_u64(x.1))
                            .unwrap_or(0);

                        let id = fields
                            .get("id")
                            .or_else(|| fields.get("published_id"))
                            .and_then(|&(vt, vv)| match vt {
                                MemoryLayout::LUA_TNUMBER => {
                                    f64_to_u64(vv).filter(|&n| n > 0).map(|n| n.to_string())
                                }
                                MemoryLayout::LUA_TSTRING => arena
                                    .read_tstring(vv)
                                    .filter(|s| !s.is_empty())
                                    .map(|s| s.to_owned()),
                                _ => None,
                            })
                            .or_else(|| {
                                fields
                                    .get("private_id")
                                    .filter(|x| x.0 == MemoryLayout::LUA_TNUMBER)
                                    .and_then(|x| f64_to_u64(x.1))
                                    .map(|pid| format!("private_{pid}"))
                            });

                        let (creator_name, creator_id) = match fields.get("creator") {
                            Some(&(MemoryLayout::LUA_TNUMBER, vv)) => {
                                (None, f64_to_u64(vv).unwrap_or(0))
                            }
                            Some(&(MemoryLayout::LUA_TSTRING, vv)) => {
                                (arena.read_tstring(vv).map(|s| s.to_owned()), 0)
                            }
                            _ => match fields.get("credit") {
                                Some(&(MemoryLayout::LUA_TSTRING, vv)) => {
                                    (arena.read_tstring(vv).map(|s| s.to_owned()), 0)
                                }
                                _ => (None, 0),
                            },
                        };

                        let (difficulty_str, difficulty_idx) = match fields.get("difficulty") {
                            Some(&(MemoryLayout::LUA_TSTRING, vv)) => {
                                (arena.read_tstring(vv).map(|s| s.to_owned()), None)
                            }
                            Some(&(MemoryLayout::LUA_TNUMBER, vv)) => (None, f64_to_i64(vv)),
                            _ => (None, None),
                        };

                        let rating = fields
                            .get("rating")
                            .filter(|x| x.0 == MemoryLayout::LUA_TSTRING)
                            .and_then(|x| arena.read_tstring(x.1))
                            .map(|s| s.to_owned());

                        let object_count = fields
                            .get("object_count")
                            .filter(|x| x.0 == MemoryLayout::LUA_TNUMBER)
                            .and_then(|x| f64_to_u64(x.1))
                            .map(|n| n as usize);

                        let data_buf_addr = fields
                            .get("data")
                            .filter(|x| x.0 == MemoryLayout::LUA_TBUFFER)
                            .map(|x| x.1 as usize);

                        let is_official = has_data_buf
                            || (fields.contains_key("song") && !fields.contains_key("song_id"));

                        if let Some(baddr) = data_buf_addr {
                            knowledge.official_by_buf.insert(baddr, table_addr);
                        }

                        // Numeric Luau fields observed on 0.751.0.7511602, level 1963805.
                        let positive_id = |key: &str| fields.get(key)
                            .filter(|v| v.0 == MemoryLayout::LUA_TNUMBER)
                            .and_then(|v| f64_to_u64(v.1)).filter(|n| *n > 0);
                        knowledge.meta_by_table.insert(
                            table_addr,
                            ResolvedMeta {
                                thumbnail_id: positive_id("thumbnail_id"),
                                verified: fields.get("verified").is_some_and(|&(t, v)| t == MemoryLayout::LUA_TBOOLEAN && v as u32 == 1),
                                verifier_id: positive_id("verifier"),
                                id,
                                name,
                                creator_name,
                                creator_id,
                                difficulty_str,
                                difficulty_idx,
                                rating: rating
                                    .or_else(|| is_official.then(|| "official".to_owned())),
                                song_id,
                                object_count,
                                is_official,
                            },
                        );
                    }
                }
            }
            i += 8;
        }
    }

    // Pass B: Direct Closure upvalue linking across all segments
    if !target_buf_addrs.is_empty() && !knowledge.meta_by_table.is_empty() {
        for &(_, ref seg_data) in &arena.segments {
            let mut c = 0usize;
            while c + MemoryLayout::CLOSURE_UPREFS_OFF + MemoryLayout::TVALUE_SIZE * 2
                <= seg_data.len()
            {
                if seg_data[c + MemoryLayout::OBJ_TT_OFF] == MemoryLayout::LUA_TFUNCTION as u8
                    && seg_data[c + MemoryLayout::OBJ_GC_FLAGS_OFF] <= 16
                {
                    let nupvals = seg_data[c + MemoryLayout::CLOSURE_NUPVALS_OFF] as usize;
                    if (2..=32).contains(&nupvals)
                        && c + MemoryLayout::CLOSURE_UPREFS_OFF
                            + nupvals * MemoryLayout::TVALUE_SIZE
                            <= seg_data.len()
                    {
                        let mut found_buf: Option<usize> = None;
                        let mut found_meta_tbl: Option<usize> = None;
                        let mut valid_closure = true;

                        for u in 0..nupvals {
                            let uoff = c
                                + MemoryLayout::CLOSURE_UPREFS_OFF
                                + u * MemoryLayout::TVALUE_SIZE;
                            let tt = read_u32_le(seg_data, uoff + 12);
                            if tt > 15 {
                                valid_closure = false;
                                break;
                            }
                            let val = read_u64_le(seg_data, uoff) as usize;
                            if tt == MemoryLayout::LUA_TTABLE
                                && knowledge.meta_by_table.contains_key(&val)
                            {
                                found_meta_tbl = Some(val);
                            } else if tt == MemoryLayout::LUA_TBUFFER
                                && target_buf_addrs.contains(&val)
                            {
                                found_buf = Some(val);
                            } else if tt == MemoryLayout::LUA_TUPVAL
                                && (val & 7) == 0
                                && let Some(uv_bytes) = arena.slice(val, 32)
                                && uv_bytes[MemoryLayout::OBJ_TT_OFF]
                                    == MemoryLayout::LUA_TUPVAL as u8
                            {
                                let inner_tt =
                                    read_u32_le(uv_bytes, MemoryLayout::UPVAL_CLOSED_TT_OFF);
                                let inner_val =
                                    read_u64_le(uv_bytes, MemoryLayout::UPVAL_CLOSED_VAL_OFF)
                                        as usize;
                                if inner_tt == MemoryLayout::LUA_TBUFFER
                                    && target_buf_addrs.contains(&inner_val)
                                {
                                    found_buf = Some(inner_val);
                                } else if inner_tt == MemoryLayout::LUA_TTABLE
                                    && knowledge.meta_by_table.contains_key(&inner_val)
                                {
                                    found_meta_tbl = Some(inner_val);
                                }
                            }
                        }

                        if valid_closure
                            && let (Some(baddr), Some(taddr)) = (found_buf, found_meta_tbl)
                        {
                            knowledge.closure_buf_to_meta.entry(baddr).or_insert(taddr);
                        }
                    }
                }
                c += 8;
            }
        }
    }
}

struct DiscoveredLevel {
    sha: String,
    raw: Vec<u8>,
    stats: LevelStats,
    buf_addrs: Vec<usize>,
}

/// Read and validate the cached Roblox audio file for a specific level `song_id`.
fn load_verified_song_bytes(
    song_id: u64,
    sound_map: &HashMap<u64, PathBuf>,
) -> Result<(String, Vec<u8>), String> {
    if song_id == 0 {
        return Err("missing_song_id".into());
    }
    let src_path = sound_map.get(&song_id).ok_or("no_cache_mapping")?;
    let raw = std::fs::read(src_path).map_err(|e| format!("read_error: {e}"))?;
    if raw.len() < 4096 {
        return Err(format!("too_short: {}", raw.len()));
    }
    let ext = detect_audio_ext(&raw).ok_or("unknown_format")?;
    if ext == "ogg" && walk_ogg_stream(&raw).is_none() {
        return Err("invalid_or_incomplete_ogg".into());
    }
    Ok((ext.to_owned(), raw))
}

fn save_standalone_song(
    asset_id: u64,
    ext: &str,
    raw: &[u8],
    music_dir: &Path,
    baseline: &mut MemoryBaseline,
    dry_run: bool,
) -> Option<(String, Option<CapturedMusic>)> {
    let sha = sha256_hex(raw);
    let file_name = format!("{asset_id}.{ext}");
    let dest_path = music_dir.join(&file_name);

    if dry_run {
        baseline.music_hashes.insert(sha);
        return Some((file_name, None));
    }
    if dest_path.is_file() {
        baseline.music_hashes.insert(sha);
        return Some((file_name, None));
    }

    let _ = std::fs::create_dir_all(music_dir);
    if std::fs::write(&dest_path, raw).is_ok() {
        baseline.music_hashes.insert(sha);
        let cap = CapturedMusic {
            asset_id,
            file_name: file_name.clone(),
            size_bytes: raw.len(),
        };
        return Some((file_name, Some(cap)));
    }
    None
}

enum ExistingDump {
    Bundle { path: PathBuf, meta: LevelMeta },
    Sidecar { meta_path: PathBuf, meta: LevelMeta },
}

fn find_existing_dump_by_sha(out_dir: &Path, sha: &str, id: Option<&str>) -> Option<ExistingDump> {
    let matches = |meta: &LevelMeta| meta.sha256 == sha && id.is_none_or(|id|
        id == meta.id || is_placeholder_id(&meta.id) || is_placeholder_id(id));
    let entries = std::fs::read_dir(out_dir).ok()?;
    let mut sidecar_fallback = None;
    for entry in entries.flatten() {
        let path = entry.path();
        let ext = path.extension().and_then(|s| s.to_str());
        if ext == Some("bblvl")
            && crate::bundle::indexed_hash(&path).as_deref() == Some(sha)
            && let Ok(mut meta) = read_bundle_meta(&path)
            && matches(&meta)
        {
            meta.file_stem = path.file_stem()?.to_str()?.to_owned();
            return Some(ExistingDump::Bundle { path, meta });
        }
        if path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.ends_with(".meta.json"))
            && let Ok(bytes) = std::fs::read(&path)
            && let Ok(mut meta) = serde_json::from_slice::<LevelMeta>(&bytes)
            && matches(&meta)
        {
            meta.file_stem = path.file_name()?.to_str()?.strip_suffix(".meta.json")?.to_owned();
            sidecar_fallback = Some(ExistingDump::Sidecar {
                meta_path: path,
                meta,
            });
        }
    }
    sidecar_fallback
}

fn is_placeholder_id(id: &str) -> bool {
    id.is_empty() || id.starts_with("level_")
}

fn is_placeholder_name(name: &str) -> bool {
    name.is_empty() || name.starts_with("Level ")
}

fn is_placeholder_creator(creator: &str) -> bool {
    creator.is_empty() || creator == "Roblox" || creator == "Unknown"
}

fn apply_resolved_meta_enrichment(
    meta: &mut LevelMeta,
    res: &ResolvedMeta,
    knowledge: &LuauKnowledge,
    stats: &LevelStats,
) -> bool {
    let mut changed = false;
    if is_placeholder_id(&meta.id)
        && let Some(ref rid) = res.id
    {
        meta.id = rid.clone();
        changed = true;
    }
    if is_placeholder_name(&meta.name)
        && let Some(ref rname) = res.name
        && !rname.is_empty()
    {
        meta.name = rname.clone();
        changed = true;
    }
    if is_placeholder_creator(&meta.creator) {
        let c = knowledge.resolve_creator(res);
        if !is_placeholder_creator(&c) {
            meta.creator = c;
            changed = true;
        }
    }
    if meta.creator_id == 0 && res.creator_id > 0 {
        meta.creator_id = res.creator_id;
        changed = true;
    }
    if meta.difficulty.is_empty() || meta.difficulty == "na" {
        let diff = knowledge.resolve_difficulty(res);
        if diff != "na" {
            meta.difficulty = diff;
            changed = true;
        }
    }
    if let Some(ref r) = res.rating
        && !r.is_empty() && meta.rating != *r
    {
        meta.rating = r.clone();
        changed = true;
    }
    if meta.song == 0 && res.song_id > 0 {
        meta.song = res.song_id;
        changed = true;
    }
    if meta.song_name.is_empty() && meta.song > 0 {
        let sname = knowledge.resolve_song_name(meta.song);
        if !sname.is_empty() {
            meta.song_name = sname;
            changed = true;
        }
    }
    if meta.song_offset == 0.0 && stats.song_offset != 0.0 {
        meta.song_offset = stats.song_offset;
        changed = true;
    }
    changed
}

fn available_stem(dir: &Path, id: &str, name: &str, sha: &str, old: Option<&str>) -> Result<String, String> {
    let base = make_file_stem(id, name);
    for len in [0, 8, 16, 64] {
        let stem = if len == 0 { base.clone() } else { format!("{base} [{}]", &sha[..len]) };
        if old == Some(stem.as_str()) || ["bblvl", "bin", "b64", "meta.json"].iter()
            .all(|ext| !dir.join(format!("{stem}.{ext}")).exists())
        {
            return Ok(stem);
        }
    }
    Err(format!("No free output name for {sha}"))
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq)]
struct Identity {
    sha: String,
    meta: ResolvedMeta,
    song_name: String,
}

fn read_identity(dir: &Path, sha: &str) -> Option<Identity> {
    let path = dir.join(".metadata").join(format!("{sha}.json"));
    if std::fs::metadata(&path).ok()?.len() > 65536 { return None; }
    let entry: Identity = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    (entry.sha == sha && entry.meta.id.as_deref().is_some_and(|id| !is_placeholder_id(id))
        && entry.meta.name.as_deref().is_some_and(|name| !is_placeholder_name(name))).then_some(entry)
}

fn remember_identity(dir: &Path, sha: &str, m: &ResolvedMeta, k: &LuauKnowledge, old: Option<&Identity>) -> Result<(), String> {
    if m.id.as_deref().is_none_or(is_placeholder_id) || m.name.as_deref().is_none_or(is_placeholder_name) {
        return Ok(());
    }
    let mut meta = m.clone();
    meta.creator_name = Some(k.resolve_creator(m));
    meta.difficulty_str = Some(k.resolve_difficulty(m));
    if let Some(prev) = old {
        if prev.meta.id != meta.id { return Ok(()); }
        meta.thumbnail_id = meta.thumbnail_id.or(prev.meta.thumbnail_id);
        meta.verified |= prev.meta.verified;
        meta.verifier_id = meta.verifier_id.or(prev.meta.verifier_id);
        if meta.song_id == 0 { meta.song_id = prev.meta.song_id; }
        if meta.creator_id == 0 { meta.creator_id = prev.meta.creator_id; }
        if meta.creator_name.as_deref().is_some_and(is_placeholder_creator) {
            meta.creator_name.clone_from(&prev.meta.creator_name);
        }
        if meta.difficulty_str.as_deref() == Some("na") { meta.difficulty_str.clone_from(&prev.meta.difficulty_str); }
        if meta.rating.is_none() { meta.rating.clone_from(&prev.meta.rating); }
    }
    let entry = Identity { sha: sha.to_owned(), song_name: k.resolve_song_name(meta.song_id), meta };
    if old == Some(&entry) { return Ok(()); }
    let folder = dir.join(".metadata");
    let bytes = serde_json::to_vec(&entry).map_err(|e| e.to_string())?;
    let temp = folder.join(format!("{sha}.{}.tmp", std::process::id()));
    std::fs::create_dir_all(&folder).and_then(|_| std::fs::write(&temp, bytes))
        .and_then(|_| std::fs::rename(temp, folder.join(format!("{sha}.json"))))
        .map_err(|e| format!("metadata cache: {e}"))
}

fn v9_key(level: &DiscoveredLevel, meta: &ResolvedMeta) -> Option<(String, u64, String)> {
    let id = meta.id.as_ref().filter(|id| !is_placeholder_id(id))?;
    let hash = match level.stats.data_version {
        11 => {
            // Compare equivalent v9/v11 copies without changing the saved bytes or SHA.
            let (pos, song) = level.stats.embedded_song?;
            if song != meta.song_id { return None; }
            let mut raw = level.raw.clone();
            raw.drain(pos..pos + 8);
            raw[..4].copy_from_slice(&9u32.to_le_bytes());
            crate::level_format::comparison_hash(&raw)?
        }
        9 => crate::level_format::comparison_hash(&level.raw)?,
        7 | 8 => {
            // Compare only. Never rewrite the captured payload.
            let mut raw = level.raw.clone();
            raw.get_mut(..4)?.copy_from_slice(&9u32.to_le_bytes());
            *raw.get_mut(level.stats.mini_offset?)? = 0;
            crate::level_format::comparison_hash(&raw)?
        }
        _ => return None,
    };
    Some((id.clone(), meta.song_id, hash))
}

fn buffer_evidence(level: &DiscoveredLevel, k: &LuauKnowledge) -> u8 {
    let mut rank = 0;
    for addr in &level.buf_addrs {
        if k.live_buf_addrs.contains(addr) {
            rank = rank.max(1);
        }
        if let [link] = k.active_links.as_slice() {
            if k.official_by_buf.get(addr) == Some(&link.config_table_addr) {
                return 3;
            }
            if k.closure_buf_to_meta.get(addr) == Some(&link.config_table_addr) {
                rank = 2;
            }
        }
    }
    rank
}

fn active_candidates(levels: &[DiscoveredLevel], knowledge: &LuauKnowledge) -> Vec<String> {
    // Roblox version-52ce6b53b208434f can retain two serializations of one
    // level with different per-object group order. Prefer the newest format.
    let mut matches = Vec::new();
    for level in levels {
        let (Some(active), "active") = knowledge.match_level(&[], &level.stats) else { continue };
        let (Some(found), _) = knowledge.match_level(&level.buf_addrs, &level.stats) else { continue };
        if level.stats.embedded_song.is_some_and(|(_, song)| song != active.song_id) { continue; }
        if active.id != found.id || active.song_id != found.song_id || active.name != found.name {
            continue;
        }
        matches.push((level, active));
    }
    // Statistical matches also include stale buffers. Only compare references
    // within a single identified config, never between distinct active levels.
    if matches.len() > 1 && knowledge.active_links.len() == 1
        && matches[0].1.id.as_deref().is_some_and(|id| !is_placeholder_id(id))
    {
        let best = matches.iter().map(|(l,_)| buffer_evidence(l, knowledge)).max().unwrap();
        if best > 0 {
            matches.retain(|(l,_)| buffer_evidence(l, knowledge) == best);
        }
    }
    let mut keys = HashSet::new();
    let mut hashes = Vec::new();
    let compare = matches.len() > 1;
    for (level, active) in matches {
        if compare && v9_key(level, active).is_some_and(|key| !keys.insert(key)) {
            continue;
        }
        hashes.push(level.sha.clone());
    }
    hashes
}
struct Snapshot {
    levels: HashMap<String, DiscoveredLevel>,
    sounds: HashMap<u64, PathBuf>,
    knowledge: LuauKnowledge,
}

impl Snapshot {
    fn quality(&self) -> (bool, usize, usize) {
        let k = &self.knowledge;
        let mut active = false;
        let mut identified = 0;
        for level in self.levels.values() {
            let (meta, method) = k.match_level(&level.buf_addrs, &level.stats);
            if meta.is_some_and(|m| m.id.is_some() && m.name.is_some()) {
                active |= method == "active";
                identified += 1;
            }
        }
        (active, identified, k.meta_by_table.len())
    }
}

fn read_snapshot(pid: u32, music_dir: Option<&Path>) -> Result<Snapshot, String> {
    let proc = ProcessHandle::open(pid)?;

    let mut knowledge = LuauKnowledge::default();
    let mut levels_by_sha: HashMap<String, DiscoveredLevel> = HashMap::new();
    let mut sound_map: HashMap<u64, PathBuf> = HashMap::new();
    let mut verified_sound_obj_ids: HashSet<u64> = HashSet::new();
    let mut regions_by_alloc_base: HashMap<usize, Vec<(usize, usize)>> = HashMap::new();
    let mut luau_alloc_bases: HashSet<usize> = HashSet::new();

    let mut addr = 0usize;
    let mut mbi = MemoryBasicInformation {
        base_address: 0,
        allocation_base: 0,
        allocation_protect: 0,
        partition_id: 0,
        region_size: 0,
        state: 0,
        protect: 0,
        mtype: 0,
    };
    let mut chunk_buf = vec![0u8; READ_CHUNK_SIZE];

    // Pass 1: Single chunked pass across all readable private RW committed regions
    loop {
        let q = unsafe {
            VirtualQueryEx(
                proc.0,
                addr as *const c_void,
                &mut mbi,
                std::mem::size_of::<MemoryBasicInformation>(),
            )
        };
        if q == 0 || mbi.region_size == 0 {
            break;
        }

        if mbi.state == MEM_COMMIT
            && mbi.mtype == MEM_PRIVATE
            && (mbi.protect & READWRITE_PROTECT) != 0
            && (mbi.protect & PAGE_GUARD) == 0
            && (4096..=MAX_REGION_SIZE).contains(&mbi.region_size)
        {
            regions_by_alloc_base
                .entry(mbi.allocation_base)
                .or_default()
                .push((mbi.base_address, mbi.region_size));

            let mut reg_off = 0usize;
            while reg_off < mbi.region_size {
                let to_read = (mbi.region_size - reg_off).min(chunk_buf.len());
                let nread = proc.read_partial(mbi.base_address + reg_off, &mut chunk_buf[..to_read]);
                if nread > 32 {
                    let region = &chunk_buf[..nread];
                    let chunk_base = mbi.base_address + reg_off;

                    // 1a. Detect Luau GC arena allocation_base dynamically via aligned TString anchor
                    if !luau_alloc_bases.contains(&mbi.allocation_base)
                        && chunk_has_luau_tstring_anchor(region)
                    {
                        luau_alloc_bases.insert(mbi.allocation_base);
                    }

                    // 1b. Scan for Beat Bounce binary level buffers
                    LEVEL_SEARCH.find_iter(region).for_each(|idx| {
                        if idx < 16 {
                            return;
                        }
                        let hdr_off = idx - 12;
                        let ver = read_u32_le(region, hdr_off);
                        let ccount = u16::from_le_bytes([
                            region[hdr_off + 10],
                            region[hdr_off + 11],
                        ]);

                        if !(1..=11).contains(&ver) || !(1..=4096).contains(&ccount) {
                            return;
                        }
                        let buf_len = read_u32_le(region, hdr_off - 4) as usize;
                        if !(32..=64 * 1024 * 1024).contains(&buf_len) {
                            return;
                        }

                        let owned_raw;
                        let raw: &[u8] = if hdr_off + buf_len <= region.len() {
                            &region[hdr_off..hdr_off + buf_len]
                        } else {
                            let mut big = vec![0u8; buf_len];
                            if !proc.read_exact(chunk_base + hdr_off, &mut big) {
                                return;
                            }
                            owned_raw = big;
                            &owned_raw
                        };

                        let Some(stats) = parse_and_validate(raw) else {
                            return;
                        };
                        let buf_obj_addr = chunk_base + hdr_off - MemoryLayout::BUFFER_HDR_SIZE;
                        if let Some((_, song)) = stats.embedded_song {
                            knowledge.song_by_buffer.insert(buf_obj_addr, song);
                        }
                        let sha = sha256_hex(raw);

                        levels_by_sha
                            .entry(sha.clone())
                            .and_modify(|e| {
                                if !e.buf_addrs.contains(&buf_obj_addr) {
                                    e.buf_addrs.push(buf_obj_addr);
                                }
                            })
                            .or_insert_with(|| DiscoveredLevel {
                                sha,
                                raw: raw.to_vec(),
                                stats,
                                buf_addrs: vec![buf_obj_addr],
                            });
                    });

                    // 1c. Scan non-Luau regions for Roblox SoundAsset / SoundCache mappings
                    if music_dir.is_some() && !luau_alloc_bases.contains(&mbi.allocation_base) {
                        scan_chunk_for_sound_mappings(
                            &proc,
                            chunk_base,
                            region,
                            &mut sound_map,
                            &mut verified_sound_obj_ids,
                        );
                    }
                }

                if to_read < chunk_buf.len() {
                    break;
                }
                reg_off += chunk_buf.len() - CHUNK_OVERLAP;
            }
        }

        let Some(next) = mbi.base_address.checked_add(mbi.region_size) else {
            break;
        };
        addr = next;
        if addr >= MAX_USER_ADDR {
            break;
        }
    }

    // Pass 2: Inspect all committed sub-regions of each discovered Luau GC arena
    let target_buf_addrs: HashSet<usize> = levels_by_sha
        .values()
        .flat_map(|l| l.buf_addrs.iter().copied())
        .collect();
    for alloc_base in luau_alloc_bases {
        if let Some(sub_regions) = regions_by_alloc_base.get(&alloc_base) {
            let arena = LuauArena::read_from_process(&proc, sub_regions);
            parse_luau_arena(&arena, &target_buf_addrs, &mut knowledge);
        }
    }
    drop(proc);
    knowledge.link_current_levels(levels_by_sha.values());
    Ok(Snapshot { levels: levels_by_sha, sounds: sound_map, knowledge })
}

struct ScanResult {
    best: Snapshot,
    attempts: Vec<(bool, usize, usize)>,
    selected: usize,
    retry_error: Option<String>,
}

fn select_snapshot(mut read: impl FnMut() -> Result<Snapshot, String>) -> Result<ScanResult, String> {
    let mut best = read()?;
    let mut attempts = vec![best.quality()];
    let mut selected = 0;
    let mut retry_error = None;
    // Keep each pass independent. Addresses may be reused between snapshots.
    while attempts.len() < 3 && !best.levels.is_empty() && !attempts[selected].0
        && attempts[selected].1 < best.levels.len()
    {
        match read() {
            Ok(next) => {
                let score = next.quality();
                if score > attempts[selected] {
                    selected = attempts.len();
                    best = next;
                }
                attempts.push(score);
            }
            Err(e) => { retry_error = Some(e); break; }
        }
    }
    Ok(ScanResult { best, attempts, selected, retry_error })
}

const MAX_AUDIO_ATTEMPTS: usize = 5;

fn retry_audio<T>(
    mut attempt: impl FnMut(usize) -> Result<Option<T>, String>,
    mut pause: impl FnMut(),
) -> Result<Option<T>, String> {
    for number in 1..=MAX_AUDIO_ATTEMPTS {
        if number > 1 {
            pause();
        }
        if let Some(value) = attempt(number)? {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

fn local_audio(
    id: u64,
    sound_map: &HashMap<u64, PathBuf>,
    music_dir: Option<&Path>,
    out_dir: &Path,
    record: &mut serde_json::Value,
) -> Result<(String, Vec<u8>), String> {
    record["cache_mapping"] = sound_map.contains_key(&id).into();
    let mut checks = Vec::new();
    let result = load_verified_song_bytes(id, sound_map)
        .inspect(|_| {
            record["audio_source"] = "cache".into();
        })
        .or_else(|reason| {
            record["cache_error"] = reason.clone().into();
            if let Some(dir) = music_dir.filter(|_| id != 0) {
                for ext in ["ogg", "mp3", "wav", "flac"] {
                    let path = dir.join(format!("{id}.{ext}"));
                    let mut check = serde_json::json!({"file": format!("{id}.{ext}")});
                    match path.metadata() {
                        Err(e) => check["error"] = e.to_string().into(),
                        Ok(m) if !m.is_file() => check["error"] = "not_file".into(),
                        Ok(m) => {
                            check["bytes"] = m.len().into();
                            match load_verified_song_bytes(id, &HashMap::from([(id, path)])) {
                                Ok((kind, bytes)) if kind == ext => {
                                    check["format"] = kind.clone().into();
                                    checks.push(check);
                                    record["audio_source"] = "local_file".into();
                                    return Ok((kind, bytes));
                                }
                                Ok((kind, _)) => {
                                    check["error"] = format!("extension_mismatch: {kind}").into()
                                }
                                Err(e) => check["error"] = e.into(),
                            }
                        }
                    }
                    checks.push(check);
                }
            }
            if id != 0 && music_dir.is_some() {
                match crate::rbx_storage::lookup(out_dir, id) {
                    Ok(bytes) => {
                        record["audio_source"] = "rbx-storage".into();
                        return Ok(("ogg".to_owned(), bytes));
                    }
                    Err(e) => record["rbx_storage"] = e.into(),
                }
            }
            Err(reason)
        });
    record["local_checks"] = checks.into();
    result
}

fn refreshed_audio_map(
    snapshot: Snapshot,
    sha: &str,
    id: u64,
) -> Result<HashMap<u64, PathBuf>, String> {
    let mut levels: Vec<_> = snapshot.levels.into_values().collect();
    levels.sort_by_key(|l| (std::cmp::Reverse(l.stats.data_version), l.sha.clone()));
    let active = active_candidates(&levels, &snapshot.knowledge);
    if active.len() != 1 || active[0] != sha {
        return Err(tr!("The active level changed or could not be identified", "Активный уровень сменился или не распознан").into());
    }
    let level = levels.iter().find(|l| l.sha == sha).unwrap();
    let (meta, _) = snapshot
        .knowledge
        .match_level(&level.buf_addrs, &level.stats);
    if meta.is_some_and(|m| m.song_id != 0 && m.song_id != id) {
        return Err(tr!("Song ID changed", "Song ID изменился").into());
    }
    Ok(snapshot.sounds)
}

pub fn scan_process_once(
    pid: u32,
    baseline: &mut MemoryBaseline,
    out_dir: &Path,
    fmt: OutputFormat,
    music_dir: Option<&Path>,
    include_thumbnails: bool,
    dry_run: bool,
) -> Result<(Vec<LevelMeta>, Vec<CapturedMusic>), String> {
    scan_with_reader(pid, baseline, out_dir, fmt, music_dir, include_thumbnails, dry_run,
        || read_snapshot(pid, music_dir))
}

fn scan_with_reader(
    pid: u32,
    baseline: &mut MemoryBaseline,
    out_dir: &Path,
    fmt: OutputFormat,
    music_dir: Option<&Path>,
    include_thumbnails: bool,
    dry_run: bool,
    mut read: impl FnMut() -> Result<Snapshot, String>,
) -> Result<(Vec<LevelMeta>, Vec<CapturedMusic>), String> {
    let started = std::time::Instant::now();
    let mut timings = serde_json::json!({});
    let mut passes_ms = Vec::new();
    let progress = baseline.progress.clone();
    progress.store(1, std::sync::atomic::Ordering::Relaxed);
    baseline.notices.clear();
    baseline.already_saved = None;
    let mut first = true;
    let mut mappings = Vec::new();
    let ScanResult { best, attempts, selected, retry_error } = select_snapshot(|| {
        if !first { std::thread::sleep(std::time::Duration::from_millis(150)); }
        first = false;
        let t = std::time::Instant::now();
        let snapshot = read()?;
        passes_ms.push(t.elapsed().as_millis() as u64);
        mappings.push(snapshot.sounds.keys().copied().collect::<HashSet<_>>());
        Ok(snapshot)
    })?;
    if attempts.len() > 1 {
        baseline.notices.push(tr_fmt!("PID {pid}: selected pass {} of {}, tables: {}", "PID {pid}: выбран проход {} из {}, таблиц: {}", selected+1, attempts.len(), attempts[selected].2));
    }
    let Snapshot { levels: levels_by_sha, sounds: sound_map, mut knowledge } = best;

    // Pass 3: Materialize new levels, enrich incomplete existing levels, and attach ONLY
    // the exact song matching each level's `meta.song` asset ID.
    let mut captured = Vec::new();
    let mut captured_music = Vec::new();

    timings["passes_ms"] = serde_json::json!(passes_ms);
    progress.store(2, std::sync::atomic::Ordering::Relaxed);

    let mut diagnostics = Vec::new();
    let mut levels: Vec<_> = levels_by_sha.into_values().collect();
    levels.sort_by_key(|l| (std::cmp::Reverse(l.stats.data_version), l.sha.clone()));
    let active = active_candidates(&levels, &knowledge);
    if active.len() != 1 {
        baseline.notices.push(tr_fmt!("PID {pid}: found {} active candidates, skipped saving", "PID {pid}: активных кандидатов {}, сохранение пропущено", active.len()));
    }
    for level in levels {
        let cached = read_identity(out_dir, &level.sha);
        if let Some(entry) = &cached && !entry.song_name.is_empty() {
            knowledge.song_name_cache.entry(entry.meta.song_id).or_insert_with(|| entry.song_name.clone());
        }
        let (live_meta, live_method) = knowledge.match_level(&level.buf_addrs, &level.stats);
        let live_owned = live_meta.cloned();
        let live_meta = live_owned.as_ref();
        let (resolved, method) = match &cached {
            Some(entry) if live_meta.is_none() || live_method == "object_count"
                || live_meta.is_some_and(|m| (m.id.is_none() || m.id == entry.meta.id)
                    && (m.id.is_none() || m.name.is_none() || (m.song_id == 0 && entry.meta.song_id != 0))) =>
                (Some(&entry.meta), "sha256_cache"),
            _ => (live_meta, live_method),
        };
        let is_active_match = live_meta.is_some()
            && knowledge.active_links.iter().any(|link| {
                link.object_count == level.stats.object_count
                    && link.physics_version == level.stats.physics_version
                    && (link.song_offset - level.stats.song_offset).abs() < 1e-2
                    && link.start_mini.is_none_or(|m| m == level.stats.start_mini)
            });
        let is_referenced_live = !knowledge.arena_scanned
            || is_active_match
            || level
                .buf_addrs
                .iter()
                .any(|a| knowledge.live_buf_addrs.contains(a));
        diagnostics.push(serde_json::json!({
            "sha256": level.sha, "objects": level.stats.object_count,
            "level_bytes": level.raw.len(),
            "buffer_evidence": match buffer_evidence(&level, &knowledge) {
                3 => "config_data", 2 => "config_closure", 1 => "referenced", _ => "none"
            },
            "physics": level.stats.physics_version, "offset": level.stats.song_offset,
            "live": is_referenced_live, "match": method, "live_match": live_method,
            "identity_cached": cached.is_some(), "data_version": level.stats.data_version,
            "same_count_tables": knowledge.meta_by_table.values().filter(|m| m.object_count == Some(level.stats.object_count)).count(),
            "same_count_active": knowledge.active_links.iter().filter(|a| a.object_count == level.stats.object_count).count(),
            "song": resolved.map(|m| m.song_id), "id": resolved.and_then(|m| m.id.as_ref()),
            "start_mini": level.stats.start_mini,
            "active_candidates": knowledge.active_links.iter()
                .filter(|a| a.object_count == level.stats.object_count)
                .map(|a| serde_json::json!({
                    "physics": a.physics_version, "offset": a.song_offset,
                    "start_mini": a.start_mini,
                    "config_found": knowledge.meta_by_table.contains_key(&a.config_table_addr)
                })).collect::<Vec<_>>(),
            "audio": if music_dir.is_none() { "disabled" } else { "not_attempted" }
        }));
        let record = diagnostics.last_mut().unwrap();
        if active.len() != 1 || active[0] != level.sha {
            record["skipped"] = if active.contains(&level.sha) { "ambiguous_active" } else { "not_active" }.into();
            continue;
        }
        if baseline.excluded.contains(&level.sha) {
            record["skipped"] = "excluded".into();
            continue;
        }
        // Keep caches and reports under the main root, even for private files.
        let private = resolved.and_then(|m| m.id.as_deref()).is_some_and(|id| id.contains("private_"));
        let private_dir = baseline.private_dir.clone();
        let nickname = crate::library::author(&baseline.nickname).to_owned();
        let target = if private { private_dir.as_path() } else { out_dir };
        let id = resolved.and_then(|m| m.id.as_deref());
        let lookup = std::time::Instant::now();
        baseline.refresh_files(out_dir);
        let existing = if baseline.level_hashes.contains(&level.sha) || private {
            find_existing_dump_by_sha(target, &level.sha, id).or_else(||
                if private && target != out_dir {
                    find_existing_dump_by_sha(out_dir, &level.sha, id)
                } else { None })
        } else { None };
        timings["saved_index_ms"] = (lookup.elapsed().as_millis() as u64).into();
        let target = match &existing {
            Some(ExistingDump::Bundle {path,..}) => path.parent().unwrap_or(target),
            Some(ExistingDump::Sidecar {meta_path,..}) => meta_path.parent().unwrap_or(target),
            None => target,
        }.to_owned();
        let music_dir = music_dir.map(|dir| if dir == out_dir { target.as_path() } else { dir });
        let title_start = std::time::Instant::now();
        if !dry_run && let Some(id) = resolved.map(|m|m.song_id).filter(|id| *id != 0)
            && knowledge.resolve_song_name(id).is_empty()
        {
            let known = match &existing {
                Some(ExistingDump::Bundle {meta,..} | ExistingDump::Sidecar {meta,..})
                    if meta.song == id && !meta.song_name.is_empty() => Some(meta.song_name.clone()),
                _ => None,
            };
            if let Some(title) = known {
                knowledge.song_name_cache.insert(id, title);
            } else if baseline.title_failures.get(&id).is_none_or(|t| t.elapsed().as_secs() >= 120) {
                match crate::level_card::song_title(id) {
                    Ok(title) => { knowledge.song_name_cache.insert(id, title); }
                    Err(e) => {
                        baseline.title_failures.insert(id, std::time::Instant::now());
                        baseline.notices.push(tr_fmt!("Track title unavailable ({id}): {e}", "Название трека недоступно ({id}): {e}"));
                    }
                }
            }
        }
        timings["title_ms"] = (title_start.elapsed().as_millis() as u64).into();
        let mut load_song = |id: u64| {
            progress.store(3, std::sync::atomic::Ordering::Relaxed);
            let audio_start = std::time::Instant::now();
            record["song"] = id.into();
            let mut history = Vec::new();
            let local = retry_audio(|number| {
                let fresh;
                let map = if number == 1 { &sound_map } else {
                    fresh = read_snapshot(pid, music_dir)
                        .and_then(|snapshot| refreshed_audio_map(snapshot, &level.sha, id))?;
                    &fresh
                };
                let mut detail = serde_json::json!({"attempt": number, "sound_mappings": map.len()});
                let result = local_audio(id, map, music_dir, out_dir, &mut detail);
                if let Err(e) = &result { detail["error"] = e.clone().into(); }
                history.push(detail);
                if id == 0 || dry_run || music_dir.is_none() { return result.map(Some); }
                Ok(result.ok())
            }, || std::thread::sleep(std::time::Duration::from_secs(1)));
            if let Some(last) = history.last() {
                for key in ["audio_source", "cache_mapping", "cache_error", "local_checks", "rbx_storage"] {
                    if let Some(value) = last.get(key) { record[key] = value.clone(); }
                }
            }
            record["audio_attempts"] = history.into();
            let result = local.and_then(|found| {
                if let Some((ext, bytes)) = found {
                    if !dry_run && ext == "ogg" && let Err(e) = crate::rbx_storage::remember(out_dir, id, &bytes) {
                        record["fingerprint_error"] = e.into();
                    }
                    return Ok((ext, bytes));
                }
                        let failures = &mut baseline.download_failures;
                        failures.retain(|_, t| t.elapsed().as_secs() < 120);
                        if failures.contains_key(&id) {
                            return Err(tr!("Download postponed after a failed attempt", "Повторная загрузка отложена после ошибки").to_owned());
                        }
                        let mut log = serde_json::json!({"song": id});
                        let fetched = crate::song_fetch::download(out_dir, id, &mut log);
                        record["fetch"] = log;
                        match fetched {
                            Ok(bytes) => {
                                record["audio_source"] = "assetdelivery".into();
                                return Ok(("ogg".to_owned(), bytes));
                            }
                            Err(e) => {
                                failures.insert(id, std::time::Instant::now());
                                return Err(e);
                            }
                        }

            });
            if let Ok((ext, bytes)) = &result {
                record["bytes"] = bytes.len().into();
                record["format"] = ext.clone().into();
            }
            record["audio"] = match &result {
                Ok((ext, _)) => format!("ok: {ext}"),
                Err(reason) => reason.clone(),
            }.into();
            timings["audio_ms"] = (audio_start.elapsed().as_millis() as u64).into();
            result.ok()
        };
        if !dry_run && matches!(method, "active" | "direct" | "closure")
            && let Some(m) = resolved
        {
            remember_identity(out_dir, &level.sha, m, &knowledge, cached.as_ref())?;
        }
        let defer_cover = baseline.defer_covers && include_thumbnails && fmt == OutputFormat::Bundle;
        let out_dir = target.as_path();
        let mut card_ms = 0u64;
        let mut enrich_card = |meta: &mut LevelMeta, notices: &mut Vec<String>| {
            let Some(live) = live_meta.or(resolved).filter(|m| m.id.as_deref() == Some(meta.id.as_str())) else { return false };
            let previous = (meta.verified, meta.stars);
            let renamed = private && (is_placeholder_creator(&meta.creator) || meta.creator == "user") && meta.creator != nickname;
            if renamed { meta.creator.clone_from(&nickname); }
            meta.verified |= live.verified;
            let image = if include_thumbnails { live.thumbnail_id } else { None };
            let card_start = std::time::Instant::now();
            let changed = crate::level_card::enrich(meta, image, live.verifier_id,
                live.verifier_id.and_then(|id| knowledge.user_cache.get(&id)), defer_cover, notices);
            meta.sync_badges();
            card_ms = card_start.elapsed().as_millis() as u64;
            renamed || changed || previous != (meta.verified, meta.stars)
        };
        if let Some(existing) = existing {
            if dry_run { continue; }
            let saved = match &existing {
                ExistingDump::Bundle {meta,..} | ExistingDump::Sidecar {meta,..} => meta,
            };
            baseline.already_saved = Some(format!("{} ({})", saved.name, saved.id));
            let saved = &saved.name;
            baseline.notices.push(tr_fmt!("Already saved: {saved}", "Уровень уже сохранён: {saved}"));
            match existing {
                ExistingDump::Bundle {
                    path: old_path,
                    mut meta,
                } => {
                    let old_stem = meta.file_stem.clone();
                    let mut changed = if let Some(res) = resolved {
                        apply_resolved_meta_enrichment(&mut meta, res, &knowledge, &level.stats)
                    } else {
                        false
                    };

                    changed |= enrich_card(&mut meta, &mut baseline.notices);
                    // If the bundle doesn't have its level's song embedded yet, try embedding it now
                    let mut newly_loaded_song: Option<(String, Vec<u8>)> = None;
                    if music_dir.is_some()
                        && !meta.has_song
                        && let Some((ext, song_bytes)) =
                            load_song(meta.song)
                    {
                        if let Some(mdir) = music_dir
                            && fmt.writes_standalone_music()
                            && let Some((fname, cap_opt)) = save_standalone_song(
                                meta.song,
                                &ext,
                                &song_bytes,
                                mdir,
                                baseline,
                                false,
                            )
                        {
                            meta.song_file = fname;
                            if let Some(cm) = cap_opt {
                                captured_music.push(cm);
                            }
                        } else {
                            meta.song_file = format!("{}.{}", meta.song, ext);
                        }
                        meta.has_song = true;
                        meta.song_ext = ext.clone();
                        meta.song_sha256 = sha256_hex(&song_bytes);
                        newly_loaded_song = Some((ext, song_bytes));
                        changed = true;
                    }

                    if changed {
                        let existing_bundle = decode_bundle(&std::fs::read(&old_path).map_err(|e| e.to_string())?)?;
                        let final_song = newly_loaded_song.or_else(|| {
                            existing_bundle.song
                                .map(|s| (s.ext, s.bytes))
                        });
                        let new_stem = available_stem(out_dir, &meta.id, &meta.name, &level.sha, Some(&old_stem))?;
                        meta.file_stem = new_stem.clone();

                        let song_ref = final_song
                            .as_ref()
                            .map(|(ext, bytes)| (ext.as_str(), bytes.as_slice()));
                        let encoded = encode_bundle(&meta, &level.raw, song_ref)?;
                        let new_path = out_dir.join(format!("{new_stem}.bblvl"));
                        std::fs::write(&new_path, encoded).map_err(|e|format!("{}: {e}",new_path.display()))?;
                        if old_path != new_path && old_path.is_file() {
                            let _ = std::fs::remove_file(&old_path);
                        }
                        if new_stem != old_stem {
                            for ext in ["b64", "bin", "meta.json"] {
                                let from = out_dir.join(format!("{old_stem}.{ext}"));
                                let to = out_dir.join(format!("{new_stem}.{ext}"));
                                if from.is_file() && !to.exists() {
                                    let _ = std::fs::rename(from, to);
                                }
                            }
                        }
                        if defer_cover && let Some(job)=crate::cover_job::Request::new(&meta,out_dir) {
                            baseline.cover_jobs.push(job);
                        }
                        captured.push(meta);
                    } else if defer_cover && let Some(job)=crate::cover_job::Request::new(&meta,out_dir) {
                        baseline.cover_jobs.push(job);
                    }
                }
                ExistingDump::Sidecar {
                    meta_path: old_meta_path,
                    mut meta,
                } => {
                    let old_stem = meta.file_stem.clone();
                    let mut changed = if let Some(res) = resolved {
                        apply_resolved_meta_enrichment(&mut meta, res, &knowledge, &level.stats)
                    } else {
                        false
                    };

                    changed |= enrich_card(&mut meta, &mut baseline.notices);
                    let loaded_song = if music_dir.is_some() {
                        load_song(meta.song)
                    } else {
                        None
                    };

                    if let Some(mdir) = music_dir
                        && let Some((ref ext, ref song_bytes)) = loaded_song
                        && fmt.writes_standalone_music()
                        && let Some((fname, cap_opt)) = save_standalone_song(
                            meta.song,
                            ext,
                            song_bytes,
                            mdir,
                            baseline,
                            false,
                        )
                    {
                        if meta.song_file != fname {
                            meta.song_file = fname;
                            meta.song_ext = ext.clone();
                            meta.song_sha256 = sha256_hex(song_bytes);
                            changed = true;
                        }
                        if let Some(cm) = cap_opt {
                            captured_music.push(cm);
                        }
                    }

                    // If user is now in Bundle/All mode and no .bblvl exists yet, upgrade/create it!
                    let new_stem = available_stem(out_dir, &meta.id, &meta.name, &level.sha, Some(&old_stem))?;
                    let want_new_bundle = fmt.writes_bundle()
                        && !out_dir.join(format!("{new_stem}.bblvl")).is_file();

                    if changed || want_new_bundle {
                        if new_stem != old_stem {
                            for ext in ["b64", "bin"] {
                                let from = out_dir.join(format!("{old_stem}.{ext}"));
                                let to = out_dir.join(format!("{new_stem}.{ext}"));
                                if from.is_file() && !to.exists() {
                                    let _ = std::fs::rename(from, to);
                                }
                            }
                            let new_meta_path = out_dir.join(format!("{new_stem}.meta.json"));
                            if old_meta_path != new_meta_path && old_meta_path.is_file() {
                                let _ = std::fs::remove_file(&old_meta_path);
                            }
                            meta.file_stem = new_stem;
                        }
                        if fmt.writes_bundle() {
                            let song_ref = loaded_song
                                .as_ref()
                                .map(|(ext, bytes)| (ext.as_str(), bytes.as_slice()));
                            if let Some((ref ext, ref bytes)) = loaded_song {
                                meta.has_song = true;
                                meta.song_ext = ext.clone();
                                meta.song_sha256 = sha256_hex(bytes);
                                if meta.song_file.is_empty() && meta.song > 0 {
                                    meta.song_file = format!("{}.{}", meta.song, ext);
                                }
                            }
                            let encoded = encode_bundle(&meta, &level.raw, song_ref)?;
                            std::fs::write(out_dir.join(format!("{}.bblvl", meta.file_stem)), encoded)
                                .map_err(|e| e.to_string())?;
                        }
                        if changed {
                            let json = serde_json::to_vec_pretty(&meta).map_err(|e|e.to_string())?;
                            std::fs::write(out_dir.join(format!("{}.meta.json", meta.file_stem)), json)
                                .map_err(|e| e.to_string())?;
                        }
                        if defer_cover && let Some(request) = crate::cover_job::Request::new(&meta, out_dir) {
                            baseline.cover_jobs.push(request);
                        }
                        captured.push(meta);
                    }
                }
            }
            continue;
        }

        // Brand-new level capture
        if dry_run {
            baseline.excluded.insert(level.sha.clone());
            baseline.level_hashes.insert(level.sha);
            continue;
        }

        let short_id = &level.sha[..8];
        let id = resolved
            .and_then(|r| r.id.clone())
            .unwrap_or_else(|| format!("level_{short_id}"));
        let name = resolved
            .and_then(|r| r.name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Level {short_id}"));
        let creator = if private { nickname.clone() } else {
            resolved.map(|r| knowledge.resolve_creator(r)).unwrap_or_else(|| "Roblox".to_owned())
        };
        let creator_id = resolved.map(|r| r.creator_id).unwrap_or(0);
        let difficulty = resolved
            .map(|r| knowledge.resolve_difficulty(r))
            .unwrap_or_else(|| "na".to_owned());
        let rating = resolved.and_then(|r| r.rating.clone()).unwrap_or_default();
        let song = resolved.map(|r| r.song_id).unwrap_or(0);
        let song_name = knowledge.resolve_song_name(song);

        let file_stem = available_stem(out_dir, &id, &name, &level.sha, None)?;
        std::fs::create_dir_all(out_dir).map_err(|e| format!("create output dir: {e}"))?;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut meta = LevelMeta {
            verified: false, stars: None, verifier_id: None, verifier: None, thumbnail_id: None,
            thumbnail_base64: None, thumbnail_sha256: None,
            id,
            file_stem: file_stem.clone(),
            name,
            creator,
            creator_id,
            difficulty,
            rating,
            song,
            song_name,
            song_file:String::new(),
            song_ext:String::new(),
            song_sha256:String::new(),
            has_song:false,
            song_offset: level.stats.song_offset,
            objects: level.stats.object_count,
            data_version: level.stats.data_version,
            physics_version: level.stats.physics_version,
            sha256: level.sha.clone(),
            size_bytes: level.raw.len(),
            source: "roblox_memory".to_owned(),
            captured_at: ts.to_string(),
        };
        // Only independent card metadata runs concurrently. Audio retries still
        // validate the active level and Song ID against a fresh snapshot.
        let loaded_song = std::thread::scope(|scope| {
            let notices = &mut baseline.notices;
            let card = scope.spawn(|| enrich_card(&mut meta, notices));
            let audio = music_dir.and_then(|_| load_song(song));
            card.join().expect("card worker");
            audio
        });
        if let Some((ext, bytes)) = &loaded_song {
            meta.song_file = format!("{song}.{ext}");
            meta.song_ext.clone_from(ext);
            meta.has_song = fmt.writes_bundle();
            meta.song_sha256 = sha256_hex(bytes);
            if let Some(dir) = music_dir && fmt.writes_standalone_music()
                && let Some((file, track)) = save_standalone_song(song,ext,bytes,dir,baseline,false) {
                meta.song_file = file;
                captured_music.extend(track);
            }
        }
        timings["card_ms"] = card_ms.into();
        progress.store(4, std::sync::atomic::Ordering::Relaxed);
        let write_start = std::time::Instant::now();
        meta.sync_badges();

        if fmt.writes_bundle() {
            let song_ref = loaded_song
                .as_ref()
                .map(|(ext, bytes)| (ext.as_str(), bytes.as_slice()));
            let encoded = encode_bundle(&meta, &level.raw, song_ref)?;
            std::fs::write(out_dir.join(format!("{file_stem}.bblvl")), encoded)
                .map_err(|e| format!("write bblvl: {e}"))?;
        }
        if fmt.writes_b64() {
            let b64 = encode_b64_zstd(&level.raw)?;
            std::fs::write(out_dir.join(format!("{file_stem}.b64")), b64)
                .map_err(|e| format!("write b64: {e}"))?;
        }
        if fmt.writes_bin() {
            std::fs::write(out_dir.join(format!("{file_stem}.bin")), &level.raw)
                .map_err(|e| format!("write bin: {e}"))?;
        }
        if fmt.writes_sidecar_meta() {
            let meta_json = serde_json::to_vec_pretty(&meta).map_err(|e|e.to_string())?;
            std::fs::write(out_dir.join(format!("{file_stem}.meta.json")), meta_json)
                .map_err(|e| format!("write meta.json: {e}"))?;
        }

        if defer_cover && let Some(request) = crate::cover_job::Request::new(&meta, out_dir) {
            baseline.cover_jobs.push(request);
        }
        timings["write_ms"] = (write_start.elapsed().as_millis() as u64).into();
        baseline.level_hashes.insert(meta.sha256.clone());
        captured.push(meta);
    }

    for row in &mut diagnostics {
        let id = row["song"].as_u64().unwrap_or_default();
        let sha = row["sha256"].as_str().unwrap().to_owned();
        row["song_name"] = knowledge.resolve_song_name(id).into();
        row["mapping_by_attempt"] = serde_json::json!(mappings.iter().map(|ids|
            (id != 0 && music_dir.is_some()).then(|| ids.contains(&id))).collect::<Vec<_>>());
        row["save"] = if dry_run { "dry_run" }
            else if let Some(meta) = captured.iter().find(|m| m.sha256 == sha) {
                if meta.has_song { "saved_with_audio" } else { "saved_without_embedded_audio" }
            } else if row["audio"].as_str().is_some_and(|s| s.starts_with("ok:")) {
                "audio_found_no_capture"
            } else if row["live"] == false { "inactive_no_capture" }
            else { "no_capture" }.into();
        if let Some(path) = sound_map.get(&id) {
            row["cache_file_bytes"] = serde_json::json!(path.metadata().ok().map(|m| m.len()));
        }
        let Some(reason) = row["audio"].as_str() else { continue };
        let detail = match reason {
            "no_cache_mapping" => tr!("no local file linked to this song ID", "нет связи Song ID с локальным файлом"),
            "missing_song_id" => tr!("missing song ID", "не определён Song ID"),
            "invalid_or_incomplete_ogg" => tr!("invalid or incomplete OGG", "повреждённый или неполный OGG"),
            "unknown_format" => tr!("unknown audio format", "неизвестный формат аудио"),
            "disabled" | "not_attempted" => continue,
            s if s.starts_with("ok:") => continue,
            s => s,
        };
        baseline.notices.push(format!("{} / song {}: {detail}", &row["sha256"].as_str().unwrap()[..8], row["song"]));
    }
    timings["total_ms"] = (started.elapsed().as_millis() as u64).into();
    let report = serde_json::json!({
        "timings": timings,
        "pid": pid, "time": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
        "music_enabled": music_dir.is_some(), "dry_run": dry_run,
        "active_only": true, "active_hashes": active,
        "selection_rule": "highest (active_match, identified, tables), earliest tie; audio not scored",
        "attempts": attempts.iter().enumerate().map(|(i,(active, identified, tables))| serde_json::json!({
            "attempt": i+1, "sound_mappings": mappings[i].len(),
            "active_match": active, "identified": identified, "tables": tables
        })).collect::<Vec<_>>(), "selected_attempt": selected + 1, "retry_error": retry_error,
        "arena_scanned": knowledge.arena_scanned, "tables": knowledge.meta_by_table.len(),
        "active_links": knowledge.active_links.len(), "sound_mappings": sound_map.len(),
        "levels": diagnostics
    });
    std::fs::create_dir_all(out_dir).and_then(|_| std::fs::write(
        out_dir.join(format!("scan-{pid}.json")), serde_json::to_vec_pretty(&report)?
    )).map_err(|e| format!("write scan diagnostics: {e}"))?;
    let mut audio = report;
    for row in audio["levels"].as_array_mut().unwrap() {
        row.as_object_mut().unwrap().remove("active_candidates");
    }
    if let Err(e) = std::fs::write(out_dir.join(format!("audio-debug-{pid}.json")),
        serde_json::to_vec_pretty(&audio).map_err(|e| e.to_string())?) {
        baseline.notices.push(format!("write audio diagnostics: {e}"));
    }
    Ok((captured, captured_music))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_save_and_repeat() {
        let home = std::env::temp_dir().join(format!(
            "bb-private-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut settings = crate::library::Settings::default();
        assert_eq!(settings.private(&home), home.join("private"));
        assert_eq!(crate::library::author("  "), "user");
        settings.root = home.join("public").display().to_string();
        settings.private = home.join("custom").display().to_string();
        settings.nickname = "TestAuthor".into();
        settings.music = false;
        settings.thumbnails = false;
        settings.auto = true;
        settings.save(&home).unwrap();
        let settings = crate::library::Settings::load(&home);
        assert!(settings.auto && !settings.music && !settings.thumbnails);
        let root = settings.root(&home);
        let private = settings.private(&home);
        let mut baseline = MemoryBaseline {
            private_dir: private.clone(),
            nickname: settings.nickname.clone(),
            ..Default::default()
        };
        let snapshot = || {
            let mut k = LuauKnowledge::default();
            k.meta_by_table.insert(
                1,
                ResolvedMeta {
                    verified: false,
                    verifier_id: None,
                    thumbnail_id: None,
                    id: Some("private_42".into()),
                    name: Some("Example".into()),
                    creator_name: None,
                    creator_id: 0,
                    difficulty_str: None,
                    difficulty_idx: None,
                    rating: None,
                    song_id: 42,
                    object_count: Some(12),
                    is_official: false,
                },
            );
            k.song_name_cache.insert(42, "Название трека".into());
            k.active_links.push(ActiveLevelLink {
                config_table_addr: 1,
                object_count: 12,
                physics_version: 4,
                song_offset: 0.0,
                start_mini: Some(false),
            });
            let raw = b"test payload".to_vec();
            let sha = sha256_hex(&raw);
            let level = DiscoveredLevel {
                sha: sha.clone(),
                raw,
                buf_addrs: Vec::new(),
                stats: LevelStats {
                    data_version: 9,
                    physics_version: 4,
                    object_count: 12,
                    song_offset: 0.0,
                    start_mode: 0,
                    start_speed: 1,
                    start_mini: false,
                    embedded_song: None, mini_offset: None,
                },
            };
            Ok(Snapshot {
                levels: HashMap::from([(sha, level)]),
                sounds: HashMap::new(),
                knowledge: k,
            })
        };
        let scan = |baseline: &mut MemoryBaseline| {
            scan_with_reader(
                1,
                baseline,
                &root,
                OutputFormat::Bundle,
                None,
                false,
                false,
                snapshot,
            )
            .unwrap()
            .0
        };
        assert_eq!(scan(&mut baseline).len(), 1);
        let items = crate::library::index(&root, &private, &settings.nickname);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].dir, private);
        assert_eq!(items[0].creator, "TestAuthor");
        assert_eq!(items[0].song_name, "Название трека");
        assert!(items[0].matches("трека example private_42 testauthor"));
        assert!(!items[0].matches("absent"));
        assert!(scan(&mut baseline).is_empty());
        assert!(baseline.notices.iter().any(|s| s.contains("Already saved")));
        assert!(baseline.already_saved.as_deref().unwrap().ends_with(" (private_42)"));
        let file = items[0].files().pop().unwrap();
        std::fs::copy(&file, root.join(file.file_name().unwrap())).unwrap();
        let both = crate::library::index(&root, &private, "");
        assert_eq!(both.len(), 2);
        assert_ne!(both[0].key, both[1].key);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn audio_stops_on_hit_or_level_change_and_waits_only_between_attempts() {
        for hit in [1, 3, 5, 6] {
            let (mut calls, mut pauses) = (0, 0);
            let result = retry_audio(|n| {
                calls += 1;
                Ok((n == hit).then_some(n))
            }, || pauses += 1).unwrap();
            assert_eq!(calls, hit.min(5));
            assert_eq!(pauses, calls - 1);
            assert_eq!(result, (hit <= 5).then_some(hit));
        }
        let mut calls = 0;
        let result = retry_audio::<()>(|n| {
            calls += 1;
            if n == 2 { Err("changed".into()) } else { Ok(None) }
        }, || {});
        assert_eq!(calls, 2);
        assert_eq!(result.unwrap_err(), "changed");
    }

    #[test]
    fn active_selection_ignores_stale_levels_and_exposes_collisions() {
        let mut k = LuauKnowledge::default();
        let level = |name: &str, count| DiscoveredLevel {
            sha: sha256_hex(name.as_bytes()), raw: Vec::new(), buf_addrs: Vec::new(),
            stats: LevelStats { data_version: 9, physics_version: 4, object_count: count,
                song_offset: 0.0, start_mode: 0, start_speed: 1, start_mini: false, embedded_song: None, mini_offset: None },
        };
        let mut levels = vec![level("old", 15252), level("current", 5096)];
        k.meta_by_table.insert(1, ResolvedMeta {
            verified: false, verifier_id: None, thumbnail_id: None,
            id: Some("1478802".into()), name: Some("Spacially Aware".into()), creator_name: None,
            creator_id: 0, difficulty_str: None, difficulty_idx: None, rating: None,
            song_id: 1846698894, object_count: Some(5096), is_official: false,
        });
        assert!(active_candidates(&levels, &k).is_empty());
        k.active_links.push(ActiveLevelLink { config_table_addr: 1, object_count: 5096,
            physics_version: 4, song_offset: 0.0, start_mini: Some(false) });
        assert_eq!(active_candidates(&levels, &k), [levels[1].sha.clone()]);
        levels.push(level("copy", 5096));
        assert_eq!(active_candidates(&levels, &k).len(), 2);
        k.arena_scanned = true;
        levels[1].buf_addrs.push(101);
        levels[2].buf_addrs.push(102);
        k.live_buf_addrs.insert(102);
        assert_eq!(active_candidates(&levels, &k), [levels[2].sha.clone()]);
        k.live_buf_addrs.insert(101);
        assert_eq!(active_candidates(&levels, &k).len(), 2);
        k.closure_buf_to_meta.insert(101, 1);
        assert_eq!(active_candidates(&levels, &k), [levels[1].sha.clone()]);
        k.active_links.clear();
        k.song_by_buffer.insert(101, 1846698894);
        k.level_settings.insert(7, (1846698894, 4, 0.0, false));
        k.link_current_levels(levels.iter());
        assert!(k.active_links.is_empty());
        k.open_levels.insert(7);
        k.song_by_buffer.insert(101, 99);
        k.link_current_levels(levels.iter());
        assert!(k.active_links.is_empty());
        k.song_by_buffer.insert(101, 1846698894);
        k.link_current_levels(levels.iter());
        assert_eq!(active_candidates(&levels, &k), [levels[1].sha.clone()]);
        // A public v9 level has no embedded song. Require its linked metadata
        // and matching playback settings, even when the object count is unique.
        k.active_links.clear();
        k.song_by_buffer.remove(&101);
        k.level_settings.insert(7, (99, 4, 0.0, false));
        k.link_current_levels(levels.iter());
        assert!(k.active_links.is_empty());
        k.level_settings.insert(7, (1846698894, 4, 0.0, false));
        k.link_current_levels(levels.iter());
        assert_eq!(active_candidates(&levels, &k), [levels[1].sha.clone()]);
        k.official_by_buf.insert(102, 1);
        assert_eq!(active_candidates(&levels, &k), [levels[2].sha.clone()]);
    }

    #[test]
    fn retries_incomplete_snapshots_and_keeps_best_pass() {
        let mut counts = [6usize, 951, 7].into_iter();
        let result = select_snapshot(|| {
            let count = counts.next().expect("at most three passes");
            let mut knowledge = LuauKnowledge::default();
            for i in 0..count {
                knowledge.meta_by_table.insert(i, ResolvedMeta {
                    verified: false, verifier_id: None, thumbnail_id: None,
                    id: None, name: None, creator_name: None, creator_id: 0,
                    difficulty_str: None, difficulty_idx: None, rating: None,
                    song_id: 0, object_count: None, is_official: false,
                });
            }
            let level = DiscoveredLevel {
                sha: sha256_hex(b"test"), raw: Vec::new(), buf_addrs: Vec::new(),
                stats: LevelStats { data_version: 7, physics_version: 1, object_count: 5096,
                    song_offset: 0.0, start_mode: 0, start_speed: 1, start_mini: false, embedded_song: None, mini_offset: None },
            };
            Ok(Snapshot { levels: HashMap::from([(level.sha.clone(), level)]),
                sounds: HashMap::new(), knowledge })
        }).unwrap();
        assert_eq!(result.selected, 1);
        assert_eq!(result.attempts.len(), 3);
        assert_eq!(result.best.knowledge.meta_by_table.len(), 951);
    }

    #[test]
    fn preserves_versions_and_recovers_exact_identity() {
        let dir = std::env::temp_dir().join(format!("bb-identity-{}-{}", std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let a = sha256_hex(b"v7");
        let b = sha256_hex(b"v9");
        let first = available_stem(&dir, "1478802", "Spacially Aware", &a, None).unwrap();
        let path = dir.join(format!("{first}.bblvl"));
        std::fs::write(&path, b"preserve").unwrap();
        let second = available_stem(&dir, "1478802", "Spacially Aware", &b, None).unwrap();
        assert_ne!(first, second);
        assert!(second.contains(&b[..8]));
        assert_eq!(std::fs::read(&path).unwrap(), b"preserve");
        let k = LuauKnowledge::default();
        let m = ResolvedMeta {
            verified: false, verifier_id: None, thumbnail_id: None,
            id: Some("1478802".into()), name: Some("Spacially Aware".into()),
            creator_name: Some("GhaztRB".into()), creator_id: 261473971,
            difficulty_str: None, difficulty_idx: None, rating: None,
            song_id: 1846698894, object_count: Some(5096), is_official: false,
        };
        remember_identity(&dir, &a, &m, &k, None).unwrap();
        assert_eq!(read_identity(&dir, &a).unwrap().meta.song_id, m.song_id);
        assert!(read_identity(&dir, &b).is_none());
        let cache = dir.join(".metadata");
        std::fs::copy(cache.join(format!("{a}.json")), cache.join(format!("{b}.json"))).unwrap();
        assert!(read_identity(&dir, &b).is_none());
        for hash in [a,b] { std::fs::remove_file(cache.join(format!("{hash}.json"))).unwrap(); }
        std::fs::remove_dir(cache).unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn deleted_dump_is_eligible_again_but_exclusions_survive() {
        let dir = std::env::temp_dir().join(format!("bb-rescan-{}-{}", std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("test.bin");
        std::fs::write(&path, b"example").unwrap();
        let hash = sha256_hex(b"example");
        let mut baseline = MemoryBaseline { excluded: excluded_hashes(false), ..Default::default() };
        baseline.excluded.insert("skip".into());
        baseline.refresh_files(&dir);
        assert!(baseline.level_hashes.contains(&hash));
        std::fs::remove_file(path).unwrap();
        baseline.refresh_files(&dir);
        assert!(!baseline.level_hashes.contains(&hash));
        assert!(baseline.level_hashes.contains("skip"));
        assert!(baseline.level_hashes.contains(crate::level_format::OFFICIAL_HASHES[0]));
        assert!(excluded_hashes(true).is_empty());
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn distinguishes_missing_song_from_missing_mapping() {
        let map = HashMap::new();
        assert_eq!(load_verified_song_bytes(0, &map).unwrap_err(), "missing_song_id");
        assert_eq!(load_verified_song_bytes(1, &map).unwrap_err(), "no_cache_mapping");
    }

    #[test]
    fn walks_ogg_stream_to_eos() {
        let mut ogg = Vec::new();
        // Page 1 (BOS)
        ogg.extend_from_slice(b"OggS\x00\x02");
        ogg.extend_from_slice(&[0u8; 20]);
        ogg.push(1);
        ogg.push(4);
        ogg.extend_from_slice(b"data");
        // Page 2 (EOS)
        ogg.extend_from_slice(b"OggS\x00\x04");
        ogg.extend_from_slice(&[0u8; 20]);
        ogg.push(1);
        ogg.push(3);
        ogg.extend_from_slice(b"end");
        let total = ogg.len();
        ogg.extend_from_slice(b"TRAILING_JUNK");
        assert_eq!(walk_ogg_stream(&ogg), Some(total));
    }

    #[test]
    fn parses_roblox_asset_ids() {
        assert_eq!(
            parse_roblox_asset_id("rbxassetid://85673026343029"),
            Some(85673026343029)
        );
        assert_eq!(
            parse_roblox_asset_id(
                "https://assetdelivery.roblox.com/v1/asset?id=17331452066&xcachesplit=123"
            ),
            Some(17331452066)
        );
        assert_eq!(parse_roblox_asset_id("rbxassetid://0"), None);
        assert_eq!(parse_roblox_asset_id("not_an_asset"), None);
    }

    #[test]
    fn detects_audio_extensions() {
        let mut ogg = vec![0u8; 32];
        ogg[..4].copy_from_slice(b"OggS");
        assert_eq!(detect_audio_ext(&ogg), Some("ogg"));

        let mut mp3 = vec![0u8; 32];
        mp3[..5].copy_from_slice(b"ID3\x03\x00");
        assert_eq!(detect_audio_ext(&mp3), Some("mp3"));

        let mut wav = vec![0u8; 32];
        wav[..4].copy_from_slice(b"RIFF");
        wav[8..12].copy_from_slice(b"WAVE");
        assert_eq!(detect_audio_ext(&wav), Some("wav"));

        let mut flac = vec![0u8; 32];
        flac[..4].copy_from_slice(b"fLaC");
        assert_eq!(detect_audio_ext(&flac), Some("flac"));
    }

    #[test]
    fn recognizes_751_level_table() {
        let base = 0x1000_0000u64;
        let mut data = vec![0u8; 256];
        data[..4].copy_from_slice(&[5, 48, 1, 0]);
        data[20..24].copy_from_slice(&14u32.to_le_bytes());
        data[24..38].copy_from_slice(b"physicsVersion");
        assert!(chunk_has_luau_tstring_anchor(&data));
        data[48..52].copy_from_slice(&[6, 71, 2, 0]);
        data[52] = 1;
        data[80..88].copy_from_slice(&(base + 96).to_le_bytes());
        data[96..104].copy_from_slice(&(base + 208).to_le_bytes());
        data[108] = 10;
        data[112..120].copy_from_slice(&(base + 160).to_le_bytes());
        data[124] = 5;
        data[160..164].copy_from_slice(&[5, 48, 1, 0]);
        data[180] = 4;
        data[184..188].copy_from_slice(b"data");
        data[208..212].copy_from_slice(&[10, 71, 1, 0]);
        let arena = LuauArena { segments: vec![(base as usize, data)] };
        let mut knowledge = LuauKnowledge::default();
        let buffer = base as usize + 208;
        parse_luau_arena(&arena, &HashSet::from([buffer]), &mut knowledge);
        assert_eq!(knowledge.official_by_buf.get(&buffer), Some(&(base as usize + 48)));
    }

    #[test]
    fn arena_reads_across_fragmented_segments() {
        let mut seg1 = vec![0u8; 64];
        seg1[..4].copy_from_slice(&[5, 48, 1, 0]);
        seg1[20..24].copy_from_slice(&4u32.to_le_bytes());
        seg1[24..28].copy_from_slice(b"name");

        let mut seg2 = vec![0u8; 64];
        seg2[0..8].copy_from_slice(&0x1000_0000u64.to_le_bytes());

        let arena = LuauArena {
            segments: vec![(0x1000_0000, seg1), (0x1002_0000, seg2)],
        };
        assert_eq!(arena.read_tstring(0x1000_0000), Some("name"));
        assert_eq!(
            arena.slice(0x1002_0000, 8),
            Some(&0x1000_0000u64.to_le_bytes()[..])
        );
        // Hole between segments returns None
        assert!(arena.slice(0x1001_0000, 8).is_none());
    }
}
