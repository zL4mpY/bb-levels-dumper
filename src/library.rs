use crate::{
    language,
    level_format::{LevelMeta, load_local_index},
};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub root: String,
    pub private: String,
    pub nickname: String,
    pub music: bool,
    pub thumbnails: bool,
    pub auto: bool,
    #[serde(skip)]
    pub russian: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            root: String::new(),
            private: String::new(),
            nickname: String::new(),
            music: true,
            thumbnails: true,
            auto: false,
            russian: false,
        }
    }
}

impl Settings {
    pub fn load(home: &Path) -> Self {
        language::load(home);
        let mut settings: Self = fs::read(home.join(".metadata/settings.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        settings.russian = language::russian();
        settings
    }

    pub fn root(&self, home: &Path) -> PathBuf {
        if self.root.trim().is_empty() {
            home.to_owned()
        } else {
            PathBuf::from(self.root.trim())
        }
    }

    pub fn private(&self, home: &Path) -> PathBuf {
        if self.private.trim().is_empty() {
            self.root(home).join("private")
        } else {
            PathBuf::from(self.private.trim())
        }
    }

    pub fn save(&self, home: &Path) -> io::Result<()> {
        let dirs = [self.root(home), self.private(home)];
        for dir in &dirs {
            if !dir.is_absolute() {
                return Err(io::Error::other(tr!(
                    "Choose an absolute path",
                    "Укажите полный путь"
                )));
            }
            fs::create_dir_all(dir)?;
        }
        let folder = home.join(".metadata");
        fs::create_dir_all(&folder)?;
        let temp = folder.join(format!("settings-{}.tmp", std::process::id()));
        fs::write(&temp, serde_json::to_vec_pretty(self)?)?;
        fs::rename(temp, folder.join("settings.json"))?;
        language::select(home, self.russian)
    }

    pub fn draw(&mut self, ui: &mut egui::Ui, home: &Path) -> Option<(bool, PathBuf)> {
        let mut browse = None;
        ui.horizontal(|ui| {
            ui.label(tr!("Language", "Язык"));
            ui.selectable_value(&mut self.russian, false, "English");
            ui.selectable_value(&mut self.russian, true, "Русский");
        });
        ui.separator();
        ui.checkbox(&mut self.auto, tr!("Auto capture", "Автосохранение"));
        ui.checkbox(
            &mut self.thumbnails,
            tr!("Include thumbnails", "Сохранять обложки"),
        );
        ui.checkbox(&mut self.music, tr!("Include music", "Сохранять музыку"));
        ui.separator();
        ui.label(tr!("Private level author", "Автор приватных уровней"));
        ui.add(
            egui::TextEdit::singleline(&mut self.nickname)
                .hint_text("user")
                .char_limit(64),
        );
        for private in [false, true] {
            let default = if private {
                self.root(home).join("private")
            } else {
                home.to_owned()
            };
            let field = if private {
                &mut self.private
            } else {
                &mut self.root
            };
            ui.label(if private {
                tr!("Private levels", "Приватные уровни")
            } else {
                tr!("Saved levels", "Сохранённые уровни")
            });
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(field)
                        .desired_width(325.)
                        .hint_text(default.display().to_string()),
                );
                if ui.button(tr!("Browse…", "Выбрать…")).clicked() {
                    let initial = if field.trim().is_empty() {
                        default.as_path()
                    } else {
                        Path::new(field.trim())
                    };
                    browse = Some((private, initial.to_owned()));
                }
                if ui.button(tr!("Reset", "Сброс")).clicked() {
                    field.clear();
                }
            });
        }
        ui.weak(tr!(
            "Changing folders does not move existing files.",
            "При смене папок старые файлы остаются на месте."
        ));
        browse
    }
}

pub struct Saved {
    pub dir: PathBuf,
    pub meta: LevelMeta,
    pub key: PathBuf,
    search: String,
}
impl std::ops::Deref for Saved {
    type Target = LevelMeta;
    fn deref(&self) -> &LevelMeta {
        &self.meta
    }
}

pub fn index(root: &Path, private: &Path, nickname: &str) -> Vec<Saved> {
    let mut result = Vec::new();
    let mut dirs = vec![root];
    if root != private
        && (root.canonicalize().ok() != private.canonicalize().ok() || !root.exists())
    {
        dirs.push(private);
    }
    for dir in dirs {
        for mut m in load_local_index(dir) {
            if m.id.contains("private_")
                && matches!(m.creator.as_str(), "" | "Roblox" | "Unknown" | "user")
            {
                m.creator = author(nickname).into();
            }
            let search = format!(
                "{} {} {} {} {} {} {} {}",
                m.id,
                m.name,
                m.creator,
                m.song,
                m.song_name,
                m.verifier.as_deref().unwrap_or(""),
                m.difficulty,
                m.rating
            )
            .to_lowercase();
            result.push(Saved {
                dir: dir.into(),
                key: dir.join(&m.file_stem),
                meta: m,
                search,
            });
        }
    }
    result.sort_by(|a, b| b.captured_at.cmp(&a.captured_at));
    result
}

pub fn author(name: &str) -> &str {
    if name.trim().is_empty() {
        "user"
    } else {
        name.trim()
    }
}

impl Saved {
    pub fn matches(&self, query: &str) -> bool {
        query
            .split_whitespace()
            .all(|term| self.search.contains(term))
    }
    pub fn files(&self) -> Vec<PathBuf> {
        ["bblvl", "bin", "b64", "meta.json"]
            .iter()
            .map(|ext| self.dir.join(format!("{}.{ext}", self.file_stem)))
            .filter(|p| p.is_file())
            .collect()
    }
    pub fn info(&self, ui: &mut egui::Ui) {
        let yes = tr!("Yes", "Да");
        let no = tr!("No", "Нет");
        let m = &self.meta;
        let cover = m
            .thumbnail_base64
            .as_deref()
            .map(|s| {
                crate::level_card::dimensions(s)
                    .map(|(w, h)| format!("{w} × {h}"))
                    .unwrap_or_else(|_| tr!("Invalid", "Ошибка").into())
            })
            .unwrap_or_else(|| no.into());
        let local = Path::new(&m.song_file)
            .file_name()
            .is_some_and(|f| f == m.song_file.as_str() && self.dir.join(f).is_file());
        let audio = if m.has_song {
            tr!("Embedded", "Встроен")
        } else if local {
            tr!("Separate file", "Отдельный файл")
        } else {
            no
        };
        ui.heading(&m.name);
        let value_width = (ui.available_width() - 150.).max(180.);
        egui::Grid::new("info")
            .max_col_width(value_width)
            .striped(true)
            .show(ui, |ui| {
                let mut field = |label: &str, val: String| {
                    ui.strong(label);
                    ui.add(
                        egui::Label::new(if val.is_empty() {
                            "—".to_owned()
                        } else {
                            val
                        })
                        .wrap()
                        .selectable(true),
                    );
                    ui.end_row();
                };
                field("ID", m.id.clone());
                field(tr!("Audio", "Аудио"), audio.into());
                field(tr!("Thumbnail", "Обложка"), cover);
                field(tr!("Author", "Автор"), m.creator.clone());
                field(tr!("Author ID", "ID автора"), m.creator_id.to_string());
                field(
                    tr!("Verified", "Проверен"),
                    if m.verified { yes } else { no }.into(),
                );
                field(
                    tr!("Verifier", "Верификатор"),
                    m.verifier.clone().unwrap_or_default(),
                );
                field(
                    "Verifier ID",
                    m.verifier_id.map(|x| x.to_string()).unwrap_or_default(),
                );
                field(tr!("Difficulty", "Сложность"), m.difficulty.clone());
                field(tr!("Rating", "Рейтинг"), m.rating.clone());
                field(
                    tr!("Stars", "Звёзды"),
                    m.stars.map(|x| x.to_string()).unwrap_or_default(),
                );
                field(tr!("Track", "Трек"), m.song_name.clone());
                field("Song ID", m.song.to_string());
                field(tr!("Audio file", "Аудиофайл"), m.song_file.clone());
                field(tr!("Audio format", "Формат аудио"), m.song_ext.clone());
                field(tr!("Offset", "Смещение"), format!("{} s", m.song_offset));
                field(
                    "Thumbnail ID",
                    m.thumbnail_id.map(|x| x.to_string()).unwrap_or_default(),
                );
                field(tr!("Objects", "Объекты"), m.objects.to_string());
                field(
                    tr!("Data / physics", "Данные / физика"),
                    format!("v{} / v{}", m.data_version, m.physics_version),
                );
                field(
                    tr!("Level size", "Размер уровня"),
                    format!("{:.3} MB", m.size_bytes as f64 / 1e6),
                );
                field(tr!("Source", "Источник"), m.source.clone());
                field(
                    tr!("Captured (Unix)", "Сохранён (Unix)"),
                    m.captured_at.clone(),
                );
                field("SHA-256", m.sha256.clone());
                field("Audio SHA-256", m.song_sha256.clone());
                field(
                    "PNG SHA-256",
                    m.thumbnail_sha256.clone().unwrap_or_default(),
                );
            });
        for p in self.files() {
            ui.label(p.display().to_string());
        }
    }
}
