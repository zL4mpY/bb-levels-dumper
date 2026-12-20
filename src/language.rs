use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

// The GUI and its background workers share a single language. CLI starts in English.
static RUSSIAN: AtomicBool = AtomicBool::new(false);

pub fn russian() -> bool {
    RUSSIAN.load(Ordering::Relaxed)
}

fn read(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join(".metadata/language.txt"))
        .is_ok_and(|code| code.trim() == "ru")
}

pub fn load(dir: &Path) {
    RUSSIAN.store(read(dir), Ordering::Relaxed);
}

pub fn select(dir: &Path, russian: bool) -> std::io::Result<()> {
    RUSSIAN.store(russian, Ordering::Relaxed);
    std::fs::create_dir_all(dir.join(".metadata"))?;
    std::fs::write(
        dir.join(".metadata/language.txt"),
        if russian { "ru" } else { "en" },
    )
}

macro_rules! tr {
    ($en:literal, $ru:literal $(,)?) => {
        if $crate::language::russian() {
            $ru
        } else {
            $en
        }
    };
}

macro_rules! tr_fmt {
    ($en:literal, $ru:literal $(, $arg:expr)* $(,)?) => {
        if $crate::language::russian() {
            format!($ru $(, $arg)*)
        } else {
            format!($en $(, $arg)*)
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_default_and_saved_preference() {
        let dir = std::env::temp_dir().join(format!(
            "bb-lang-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        assert!(!read(&dir));
        select(&dir, true).unwrap();
        assert!(read(&dir));
        assert_eq!(tr!("Save", "Сохранить"), "Сохранить");
        select(&dir, false).unwrap();
        assert!(!read(&dir));
        assert_eq!(tr_fmt!("Level {}", "Уровень {}", 5), "Level 5");
        std::fs::write(dir.join(".metadata/language.txt"), "invalid").unwrap();
        assert!(!read(&dir));
        std::fs::remove_file(dir.join(".metadata/language.txt")).unwrap();
        std::fs::remove_dir(dir.join(".metadata")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
