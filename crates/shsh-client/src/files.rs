//! Where the data of this device is.

use std::{fs, io, ops::RangeInclusive, path::PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::texts::Language;

/// What can be known before the password is given.
#[derive(Default, Serialize, Deserialize)]
struct Settings {
    language: Option<Language>,
    #[serde(default)]
    auto_lock_minutes: Option<u64>,
}

/// Minutes without using the keyboard before the application locks itself.
const AUTO_LOCK_DEFAULT: u64 = 5;
pub const AUTO_LOCK_RANGE: RangeInclusive<u64> = 1..=60;

pub struct Files {
    folder: PathBuf,
}

impl Files {
    /// Uses `folder`, or the usual one of the system, and creates it if needed.
    pub fn new(folder: Option<PathBuf>) -> io::Result<Self> {
        let folder = match folder {
            Some(folder) => folder,
            None => ProjectDirs::from("", "", "shsh")
                .map(|dirs| dirs.data_local_dir().to_owned())
                .ok_or_else(|| io::Error::other("there is no folder for the data"))?,
        };
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&folder)?;
        Ok(Self { folder })
    }

    pub fn profile(&self) -> PathBuf {
        self.folder.join("profile.db")
    }

    pub fn has_profile(&self) -> bool {
        self.profile().exists()
    }

    /// Deletes a profile that the server never registered, so nothing else knows it.
    pub fn delete_unregistered_profile(&self) -> io::Result<()> {
        for file in ["profile.db", "profile.db-wal", "profile.db-shm"] {
            match fs::remove_file(self.folder.join(file)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
        }
        Ok(())
    }

    pub fn language(&self) -> Option<Language> {
        self.settings().language
    }

    pub fn save_language(&self, language: Language) -> io::Result<()> {
        self.save(&Settings {
            language: Some(language),
            ..self.settings()
        })
    }

    /// The file is not protected, so a value out of range counts as none.
    pub fn auto_lock_minutes(&self) -> u64 {
        self.settings()
            .auto_lock_minutes
            .filter(|minutes| AUTO_LOCK_RANGE.contains(minutes))
            .unwrap_or(AUTO_LOCK_DEFAULT)
    }

    pub fn save_auto_lock_minutes(&self, minutes: u64) -> io::Result<()> {
        self.save(&Settings {
            auto_lock_minutes: Some(minutes),
            ..self.settings()
        })
    }

    /// Unreadable settings count as none.
    fn settings(&self) -> Settings {
        fs::read(self.settings_file())
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    fn save(&self, settings: &Settings) -> io::Result<()> {
        fs::write(self.settings_file(), serde_json::to_vec(settings)?)
    }

    fn settings_file(&self) -> PathBuf {
        self.folder.join("settings.json")
    }
}
