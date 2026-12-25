//! Where the data of this device is.

use std::{fs, io, path::PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::texts::Language;

/// What can be known before the password is given.
#[derive(Default, Serialize, Deserialize)]
struct Settings {
    language: Option<Language>,
}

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

    /// Unreadable settings count as none.
    pub fn language(&self) -> Option<Language> {
        let bytes = fs::read(self.settings()).ok()?;
        let settings: Settings = serde_json::from_slice(&bytes).ok()?;
        settings.language
    }

    pub fn save_language(&self, language: Language) -> io::Result<()> {
        let settings = Settings {
            language: Some(language),
        };
        fs::write(self.settings(), serde_json::to_vec(&settings)?)
    }

    fn settings(&self) -> PathBuf {
        self.folder.join("settings.json")
    }
}
