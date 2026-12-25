//! Where the data of this device is.

use std::{
    fs, io,
    ops::RangeInclusive,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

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
        let files = Self { folder };
        files.create_folder()?;
        Ok(files)
    }

    /// Deleting the account also removes the folder, so it can be needed again.
    pub fn create_folder(&self) -> io::Result<()> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&self.folder)
    }

    pub fn profile(&self) -> PathBuf {
        self.folder.join("profile.db")
    }

    pub fn has_profile(&self) -> bool {
        self.profile().exists()
    }

    /// Where the Tor client keeps what it knows about the network.
    pub fn tor(&self) -> PathBuf {
        self.folder.join("tor")
    }

    /// Deletes every file of the application. The profile and Tor have to be closed.
    pub fn delete_everything(&self) -> io::Result<()> {
        self.delete_profile()?;
        remove_tor(&self.tor())?;
        remove(&self.settings_file())?;
        // If a person keeps something else in it, the folder stays.
        let _ = fs::remove_dir(&self.folder);
        Ok(())
    }

    /// Deletes the profile, which has to be closed.
    pub fn delete_profile(&self) -> io::Result<()> {
        for file in ["profile.db", "profile.db-wal", "profile.db-shm"] {
            remove(&self.folder.join(file))?;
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
        self.create_folder()?;
        fs::write(self.settings_file(), serde_json::to_vec(settings)?)
    }

    fn settings_file(&self) -> PathBuf {
        self.folder.join("settings.json")
    }
}

/// The Tor client closes its files a moment after it is dropped, and Windows does not
/// delete open files.
fn remove_tor(folder: &Path) -> io::Result<()> {
    const ATTEMPTS: u32 = 60;
    let mut result = Ok(());
    for attempt in 0..ATTEMPTS {
        if attempt > 0 {
            thread::sleep(Duration::from_millis(50));
        }
        result = match fs::remove_dir_all(folder) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => return Ok(()),
        };
    }
    result
}

fn remove(file: &Path) -> io::Result<()> {
    match fs::remove_file(file) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}
