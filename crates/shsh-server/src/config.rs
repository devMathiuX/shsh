use std::path::PathBuf;

use shsh_proto::names::ServerName;

#[derive(Clone, Debug)]
pub struct Config {
    /// The public name that clients connect to. It is part of what they sign.
    pub server_name: ServerName,
    pub database: PathBuf,
    /// Key for the hashes of deleted usernames. Keep it away from database backups.
    pub secret_file: PathBuf,
    pub limits: Limits,
}

/// How many times something can happen: `burst` at once, refilled over `period_secs`.
#[derive(Clone, Copy, Debug)]
pub struct Rate {
    pub burst: u32,
    pub period_secs: u32,
}

impl Rate {
    pub const fn per_hour(burst: u32) -> Self {
        Self {
            burst,
            period_secs: 3600,
        }
    }
}

/// None of them depends on an address: everyone comes from Tor, whose exits are shared
/// and easy to change.
#[derive(Clone, Debug)]
pub struct Limits {
    // For the whole server.
    pub open_connections: u32,
    pub new_connections: Rate,
    pub new_accounts: Rate,
    pub new_mailboxes: Rate,
    pub new_groups: Rate,

    pub frames_per_connection: Rate,
    /// How often anyone can ask about the same account.
    pub lookups_per_account: Rate,
    /// Past this, whoever asks gets the fallback key.
    pub one_time_keys_per_account: Rate,
    pub requests_per_account: Rate,
    pub pending_requests: u32,
    pub writes_per_mailbox: Rate,
    pub pending_per_mailbox: u32,
    pub persistent_per_mailbox: u32,
    pub writes_per_group: Rate,
    /// Past this, the oldest ones are deleted: someone who is away must not stop the rest.
    pub pending_per_group: u32,
    pub persistent_per_group: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            open_connections: 5000,
            new_connections: Rate {
                burst: 1200,
                period_secs: 60,
            },
            new_accounts: Rate::per_hour(100),
            new_mailboxes: Rate::per_hour(1000),
            new_groups: Rate::per_hour(100),
            frames_per_connection: Rate {
                burst: 200,
                period_secs: 4,
            },
            lookups_per_account: Rate::per_hour(600),
            one_time_keys_per_account: Rate::per_hour(60),
            requests_per_account: Rate::per_hour(20),
            pending_requests: 100,
            writes_per_mailbox: Rate {
                burst: 60,
                period_secs: 6,
            },
            pending_per_mailbox: 2000,
            persistent_per_mailbox: 100,
            writes_per_group: Rate {
                burst: 300,
                period_secs: 10,
            },
            pending_per_group: 5000,
            persistent_per_group: 1000,
        }
    }
}
