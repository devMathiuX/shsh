use std::{net::IpAddr, path::PathBuf};

use shsh_proto::names::ServerName;

#[derive(Clone, Debug)]
pub struct Config {
    /// The public name that clients connect to. It is part of what they sign.
    pub server_name: ServerName,
    pub database: PathBuf,
    /// Key for the hashes of deleted usernames. Keep it away from database backups.
    pub secret_file: PathBuf,
    /// Reverse proxies whose `X-Forwarded-For` header can be believed.
    pub trusted_proxies: Vec<IpAddr>,
    pub limits: Limits,
}

/// How many times something can happen: `burst` at once, refilled over `period_secs`.
#[derive(Clone, Copy, Debug)]
pub struct Rate {
    pub burst: u32,
    pub period_secs: u32,
}

#[derive(Clone, Debug)]
pub struct Limits {
    pub connections_per_ip: Rate,
    pub registrations_per_ip: Rate,
    pub frames_per_connection: Rate,
    pub messages_per_account: Rate,
    pub identities_per_account: Rate,
    pub claims_per_account: Rate,
    pub claims_per_target: Rate,
    pub pending_per_recipient: u32,
    pub pending_per_pair: u32,
    pub persistent_per_pair: u32,
    pub persistent_per_sender: u32,
}

impl Default for Limits {
    fn default() -> Self {
        let per_hour = |burst| Rate {
            burst,
            period_secs: 3600,
        };
        Self {
            connections_per_ip: Rate {
                burst: 20,
                period_secs: 60,
            },
            registrations_per_ip: per_hour(5),
            frames_per_connection: Rate {
                burst: 200,
                period_secs: 4,
            },
            messages_per_account: Rate {
                burst: 60,
                period_secs: 6,
            },
            identities_per_account: per_hour(60),
            claims_per_account: per_hour(60),
            claims_per_target: per_hour(60),
            pending_per_recipient: 5000,
            pending_per_pair: 2000,
            persistent_per_pair: 100,
            persistent_per_sender: 1000,
        }
    }
}
