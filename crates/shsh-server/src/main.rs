//! Relay server for Shsh.

#![forbid(unsafe_code)]

use std::{env, error::Error, net::SocketAddr, path::PathBuf, process::ExitCode};

use shsh_server::{
    Server,
    clock::Clock,
    config::{Config, Limits, Rate},
};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("shsh-server: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let data = PathBuf::from(env::var_os("SHSH_DATA_DIR").unwrap_or_else(|| "data".into()));
    let config = Config {
        server_name: env::var("SHSH_SERVER_NAME")
            .map_err(|_| "set SHSH_SERVER_NAME to the public name of the server")?
            .parse()?,
        database: data.join("server.db"),
        secret_file: match env::var_os("SHSH_SECRET_FILE") {
            Some(path) => path.into(),
            None => data.join("deleted-usernames.key"),
        },
        limits: limits()?,
    };
    let address: SocketAddr = env::var("SHSH_LISTEN")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()
        .map_err(|_| "SHSH_LISTEN must be an address and a port")?;

    std::fs::create_dir_all(&data)?;
    let server = Server::new(config, Clock::System)?;
    let listener = TcpListener::bind(address).await?;
    println!("listening on {address}");
    // Open connections end with the process. Clients connect again on their own.
    tokio::select! {
        result = server.run(listener, std::future::pending()) => result?,
        () = stop_requested() => println!("stopping"),
    }
    Ok(())
}

/// The limits that depend on the size of the server.
fn limits() -> Result<Limits, Box<dyn Error>> {
    let defaults = Limits::default();
    let number = |name: &str, default: u32| match env::var(name) {
        Ok(value) => match value.parse() {
            Ok(number) if number > 0 => Ok(number),
            _ => Err(format!("{name} must be a number above 0")),
        },
        Err(_) => Ok(default),
    };
    Ok(Limits {
        open_connections: number("SHSH_MAX_CONNECTIONS", defaults.open_connections)?,
        new_accounts: Rate::per_hour(number(
            "SHSH_NEW_ACCOUNTS_PER_HOUR",
            defaults.new_accounts.burst,
        )?),
        new_mailboxes: Rate::per_hour(number(
            "SHSH_NEW_MAILBOXES_PER_HOUR",
            defaults.new_mailboxes.burst,
        )?),
        ..defaults
    })
}

async fn stop_requested() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
