//! Relay server for Shsh.

#![forbid(unsafe_code)]

use std::{env, error::Error, net::SocketAddr, path::PathBuf, process::ExitCode};

use shsh_server::{
    Server,
    clock::Clock,
    config::{Config, Limits},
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
        trusted_proxies: env::var("SHSH_TRUSTED_PROXIES")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|address| !address.is_empty())
            .map(str::parse)
            .collect::<Result<_, _>>()
            .map_err(|_| "SHSH_TRUSTED_PROXIES must be a list of IP addresses")?,
        limits: Limits::default(),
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
