//! Measures how long the embedded Tor client takes to start, connect and answer.

use std::time::{Duration, Instant};

use arti_client::{DataStream, StreamPrefs, TorClient, config::TorClientConfigBuilder};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use tokio_tungstenite::tungstenite::Error;

const HOST: &str = "example.com";
/// A public site of a possible provider, to learn if it accepts connections from Tor.
const PROVIDER: &str = "debug.fly.dev";
const LIMIT: Duration = Duration::from_secs(120);

type Failure = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let directory = tempfile::tempdir()?;
    for start in ["first start", "second start"] {
        let config = TorClientConfigBuilder::from_directories(
            directory.path().join("state"),
            directory.path().join("cache"),
        )
        .build()?;
        let begin = Instant::now();
        let client = timeout(LIMIT, TorClient::create_bootstrapped(config)).await??;
        println!("{start}: {:.1?}", begin.elapsed());

        for _ in 0..8 {
            let mut circuit = StreamPrefs::new();
            circuit.new_isolation_group();
            let begin = Instant::now();
            match timeout(LIMIT, client.connect_with_prefs((HOST, 80), &circuit)).await {
                Ok(Ok(mut stream)) => {
                    let connected = begin.elapsed();
                    let mut answers = Vec::new();
                    for _ in 0..3 {
                        match timeout(LIMIT, round_trip(&mut stream)).await {
                            Ok(Ok(time)) => answers.push(format!("{time:.2?}")),
                            _ => answers.push("failed".to_owned()),
                        }
                    }
                    println!("  own circuit: {connected:.2?}, answers: {answers:?}");
                }
                Ok(Err(error)) => println!("  own circuit failed: {error}"),
                Err(_) => println!("  own circuit: no answer in {LIMIT:?}"),
            }
        }
        if start == "second start" {
            for _ in 0..6 {
                match timeout(LIMIT, ask_provider(&client)).await {
                    Ok(Ok(answer)) => println!("  {PROVIDER}: {answer}"),
                    Ok(Err(error)) => println!("  {PROVIDER} failed: {error}"),
                    Err(_) => println!("  {PROVIDER}: no answer in {LIMIT:?}"),
                }
            }
        }
    }
    Ok(())
}

/// Connects with TLS and asks for a WebSocket, as Shsh does. The site may not have one,
/// but any answer of its own proves that it did not block the connection.
async fn ask_provider<R: tor_rtcompat::Runtime>(client: &TorClient<R>) -> Result<String, Failure> {
    let mut circuit = StreamPrefs::new();
    circuit.new_isolation_group();
    let stream = client.connect_with_prefs((PROVIDER, 443), &circuit).await?;
    let address = format!("wss://{PROVIDER}/");
    match tokio_tungstenite::client_async_tls(address, stream).await {
        Ok(_) => Ok("WebSocket open".to_owned()),
        Err(Error::Http(answer)) => {
            let server = answer.headers().get("server");
            Ok(format!("status {}, server {server:?}", answer.status()))
        }
        Err(error) => Err(error.into()),
    }
}

/// Asks for something small and waits for the start of the answer.
async fn round_trip(stream: &mut DataStream) -> Result<Duration, Failure> {
    let request = format!("HEAD / HTTP/1.1\r\nHost: {HOST}\r\n\r\n");
    let begin = Instant::now();
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    if stream.read(&mut [0; 4096]).await? == 0 {
        return Err("closed".into());
    }
    Ok(begin.elapsed())
}
