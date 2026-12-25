//! Measures how long the embedded Tor client takes to start, connect and answer.

use std::time::{Duration, Instant};

use arti_client::{DataStream, StreamPrefs, TorClient, config::TorClientConfigBuilder};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

const HOST: &str = "example.com";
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
    }
    Ok(())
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
