//! The connection to the server: WebSocket over TLS.

use std::{io, time::Duration};

use futures_util::{SinkExt, StreamExt};
use shsh_proto::{names::ServerName, transport::MAX_FRAME_LEN};
use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{Instant, timeout, timeout_at},
};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{Error, Message, error::TlsError, protocol::WebSocketConfig},
};

const CONNECT_LIMIT: Duration = Duration::from_secs(15);
/// The server sends something every 30 seconds.
const SILENCE_LIMIT: Duration = Duration::from_secs(90);
const SEND_LIMIT: Duration = Duration::from_secs(30);
const EVENTS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkEvent {
    Connected,
    Frame(Vec<u8>),
    /// The last event.
    Closed(Reason),
    /// There is no connection, and it is time to try again.
    Retry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Unreachable,
    /// The certificate is not valid for this server. There is no way to ignore it.
    Untrusted,
    Lost,
}

/// A connection that runs on its own. Dropping it closes it.
pub struct Link {
    frames: mpsc::UnboundedSender<Vec<u8>>,
    events: mpsc::Receiver<LinkEvent>,
    task: JoinHandle<()>,
}

impl Link {
    pub fn open(server: &ServerName) -> Self {
        let (frames, to_send) = mpsc::unbounded_channel();
        let (report, events) = mpsc::channel(EVENTS);
        let address = address(server);
        let task = tokio::spawn(async move {
            let reason = run(&address, to_send, &report).await;
            let _ = report.send(LinkEvent::Closed(reason)).await;
        });
        Self {
            frames,
            events,
            task,
        }
    }

    /// If the connection ended, its last event says so.
    pub fn send(&self, frame: Vec<u8>) {
        let _ = self.frames.send(frame);
    }

    pub async fn next(&mut self) -> LinkEvent {
        self.events
            .recv()
            .await
            .unwrap_or(LinkEvent::Closed(Reason::Lost))
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn address(server: &ServerName) -> String {
    let scheme = if is_plain(server, cfg!(debug_assertions)) {
        "ws"
    } else {
        "wss"
    };
    format!("{scheme}://{server}/v1/ws", server = server.as_str())
}

/// Only a development build, and only on this same device, can do without TLS.
fn is_plain(server: &ServerName, development: bool) -> bool {
    let host = server.as_str().split_once(':').map(|(host, _)| host);
    development && matches!(host, Some("localhost" | "127.0.0.1"))
}

async fn run(
    address: &str,
    mut to_send: mpsc::UnboundedReceiver<Vec<u8>>,
    report: &mpsc::Sender<LinkEvent>,
) -> Reason {
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME_LEN))
        .max_frame_size(Some(MAX_FRAME_LEN));
    let connect = connect_async_with_config(address, Some(config), true);
    let mut socket = match timeout(CONNECT_LIMIT, connect).await {
        Ok(Ok((socket, _))) => socket,
        Ok(Err(error)) if is_untrusted(&error) => return Reason::Untrusted,
        _ => return Reason::Unreachable,
    };
    if report.send(LinkEvent::Connected).await.is_err() {
        return Reason::Lost;
    }

    let mut silent_until = Instant::now() + SILENCE_LIMIT;
    loop {
        tokio::select! {
            message = timeout_at(silent_until, socket.next()) => {
                silent_until = Instant::now() + SILENCE_LIMIT;
                match message {
                    Ok(Some(Ok(Message::Binary(bytes)))) => {
                        let event = LinkEvent::Frame(bytes.to_vec());
                        if report.send(event).await.is_err() {
                            return Reason::Lost;
                        }
                    }
                    Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {
                        // The answer to a ping waits until something is written.
                        if !matches!(timeout(SEND_LIMIT, socket.flush()).await, Ok(Ok(()))) {
                            return Reason::Lost;
                        }
                    }
                    _ => {
                        let _ = timeout(SEND_LIMIT, socket.close(None)).await;
                        return Reason::Lost;
                    }
                }
            }
            frame = to_send.recv() => {
                let Some(frame) = frame else {
                    return Reason::Lost;
                };
                let send = socket.send(Message::Binary(frame.into()));
                if !matches!(timeout(SEND_LIMIT, send).await, Ok(Ok(()))) {
                    return Reason::Lost;
                }
            }
        }
    }
}

fn is_untrusted(error: &Error) -> bool {
    let error = match error {
        Error::Tls(TlsError::Rustls(error)) => Some(&**error),
        Error::Io(error) => tls_error(error),
        _ => None,
    };
    matches!(error, Some(rustls::Error::InvalidCertificate(_)))
}

fn tls_error(error: &io::Error) -> Option<&rustls::Error> {
    error.get_ref()?.downcast_ref()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_local_server_in_development_goes_without_tls() {
        let plain = |name: &str, development| is_plain(&name.parse().unwrap(), development);
        assert!(plain("localhost:8080", true));
        assert!(plain("127.0.0.1:8080", true));
        assert!(!plain("localhost:8080", false));
        assert!(!plain("localhost", true));
        assert!(!plain("chat.example.org:8080", true));
        assert!(!plain("localhost.example.org:8080", true));
    }

    /// Accepts one TLS connection with a certificate that nobody trusts.
    #[tokio::test]
    async fn an_untrusted_certificate_ends_the_connection() {
        use std::sync::Arc;
        use tokio::net::TcpListener;
        use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};

        let certified = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
        let key = certified.signing_key.serialize_der().try_into().unwrap();
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            TlsAcceptor::from(Arc::new(config))
                .accept(stream)
                .await
                .is_ok()
        });

        let (_frames, to_send) = mpsc::unbounded_channel();
        let (report, mut events) = mpsc::channel(1);
        let address = format!("wss://localhost:{port}/v1/ws");
        assert_eq!(run(&address, to_send, &report).await, Reason::Untrusted);
        drop(report);
        assert_eq!(events.recv().await, None);
        assert!(!server.await.unwrap());
    }
}
