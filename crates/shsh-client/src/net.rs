//! The connections to the server: WebSocket over TLS, through Tor.

use std::{collections::HashMap, io, time::Duration};

use futures_util::{SinkExt, StreamExt};
use shsh_core::engine::LinkId;
use shsh_proto::{names::ServerName, transport::MAX_FRAME_LEN};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::mpsc,
    task::JoinHandle,
    time::{Instant, timeout, timeout_at},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, client_async_tls_with_config,
    tungstenite::{Error, Message, error::TlsError, protocol::WebSocketConfig},
};

use crate::tor::{Failure, Tor};

/// The first time, Tor has to download the list of its relays.
const TOR_LIMIT: Duration = Duration::from_secs(120);
/// Building a circuit usually takes a second, but some attempts are much slower.
const CONNECT_LIMIT: Duration = Duration::from_secs(60);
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// There is no way into the Tor network. Nothing connects without it.
    NoTor,
    /// The Tor network does not accept this version anymore.
    OldTor,
    Unreachable,
    /// The certificate is not valid for this server. There is no way to ignore it.
    Untrusted,
    Lost,
}

/// Which connection something is about. There is no engine yet for the one that checks
/// whether a server exists.
pub type Owner = Option<LinkId>;

/// The connections that are open, each one with its own circuit.
pub struct Links {
    open: HashMap<Owner, Link>,
    report: mpsc::Sender<(Owner, LinkEvent)>,
    events: mpsc::Receiver<(Owner, LinkEvent)>,
}

/// A connection that runs on its own. Dropping it closes it.
struct Link {
    frames: mpsc::UnboundedSender<Vec<u8>>,
    task: JoinHandle<()>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Default for Links {
    fn default() -> Self {
        let (report, events) = mpsc::channel(EVENTS);
        Self {
            open: HashMap::new(),
            report,
            events,
        }
    }
}

impl Links {
    pub fn open(&mut self, owner: Owner, server: &ServerName, tor: &Tor) {
        let (frames, to_send) = mpsc::unbounded_channel();
        let report = Report {
            owner,
            events: self.report.clone(),
        };
        let (server, tor) = (server.clone(), tor.clone());
        let task = tokio::spawn(async move {
            let reason = match connect(&server, &tor, cfg!(debug_assertions)).await {
                Ok(socket) => run(socket, to_send, &report).await,
                Err(reason) => reason,
            };
            let _ = report.send(LinkEvent::Closed(reason)).await;
        });
        self.open.insert(owner, Link { frames, task });
    }

    /// If the connection ended, its last event says so.
    pub fn send(&self, owner: Owner, frame: Vec<u8>) {
        if let Some(link) = self.open.get(&owner) {
            let _ = link.frames.send(frame);
        }
    }

    pub fn close(&mut self, owner: Owner) {
        self.open.remove(&owner);
    }

    /// Closes all of them, and forgets what had arrived.
    pub fn close_all(&mut self) {
        *self = Self::default();
    }

    /// Waits for something to happen in any connection. There can still be events of one
    /// that was just closed.
    pub async fn next(&mut self) -> (Owner, LinkEvent) {
        match self.events.recv().await {
            Some(event) => event,
            // It cannot happen, because `report` keeps the channel open.
            None => std::future::pending().await,
        }
    }
}

struct Report {
    owner: Owner,
    events: mpsc::Sender<(Owner, LinkEvent)>,
}

impl Report {
    async fn send(&self, event: LinkEvent) -> Result<(), Reason> {
        let result = self.events.send((self.owner, event)).await;
        result.map_err(|_| Reason::Lost)
    }
}

/// Whether this server is only for development, so nobody has to be kept from relating
/// the connections.
pub fn is_local(server: &ServerName) -> bool {
    is_plain(server, cfg!(debug_assertions))
}

/// Only a development build, and only on this same device, can do without TLS.
fn is_plain(server: &ServerName, development: bool) -> bool {
    let host = server.as_str().split_once(':').map(|(host, _)| host);
    development && matches!(host, Some("localhost" | "127.0.0.1"))
}

trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

type Socket = WebSocketStream<MaybeTlsStream<Box<dyn Stream>>>;

/// This is the only place that opens connections. All of them go through Tor, except to
/// a server on this same device while developing.
async fn connect(server: &ServerName, tor: &Tor, development: bool) -> Result<Socket, Reason> {
    if is_plain(server, development) {
        let open = async {
            let stream = TcpStream::connect(server.as_str())
                .await
                .map_err(|_| Reason::Unreachable)?;
            greet("ws", server, Box::new(stream)).await
        };
        return timeout(CONNECT_LIMIT, open)
            .await
            .unwrap_or(Err(Reason::Unreachable));
    }

    match timeout(TOR_LIMIT, tor.start()).await {
        Ok(Ok(())) => {}
        Ok(Err(Failure::Outdated)) => return Err(Reason::OldTor),
        Ok(Err(Failure::Unavailable)) | Err(_) => return Err(Reason::NoTor),
    }
    let open = async {
        let stream = tor.connect(server).await.map_err(|_| Reason::Unreachable)?;
        greet("wss", server, Box::new(stream)).await
    };
    timeout(CONNECT_LIMIT, open)
        .await
        .unwrap_or(Err(Reason::Unreachable))
}

/// Starts TLS, if the scheme has it, and the WebSocket.
async fn greet(
    scheme: &str,
    server: &ServerName,
    stream: Box<dyn Stream>,
) -> Result<Socket, Reason> {
    let address = format!("{scheme}://{}/v2/ws", server.as_str());
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME_LEN))
        .max_frame_size(Some(MAX_FRAME_LEN));
    match client_async_tls_with_config(address, stream, Some(config), None).await {
        Ok((socket, _)) => Ok(socket),
        Err(error) if is_untrusted(&error) => Err(Reason::Untrusted),
        Err(_) => Err(Reason::Unreachable),
    }
}

async fn run(
    mut socket: Socket,
    mut to_send: mpsc::UnboundedReceiver<Vec<u8>>,
    report: &Report,
) -> Reason {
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

        let name = format!("localhost:{port}").parse().unwrap();
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let result = greet("wss", &name, Box::new(stream)).await;
        assert_eq!(result.err(), Some(Reason::Untrusted));
        assert!(!server.await.unwrap());
    }

    #[tokio::test]
    async fn without_tor_nothing_connects() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap().to_string().parse().unwrap();
        // Tor cannot keep its files where there is already something else.
        let blocked = tempfile::NamedTempFile::new().unwrap();
        let tor = Tor::new(blocked.path().to_owned());

        let result = connect(&server, &tor, false).await;
        assert_eq!(result.err(), Some(Reason::NoTor));
        let moment = Duration::from_millis(200);
        assert!(timeout(moment, listener.accept()).await.is_err());
        // The same server does get a connection when it is allowed.
        let (_, accepted) = tokio::join!(
            timeout(moment, connect(&server, &tor, true)),
            timeout(moment, listener.accept())
        );
        assert!(accepted.is_ok());
    }
}
