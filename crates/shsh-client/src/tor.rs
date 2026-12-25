//! The Tor client that lives inside the application.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread,
    time::Duration,
};

use arti_client::{
    BootstrapBehavior, DataStream, ErrorKind, HasKind, StreamPrefs, TorClient,
    config::TorClientConfigBuilder,
};
use shsh_proto::names::ServerName;
use tokio::{
    runtime::{self, Runtime},
    sync::Notify,
};
use tor_rtcompat::PreferredRuntime;
use tracing::{Event, Level, Metadata, Subscriber, span};

const HTTPS_PORT: u16 = 443;

type Client = TorClient<PreferredRuntime>;

/// How long to wait for the tasks of Tor when its files are about to be deleted.
const CLOSE_LIMIT: Duration = Duration::from_secs(10);

/// Starts with the first connection. Closing it, or dropping every copy, ends its circuits.
#[derive(Clone)]
pub struct Tor {
    folder: PathBuf,
    state: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    running: Option<Running>,
    /// Whoever still has a copy cannot start it again.
    closed: bool,
}

struct Running {
    client: Arc<Client>,
    runtime: Option<Runtime>,
}

impl Drop for Running {
    /// The client leaves tasks behind that go on by themselves and keep its files open.
    /// They have their own runtime, so that all of them end here.
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// Why Tor cannot be used at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Unavailable,
    /// The network requires something that this version does not have.
    Outdated,
}

impl From<arti_client::Error> for Failure {
    fn from(error: arti_client::Error) -> Self {
        match error.kind() {
            ErrorKind::SoftwareDeprecated => Self::Outdated,
            _ => Self::Unavailable,
        }
    }
}

impl Tor {
    /// Keeps its files in `folder`. Nothing is created until it is needed.
    pub fn new(folder: PathBuf) -> Self {
        Self {
            folder,
            state: Arc::default(),
        }
    }

    /// Starts joining the network, so that it is ready when a connection needs it. If it
    /// fails, whoever connects finds out.
    pub fn prepare(&self) {
        let Ok(client) = self.client() else {
            return;
        };
        let state = self.lock();
        if let Some(runtime) = state.running.as_ref().and_then(|r| r.runtime.as_ref()) {
            runtime.spawn(async move {
                let _ = client.bootstrap().await;
            });
        }
    }

    /// Ends it for every copy, without waiting for what it was doing.
    pub fn close(&self) {
        drop(self.take());
    }

    /// Ends it for every copy, and waits until its files are not in use. A task that is
    /// busy checking what it downloaded can take a moment to stop.
    pub fn close_and_wait(&self) {
        let Some(mut running) = self.take() else {
            return;
        };
        let Some(runtime) = running.runtime.take() else {
            return;
        };
        drop(running);
        // Waiting is not allowed in a thread that runs asynchronous tasks.
        let waiting = thread::spawn(move || runtime.shutdown_timeout(CLOSE_LIMIT));
        let _ = waiting.join();
    }

    fn take(&self) -> Option<Running> {
        let mut state = self.lock();
        state.closed = true;
        state.running.take()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Joins the network, or waits for whoever is already doing it.
    pub async fn start(&self) -> Result<(), Failure> {
        self.client()?.bootstrap().await?;
        Ok(())
    }

    /// Connects through circuits that no other connection uses. Tor resolves the name.
    pub async fn connect(&self, server: &ServerName) -> Result<DataStream, Failure> {
        let mut own_circuit = StreamPrefs::new();
        own_circuit.new_isolation_group();
        let address = host_and_port(server);
        Ok(self
            .client()?
            .connect_with_prefs(address, &own_circuit)
            .await?)
    }

    fn client(&self) -> Result<Arc<Client>, Failure> {
        // Several connections start together, and only one of them can create it.
        let mut state = self.lock();
        if state.closed {
            return Err(Failure::Unavailable);
        }
        if let Some(running) = &state.running {
            return Ok(Arc::clone(&running.client));
        }
        let config = TorClientConfigBuilder::from_directories(
            self.folder.join("state"),
            self.folder.join("cache"),
        )
        .build()
        .map_err(|_| Failure::Unavailable)?;
        let runtime = runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| Failure::Unavailable)?;
        // The client uses the runtime where it is created.
        let entered = runtime.enter();
        let client = TorClient::builder()
            .config(config)
            .bootstrap_behavior(BootstrapBehavior::Manual)
            .create_unbootstrapped();
        drop(entered);
        let client = match client {
            Ok(client) => client,
            Err(error) => {
                runtime.shutdown_background();
                return Err(error.into());
            }
        };
        state.running = Some(Running {
            client: Arc::clone(&client),
            runtime: Some(runtime),
        });
        Ok(client)
    }
}

fn host_and_port(server: &ServerName) -> (&str, u16) {
    let name = server.as_str();
    name.rsplit_once(':')
        .and_then(|(host, port)| Some((host, port.parse().ok()?)))
        .unwrap_or((name, HTTPS_PORT))
}

// `arti-client` ends the whole program seconds after learning that the network no longer
// accepts it, and that would leave the terminal unusable. It only tells the log before.

static END: Notify = Notify::const_new();

/// Listens to the only message of the log that matters. Everything else is discarded.
pub fn watch_for_the_end() {
    // It fails if there is one already, which only happens in tests.
    let _ = tracing::subscriber::set_global_default(EndWatcher);
}

/// Completes when Tor is about to end the program.
pub async fn end_requested() {
    END.notified().await;
}

struct EndWatcher;

impl Subscriber for EndWatcher {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() == Level::ERROR && metadata.target() == "arti_client::protostatus"
    }

    fn event(&self, _: &Event<'_>) {
        END.notify_one();
    }

    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

#[cfg(test)]
mod tests {
    use tokio::time::timeout;

    use super::*;

    #[test]
    fn the_port_is_443_unless_the_name_has_one() {
        let split = |name: &str| {
            let server = name.parse().unwrap();
            let (host, port) = host_and_port(&server);
            (host.to_owned(), port)
        };
        assert_eq!(split("chat.example.org"), ("chat.example.org".into(), 443));
        assert_eq!(
            split("chat.example.org:8443"),
            ("chat.example.org".into(), 8443)
        );
    }

    #[tokio::test]
    async fn only_the_message_about_the_end_is_noticed() {
        tracing::subscriber::with_default(EndWatcher, || {
            tracing::error!(target: "arti_client::client", "something else");
            tracing::warn!(target: "arti_client::protostatus", "something else");
        });
        let moment = Duration::from_millis(50);
        assert!(timeout(moment, end_requested()).await.is_err());
        tracing::subscriber::with_default(EndWatcher, || {
            tracing::error!(target: "arti_client::protostatus", "too old");
        });
        assert!(timeout(moment, end_requested()).await.is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn its_files_can_be_deleted_after_closing_it() {
        let folder = tempfile::tempdir().unwrap();
        let files = crate::files::Files::new(Some(folder.path().join("data"))).unwrap();
        let tor = Tor::new(files.tor());
        // The result depends on the network. What matters is that it was working.
        tor.prepare();
        let _ = timeout(Duration::from_secs(1), tor.start()).await;
        assert!(files.tor().exists());
        tor.close_and_wait();
        files.delete_everything().unwrap();
        assert!(!files.tor().exists());
        // Linux deletes open files, so there it has to be looked for.
        #[cfg(target_os = "linux")]
        {
            let open = std::fs::read_dir("/proc/self/fd").unwrap();
            let paths = open.filter_map(|file| std::fs::read_link(file.ok()?.path()).ok());
            let open: Vec<_> = paths.filter(|path| path.starts_with(files.tor())).collect();
            assert!(open.is_empty(), "still open: {open:?}");
        }
        assert_eq!(tor.start().await, Err(Failure::Unavailable));
        assert!(!files.tor().exists(), "a copy started it again");
    }

    /// Checking what was downloaded can keep a task busy for a while.
    #[tokio::test]
    async fn closing_it_waits_for_a_busy_task() {
        let folder = tempfile::tempdir().unwrap();
        let tor = Tor::new(folder.path().join("tor"));
        tor.client().unwrap();
        let (started, has_started) = std::sync::mpsc::channel();
        let held = Arc::new(());
        let used = Arc::clone(&held);
        let state = tor.lock();
        let runtime = state.running.as_ref().unwrap().runtime.as_ref().unwrap();
        runtime.spawn(async move {
            started.send(()).unwrap();
            thread::sleep(Duration::from_millis(500));
            std::future::pending::<()>().await;
            drop(used);
        });
        drop(state);
        has_started.recv().unwrap();
        tor.close_and_wait();
        assert_eq!(Arc::strong_count(&held), 1);
    }
}
