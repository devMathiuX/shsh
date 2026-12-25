use std::{
    fs, io,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::{
    Router,
    extract::{State, WebSocketUpgrade},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use shsh_proto::transport::MAX_FRAME_LEN;
use tokio::{net::TcpListener, sync::Semaphore};

use crate::{
    clock::Clock,
    config::Config,
    connection,
    database::{Database, DatabaseError},
    hub::Hub,
    limits::{Limiter, Subject},
};

/// Frames are small. The default size costs 128 KiB for each connection.
const READ_BUFFER: usize = 4096;
const CLEANING_PERIOD: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Database(#[from] DatabaseError),
    #[error("the database file could not be created: {0}")]
    DatabaseFile(io::Error),
    #[error("the secret file could not be used: {0}")]
    SecretFile(io::Error),
    #[error("the secret file must have exactly 32 bytes")]
    InvalidSecret,
    #[error("the secret file is missing and the database has deleted usernames that need it")]
    MissingSecret,
    #[error("the operating system could not provide random bytes")]
    Random,
}

#[derive(Clone)]
pub struct Server(Arc<Shared>);

pub(crate) struct Shared {
    pub config: Config,
    pub clock: Clock,
    pub limiter: Limiter,
    pub hub: Hub,
    /// How many more connections can be open.
    room: Arc<Semaphore>,
    database: Mutex<Database>,
}

impl Server {
    pub fn new(config: Config, clock: Clock) -> Result<Self, StartError> {
        let (secret, is_new) = load_or_create_secret(&config.secret_file)?;
        create_private(&config.database).map_err(StartError::DatabaseFile)?;
        let database = Database::open(&config.database, secret)?;
        if is_new && database.has_deleted_usernames()? {
            // Going on would let anyone take the deleted names.
            fs::remove_file(&config.secret_file).map_err(StartError::SecretFile)?;
            return Err(StartError::MissingSecret);
        }
        let room = usize::try_from(config.limits.open_connections).unwrap_or(usize::MAX);
        Ok(Self(Arc::new(Shared {
            room: Arc::new(Semaphore::new(room.min(Semaphore::MAX_PERMITS))),
            config,
            clock,
            limiter: Limiter::default(),
            hub: Hub::default(),
            database: Mutex::new(database),
        })))
    }

    /// Serves connections until `shutdown` completes.
    pub async fn run(
        self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> io::Result<()> {
        let cleaner = tokio::spawn(clean_periodically(self.clone()));
        let router = Router::new().route("/v2/ws", get(accept)).with_state(self);
        let result = axum::serve(listener, router)
            .with_graceful_shutdown(shutdown)
            .await;
        cleaner.abort();
        result
    }

    /// Deletes what expired. It also runs once a minute on its own.
    pub async fn clean(&self) -> Result<(), DatabaseError> {
        let now_ms = self.0.clock.now_ms();
        self.0.limiter.prune(now_ms);
        self.0
            .with_database(move |database| database.clean(now_ms))
            .await
    }
}

impl Shared {
    /// Runs database work outside the threads that handle connections.
    pub async fn with_database<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&mut Database) -> T + Send + 'static,
    ) -> T {
        let shared = Arc::clone(self);
        let task = tokio::task::spawn_blocking(move || {
            let mut database = shared
                .database
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            work(&mut database)
        });
        match task.await {
            Ok(value) => value,
            Err(error) => std::panic::resume_unwind(error.into_panic()),
        }
    }
}

async fn accept(State(server): State<Server>, upgrade: WebSocketUpgrade) -> Response {
    let shared = server.0;
    let allowed = shared.limiter.take(
        Subject::NewConnections,
        shared.config.limits.new_connections,
        shared.clock.now_ms(),
    );
    if allowed.is_err() {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Ok(place) = Arc::clone(&shared.room).try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };

    upgrade
        .read_buffer_size(READ_BUFFER)
        .max_message_size(MAX_FRAME_LEN)
        .max_frame_size(MAX_FRAME_LEN)
        .on_upgrade(async move |socket| {
            connection::serve(socket, shared).await;
            drop(place);
        })
}

async fn clean_periodically(server: Server) {
    let mut interval = tokio::time::interval(CLEANING_PERIOD);
    loop {
        interval.tick().await;
        if let Err(error) = server.clean().await {
            eprintln!("cleaning failed: {error}");
        }
    }
}

/// Returns the key and whether it was just created.
fn load_or_create_secret(path: &Path) -> Result<([u8; 32], bool), StartError> {
    match fs::read(path) {
        Ok(bytes) => {
            let secret = bytes.try_into().map_err(|_| StartError::InvalidSecret)?;
            Ok((secret, false))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut secret = [0; 32];
            getrandom::fill(&mut secret).map_err(|_| StartError::Random)?;
            write_private(path, &secret).map_err(StartError::SecretFile)?;
            Ok((secret, true))
        }
        Err(error) => Err(StartError::SecretFile(error)),
    }
}

/// SQLite gives its other files the permissions of this one.
fn create_private(path: &Path) -> io::Result<()> {
    match private_file(path) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(error),
        _ => Ok(()),
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = private_file(path)?;
    io::Write::write_all(&mut file, bytes)?;
    file.sync_all()
}

/// Creates a file that only its owner can read.
fn private_file(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}
