//! Which accounts are connected, so new messages reach them right away.

use std::{
    collections::HashMap,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use shsh_proto::names::Username;
use tokio::sync::mpsc;

/// Losing an event is harmless when the channel is full: the ones already in it make the
/// connection look at the queue again.
const CAPACITY: usize = 16;

#[derive(Clone, Copy, Debug)]
pub enum Event {
    Mail,
    KeysLow(u32),
}

struct Entry {
    id: u64,
    events: mpsc::Sender<Event>,
}

#[derive(Default)]
pub struct Hub {
    next_id: AtomicU64,
    connected: Mutex<HashMap<Username, Entry>>,
}

impl Hub {
    /// Registers a connection. The channel of the one it replaces, if any, gets closed.
    pub fn connect(&self, username: &Username) -> (u64, mpsc::Receiver<Event>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (events, receiver) = mpsc::channel(CAPACITY);
        self.lock().insert(username.clone(), Entry { id, events });
        (id, receiver)
    }

    pub fn disconnect(&self, username: &Username, id: u64) {
        let mut connected = self.lock();
        if connected.get(username).is_some_and(|entry| entry.id == id) {
            connected.remove(username);
        }
    }

    pub fn notify(&self, username: &Username, event: Event) {
        if let Some(entry) = self.lock().get(username) {
            let _ = entry.events.try_send(event);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Username, Entry>> {
        self.connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}
