//! Who is reading now, so that what arrives reaches them right away.

use std::{
    collections::HashMap,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use shsh_proto::{mailbox::MailboxId, names::Username};
use tokio::sync::mpsc;

/// Losing an event is harmless when the channel is full: the ones already in it make the
/// connection look at the queue again.
const CAPACITY: usize = 16;

#[derive(Clone, Copy, Debug)]
pub enum Event {
    Mail,
    KeysLow(u32),
}

/// Something that one connection at a time can read.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Inbox {
    /// The contact requests of an account.
    Requests(Username),
    Mailbox(MailboxId),
    /// The mailbox of a group, for the reader with this key.
    Group(MailboxId, [u8; 32]),
}

struct Entry {
    id: u64,
    events: mpsc::Sender<Event>,
}

#[derive(Default)]
pub struct Hub {
    next_id: AtomicU64,
    connected: Mutex<HashMap<Inbox, Entry>>,
}

impl Hub {
    /// Registers a connection. The channel of the one it replaces, if any, gets closed.
    pub fn connect(&self, inbox: &Inbox) -> (u64, mpsc::Receiver<Event>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (events, receiver) = mpsc::channel(CAPACITY);
        self.lock().insert(inbox.clone(), Entry { id, events });
        (id, receiver)
    }

    pub fn disconnect(&self, inbox: &Inbox, id: u64) {
        let mut connected = self.lock();
        if connected.get(inbox).is_some_and(|entry| entry.id == id) {
            connected.remove(inbox);
        }
    }

    /// Ends the connection that reads it, if any.
    pub fn end(&self, inbox: &Inbox) {
        self.lock().remove(inbox);
    }

    pub fn notify(&self, inbox: &Inbox, event: Event) {
        if let Some(entry) = self.lock().get(inbox) {
            let _ = entry.events.try_send(event);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Inbox, Entry>> {
        self.connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}
