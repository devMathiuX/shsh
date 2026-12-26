//! The encrypted local database.
//!
//! Only random or sequential identifiers are stored in the clear. Everything else is
//! sealed, with the kind of record and its identifiers as associated data, so records
//! cannot be swapped.

use std::{
    fs::{self, OpenOptions},
    path::Path,
};

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use secrecy::SecretString;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use shsh_proto::{
    IdentityKeys, SignedKey,
    content::{MessageId, Text},
    group::GroupId,
    mailbox::{MailboxAddress, Secret},
    names::{ServerName, Username},
    signing,
};
use vodozemac::olm::{Account, AccountPickle};
use zeroize::Zeroizing;

use crate::{
    Error, Result,
    group_chat::GroupRecord,
    group_invites::Invitation,
    mailbox::OwnMailbox,
    privacy::{Order, Shared},
    session::StoredSession,
    vault::{SealKey, WrappedMasterKey},
};

const SCHEMA_VERSION: i64 = 5;
/// The version that 0.1.0 creates. New databases also start with it and are then updated,
/// so that both end up the same.
const FIRST_VERSION: i64 = 4;
const SCHEMA: &str = "
CREATE TABLE vault (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    salt BLOB NOT NULL,
    memory_kib INTEGER NOT NULL,
    iterations INTEGER NOT NULL,
    parallelism INTEGER NOT NULL,
    wrapped_key BLOB NOT NULL
) STRICT;
CREATE TABLE account (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    sealed BLOB NOT NULL
) STRICT;
CREATE TABLE contacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_key BLOB NOT NULL,
    sealed BLOB NOT NULL
) STRICT;
CREATE TABLE sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    contact_id INTEGER NOT NULL REFERENCES contacts (id),
    sealed BLOB NOT NULL
) STRICT;
CREATE INDEX sessions_by_contact ON sessions (contact_id);
CREATE TABLE messages (
    position INTEGER PRIMARY KEY AUTOINCREMENT,
    contact_id INTEGER NOT NULL REFERENCES contacts (id),
    message_id BLOB NOT NULL,
    sealed BLOB NOT NULL,
    UNIQUE (contact_id, message_id)
) STRICT;
CREATE TABLE seen_messages (
    contact_id INTEGER NOT NULL REFERENCES contacts (id),
    message_id BLOB NOT NULL,
    PRIMARY KEY (contact_id, message_id)
) STRICT, WITHOUT ROWID;
CREATE TABLE seen_deliveries (
    contact_id INTEGER NOT NULL REFERENCES contacts (id),
    delivery_id BLOB NOT NULL,
    PRIMARY KEY (contact_id, delivery_id)
) STRICT, WITHOUT ROWID;
CREATE TABLE outbox (
    position INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_id BLOB NOT NULL UNIQUE,
    sealed BLOB NOT NULL
) STRICT;
";
/// What each version changed, from the one after [`FIRST_VERSION`]. Once a version was
/// published, its step cannot change.
const UPDATES: [&str; 1] = ["
CREATE TABLE groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_key BLOB NOT NULL,
    sealed BLOB NOT NULL
) STRICT;
CREATE TABLE invitations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sealed BLOB NOT NULL
) STRICT;
CREATE TABLE group_items (
    position INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id INTEGER NOT NULL REFERENCES groups (id),
    kind INTEGER NOT NULL,
    item_id BLOB NOT NULL,
    sealed BLOB NOT NULL,
    UNIQUE (group_id, kind, item_id)
) STRICT;
"];

/// Something that belongs to a group, sealed with the key of its chat.
pub trait Item: Serialize + DeserializeOwned {
    /// Stored in the clear, so it cannot change once a version was published.
    const KIND: i64;
}

pub struct AccountRecord {
    pub server: ServerName,
    pub username: Username,
    pub account: Account,
    /// The current fallback key, while the server has not confirmed that it has it.
    pub unconfirmed_fallback: Option<SignedKey>,
    /// The keys that requests for this account are sealed with: the current one, which
    /// goes with the current fallback key, and the one before.
    pub sealing_keys: Vec<Secret>,
    pub status: AccountStatus,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
pub struct AccountStatus {
    /// Whether the server confirmed the registration.
    pub registered: bool,
    /// When the server last confirmed a fallback key.
    pub fallback_confirmed_at_ms: Option<u64>,
    /// Whether the person decided to delete the account.
    pub leaving: bool,
}

/// How far the introduction between two people went.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Introduction {
    RequestSent,
    RequestReceived,
    Accepted,
    Rejected,
}

#[derive(Serialize, Deserialize)]
pub struct ContactRecord {
    pub username: Username,
    /// The pinned identity. Only comparing the code again can replace it.
    pub keys: IdentityKeys,
    pub introduction: Introduction,
    pub blocked: bool,
    /// Whether a person confirmed that they compared the code of `keys`.
    pub verified: bool,
    /// The last identity the server gave for this name, once it differed from `keys`.
    pub changed_keys: Option<IdentityKeys>,
    /// Messages discarded because they were encrypted with `changed_keys`.
    pub discarded: u32,
    pub unread: u32,
    pub last_sent_seq: u64,
    /// Orders this contact's sessions by last use.
    pub session_clock: u64,
    /// Messages received whose receipt was not written yet.
    pub receipts_due: Vec<MessageId>,
    /// Whether something unreadable arrived since the last new session.
    pub needs_reset: bool,
    pub last_reset_ms: Option<u64>,
    /// Whether they deleted their account.
    pub gone: bool,
    pub last_received_seq: u64,
    /// Messages of the contact up to this sequence number were deleted.
    pub cleared_up_to: u64,
    /// The number that the last message got on the screen. It never goes back, so that
    /// a number always means the same message.
    pub last_number: u64,
    /// Orders that the contact did not confirm, oldest first.
    pub orders: Vec<Order>,
    /// Orders of the contact that were carried out and not confirmed yet.
    pub confirmations_due: Vec<MessageId>,
    /// After how many seconds new messages expire.
    pub expiry: Shared<Option<u32>>,
    /// Whether new messages stay only in memory.
    pub temporary: Shared<bool>,
    /// Where they write to this account: at most one in use, and the ones that the server
    /// still has to delete.
    pub mailboxes: Vec<OwnMailbox>,
    /// Where this account writes to them. Only they can say it.
    pub address: Option<MailboxAddress>,
}

/// How far a message of this account went.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Delivery {
    /// The server did not confirm that it has it.
    Pending,
    /// The server has it since `at_ms`, or had it.
    Sent { at_ms: u64 },
    /// The other client answered that it has it. It does not mean that anyone read it.
    Delivered,
    /// The account of the contact does not exist anymore.
    Failed,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct MessageRecord {
    pub number: u64,
    /// `None` if the contact wrote it.
    pub delivery: Option<Delivery>,
    pub seq: u64,
    pub sent_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub text: Text,
}

#[derive(Serialize, Deserialize)]
pub struct OutboxRecord {
    pub recipient: Username,
    pub olm_type: u8,
    pub ciphertext: Vec<u8>,
    /// Whether it is an order, which the server keeps until it is collected.
    pub persistent: bool,
    /// Whether it goes to the requests of the recipient and not to their mailbox.
    pub request: bool,
    /// The message it carries, if it is one that is shown.
    pub message: Option<OutboxMessage>,
}

#[derive(Serialize, Deserialize)]
pub struct OutboxMessage {
    pub contact_id: i64,
    pub id: MessageId,
    pub seq: u64,
    pub expires_at_ms: Option<u64>,
}

pub struct Store {
    connection: Connection,
    master: SealKey,
}

impl Store {
    pub fn create(path: &Path, password: &SecretString, account: &AccountRecord) -> Result<Self> {
        let (vault, master) = WrappedMasterKey::create(password)?;
        // `create_new` fails if the file exists, so a database is never overwritten.
        private_file_options().open(path)?;

        let result = Self::initialize(path, &vault, master, account);
        if result.is_err() {
            // The file was created above and has no data worth keeping.
            let _ = fs::remove_file(path);
        }
        result
    }

    fn initialize(
        path: &Path,
        vault: &WrappedMasterKey,
        master: SealKey,
        account: &AccountRecord,
    ) -> Result<Self> {
        let mut store = Self {
            connection: connect(path)?,
            master,
        };
        store.transaction(|records| {
            records.connection.execute_batch(SCHEMA)?;
            records.update(FIRST_VERSION)?;
            records.connection.execute(
                "INSERT INTO vault VALUES (1, ?1, ?2, ?3, ?4, ?5)",
                params![
                    vault.salt,
                    vault.memory_kib,
                    vault.iterations,
                    vault.parallelism,
                    vault.wrapped
                ],
            )?;
            records.save_account(account)
        })?;
        Ok(store)
    }

    pub fn open(path: &Path, password: &SecretString) -> Result<Self> {
        restrict_permissions(path)?;
        let connection = connect(path)?;
        let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if !(FIRST_VERSION..=SCHEMA_VERSION).contains(&version) {
            return Err(Error::UnsupportedDatabase);
        }

        let master = read_vault(&connection)?.unlock(password)?;
        let mut store = Self { connection, master };
        if version < SCHEMA_VERSION {
            store.transaction(|records| records.update(version))?;
        }
        Ok(store)
    }

    pub fn check_password(&self, password: &SecretString) -> Result<()> {
        read_vault(&self.connection)?.unlock(password).map(drop)
    }

    /// Without the wrapped keys, nobody can read the rest, whatever the password.
    pub fn destroy_keys(&mut self) -> Result<()> {
        self.transaction(|records| {
            records.connection.execute_batch(
                "DELETE FROM vault; UPDATE contacts SET chat_key = x''; DELETE FROM account; DELETE FROM group_items; DELETE FROM groups; DELETE FROM invitations;",
            )?;
            Ok(())
        })
    }

    /// Runs `work` completely or not at all.
    pub fn transaction<T>(&mut self, work: impl FnOnce(&Records<'_>) -> Result<T>) -> Result<T> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let value = work(&Records {
            connection: &transaction,
            master: &self.master,
        })?;
        transaction.commit()?;
        self.truncate_log();
        Ok(value)
    }

    /// Empties the write-ahead log. It keeps old versions of changed records, such as
    /// session states whose keys were already used, and deleted ones.
    fn truncate_log(&self) {
        // The change is already saved, so a failure here must not look like it was lost.
        // The next transaction tries again.
        let _ = self
            .connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    }
}

/// Access to the records inside a transaction.
pub struct Records<'a> {
    connection: &'a Connection,
    master: &'a SealKey,
}

impl Records<'_> {
    /// Brings a database of an older version up to date.
    fn update(&self, from: i64) -> Result<()> {
        for (version, step) in (FIRST_VERSION + 1..).zip(UPDATES) {
            if version > from {
                self.connection.execute_batch(step)?;
            }
        }
        self.connection
            .pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(())
    }

    pub fn account(&self) -> Result<AccountRecord> {
        let sealed: Vec<u8> =
            self.connection
                .query_row("SELECT sealed FROM account", [], |row| row.get(0))?;
        let bytes = self.master.open(&context("account", &[])?, &sealed)?;
        let (server, username, pickle, unconfirmed_fallback, sealing_keys, status): (
            ServerName,
            Username,
            AccountPickle,
            Option<SignedKey>,
            Vec<Secret>,
            AccountStatus,
        ) = serde_json::from_slice(&bytes).map_err(|_| Error::CorruptDatabase)?;
        Ok(AccountRecord {
            server,
            username,
            account: Account::from_pickle(pickle),
            unconfirmed_fallback,
            sealing_keys,
            status,
        })
    }

    pub fn save_account(&self, account: &AccountRecord) -> Result<()> {
        let value = (
            &account.server,
            &account.username,
            account.account.pickle(),
            &account.unconfirmed_fallback,
            &account.sealing_keys,
            &account.status,
        );
        // Olm states need a self-describing format, which `postcard` is not.
        let bytes = Zeroizing::new(serde_json::to_vec(&value).map_err(|_| Error::Encryption)?);
        let sealed = self.master.seal(&context("account", &[])?, &bytes)?;
        self.connection.execute(
            "INSERT INTO account VALUES (1, ?1) ON CONFLICT (id) DO UPDATE SET sealed = ?1",
            [sealed],
        )?;
        Ok(())
    }

    pub fn contacts(&self) -> Result<Vec<(i64, ContactRecord)>> {
        let mut statement = self
            .connection
            .prepare("SELECT id, sealed FROM contacts ORDER BY id")?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.map(|row| {
            let (id, sealed): (i64, Vec<u8>) = row?;
            let contact = open_record(self.master, &id_context("contact", id)?, &sealed)?;
            Ok((id, contact))
        })
        .collect()
    }

    /// Names are encrypted, so finding one means opening every contact.
    pub fn contact(&self, username: &Username) -> Result<(i64, ContactRecord)> {
        self.contacts()?
            .into_iter()
            .find(|(_, contact)| contact.username == *username)
            .ok_or(Error::UnknownContact)
    }

    pub fn insert_contact(&self, contact: &ContactRecord) -> Result<()> {
        // The identifier is part of the associated data, so it has to exist first.
        self.connection.execute(
            "INSERT INTO contacts (chat_key, sealed) VALUES (x'', x'')",
            [],
        )?;
        let id = self.connection.last_insert_rowid();
        self.change_chat_key(id)?;
        self.save_contact(id, contact)
    }

    /// Replaces the key of a chat, and encrypts what is left in it with the new one.
    pub fn change_chat_key(&self, contact_id: i64) -> Result<()> {
        let messages = self.messages(contact_id)?;
        let context = id_context("chat-key", contact_id)?;
        let chat_key = self.master.wrap(&context, &SealKey::generate()?)?;
        self.connection.execute(
            "UPDATE contacts SET chat_key = ?2 WHERE id = ?1",
            params![contact_id, chat_key],
        )?;
        for (id, message) in &messages {
            self.save_message(contact_id, id, message)?;
        }
        Ok(())
    }

    pub fn save_contact(&self, id: i64, contact: &ContactRecord) -> Result<()> {
        let sealed = seal_record(self.master, &id_context("contact", id)?, contact)?;
        self.connection.execute(
            "UPDATE contacts SET sealed = ?2 WHERE id = ?1",
            params![id, sealed],
        )?;
        Ok(())
    }

    pub fn sessions(&self, contact_id: i64) -> Result<Vec<(i64, StoredSession)>> {
        let mut statement = self
            .connection
            .prepare("SELECT id, sealed FROM sessions WHERE contact_id = ?1")?;
        let rows = statement.query_map([contact_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.map(|row| {
            let (id, sealed): (i64, Vec<u8>) = row?;
            let bytes = self
                .master
                .open(&session_context(contact_id, id)?, &sealed)?;
            Ok((id, StoredSession::from_bytes(&bytes)?))
        })
        .collect()
    }

    pub fn insert_session(&self, contact_id: i64, session: &StoredSession) -> Result<()> {
        self.connection.execute(
            "INSERT INTO sessions (contact_id, sealed) VALUES (?1, x'')",
            [contact_id],
        )?;
        self.save_session(contact_id, self.connection.last_insert_rowid(), session)
    }

    pub fn save_session(&self, contact_id: i64, id: i64, session: &StoredSession) -> Result<()> {
        let sealed = self
            .master
            .seal(&session_context(contact_id, id)?, &session.to_bytes()?)?;
        self.connection.execute(
            "UPDATE sessions SET sealed = ?2 WHERE id = ?1",
            params![id, sealed],
        )?;
        Ok(())
    }

    pub fn delete_session(&self, id: i64) -> Result<()> {
        self.connection
            .execute("DELETE FROM sessions WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn delete_sessions(&self, contact_id: i64) -> Result<()> {
        self.connection
            .execute("DELETE FROM sessions WHERE contact_id = ?1", [contact_id])?;
        Ok(())
    }

    pub fn messages(&self, contact_id: i64) -> Result<Vec<(MessageId, MessageRecord)>> {
        let mut statement = self.connection.prepare(
            "SELECT message_id, sealed FROM messages WHERE contact_id = ?1 ORDER BY position",
        )?;
        let rows = statement
            .query_map([contact_id], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<(MessageId, Vec<u8>)>>>()?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let chat_key = self.chat_key(contact_id)?;
        rows.into_iter()
            .map(|(id, sealed)| {
                let message = open_record(&chat_key, &message_context(contact_id, &id)?, &sealed)?;
                Ok((id, message))
            })
            .collect()
    }

    pub fn insert_message(
        &self,
        contact_id: i64,
        id: &MessageId,
        message: &MessageRecord,
    ) -> Result<()> {
        let chat_key = self.chat_key(contact_id)?;
        let sealed = seal_record(&chat_key, &message_context(contact_id, id)?, message)?;
        self.connection.execute(
            "INSERT INTO messages (contact_id, message_id, sealed) VALUES (?1, ?2, ?3)",
            params![contact_id, id, sealed],
        )?;
        Ok(())
    }

    pub fn delete_message(&self, contact_id: i64, id: &MessageId) -> Result<()> {
        self.connection.execute(
            "DELETE FROM messages WHERE contact_id = ?1 AND message_id = ?2",
            params![contact_id, id],
        )?;
        Ok(())
    }

    pub fn message(&self, contact_id: i64, id: &MessageId) -> Result<Option<MessageRecord>> {
        let sealed: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT sealed FROM messages WHERE contact_id = ?1 AND message_id = ?2",
                params![contact_id, id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(sealed) = sealed else {
            return Ok(None);
        };
        let context = message_context(contact_id, id)?;
        open_record(&self.chat_key(contact_id)?, &context, &sealed).map(Some)
    }

    pub fn save_message(
        &self,
        contact_id: i64,
        id: &MessageId,
        message: &MessageRecord,
    ) -> Result<()> {
        let context = message_context(contact_id, id)?;
        let sealed = seal_record(&self.chat_key(contact_id)?, &context, message)?;
        self.connection.execute(
            "UPDATE messages SET sealed = ?3 WHERE contact_id = ?1 AND message_id = ?2",
            params![contact_id, id, sealed],
        )?;
        Ok(())
    }

    /// Returns `false` if the message had already been processed.
    pub fn mark_message_seen(&self, contact_id: i64, id: &MessageId) -> Result<bool> {
        let inserted = self.connection.execute(
            "INSERT OR IGNORE INTO seen_messages VALUES (?1, ?2)",
            params![contact_id, id],
        )?;
        Ok(inserted == 1)
    }

    pub fn is_delivery_seen(&self, contact_id: i64, id: &[u8; 16]) -> Result<bool> {
        let found = self
            .connection
            .query_row(
                "SELECT 1 FROM seen_deliveries WHERE contact_id = ?1 AND delivery_id = ?2",
                params![contact_id, id],
                |_| Ok(()),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn mark_delivery_seen(&self, contact_id: i64, id: &[u8; 16]) -> Result<()> {
        self.connection.execute(
            "INSERT OR IGNORE INTO seen_deliveries VALUES (?1, ?2)",
            params![contact_id, id],
        )?;
        Ok(())
    }

    pub fn outbox(&self) -> Result<Vec<([u8; 16], OutboxRecord)>> {
        let mut statement = self
            .connection
            .prepare("SELECT delivery_id, sealed FROM outbox ORDER BY position")?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.map(|row| {
            let (id, sealed): ([u8; 16], Vec<u8>) = row?;
            let record = open_record(self.master, &context("outbox", &[&id])?, &sealed)?;
            Ok((id, record))
        })
        .collect()
    }

    pub fn insert_outbox(&self, id: &[u8; 16], record: &OutboxRecord) -> Result<()> {
        let sealed = seal_record(self.master, &context("outbox", &[id])?, record)?;
        self.connection.execute(
            "INSERT INTO outbox (delivery_id, sealed) VALUES (?1, ?2)",
            params![id, sealed],
        )?;
        Ok(())
    }

    /// Removes a pending message and returns what it was, if it was still there.
    pub fn take_outbox(&self, id: &[u8; 16]) -> Result<Option<OutboxRecord>> {
        let sealed: Option<Vec<u8>> = self
            .connection
            .query_row(
                "DELETE FROM outbox WHERE delivery_id = ?1 RETURNING sealed",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        sealed
            .map(|sealed| open_record(self.master, &context("outbox", &[id])?, &sealed))
            .transpose()
    }

    pub fn groups(&self) -> Result<Vec<(i64, GroupRecord)>> {
        let mut statement = self
            .connection
            .prepare("SELECT id, sealed FROM groups ORDER BY id")?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.map(|row| {
            let (id, sealed): (i64, Vec<u8>) = row?;
            let group = open_json(self.master, &id_context("group", id)?, &sealed)?;
            Ok((id, group))
        })
        .collect()
    }

    pub fn group(&self, group: &GroupId) -> Result<(i64, GroupRecord)> {
        self.groups()?
            .into_iter()
            .find(|(_, record)| record.chain.group() == group)
            .ok_or(Error::UnknownGroup)
    }

    pub fn insert_group(&self, group: &GroupRecord) -> Result<i64> {
        // The identifier is part of the associated data, so it has to exist first.
        self.connection.execute(
            "INSERT INTO groups (chat_key, sealed) VALUES (x'', x'')",
            [],
        )?;
        let id = self.connection.last_insert_rowid();
        self.save_group_key(id, &SealKey::generate()?)?;
        self.save_group(id, group)?;
        Ok(id)
    }

    pub fn save_group(&self, id: i64, group: &GroupRecord) -> Result<()> {
        let sealed = seal_json(self.master, &id_context("group", id)?, group)?;
        self.connection.execute(
            "UPDATE groups SET sealed = ?2 WHERE id = ?1",
            params![id, sealed],
        )?;
        Ok(())
    }

    pub fn invitations(&self) -> Result<Vec<(i64, Invitation)>> {
        let mut statement = self
            .connection
            .prepare("SELECT id, sealed FROM invitations ORDER BY id")?;
        let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.map(|row| {
            let (id, sealed): (i64, Vec<u8>) = row?;
            let context = id_context("invitation", id)?;
            Ok((id, open_json(self.master, &context, &sealed)?))
        })
        .collect()
    }

    pub fn insert_invitation(&self, invitation: &Invitation) -> Result<()> {
        // The identifier is part of the associated data, so it has to exist first.
        self.connection
            .execute("INSERT INTO invitations (sealed) VALUES (x'')", [])?;
        self.save_invitation(self.connection.last_insert_rowid(), invitation)
    }

    pub fn save_invitation(&self, id: i64, invitation: &Invitation) -> Result<()> {
        let sealed = seal_json(self.master, &id_context("invitation", id)?, invitation)?;
        self.connection.execute(
            "UPDATE invitations SET sealed = ?2 WHERE id = ?1",
            params![id, sealed],
        )?;
        Ok(())
    }

    pub fn delete_invitation(&self, id: i64) -> Result<()> {
        self.connection
            .execute("DELETE FROM invitations WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Everything of a kind in a group, in the order in which it was inserted.
    pub fn items<T: Item>(&self, group: i64) -> Result<Vec<([u8; 16], T)>> {
        let mut statement = self.connection.prepare(
            "SELECT item_id, sealed FROM group_items WHERE group_id = ?1 AND kind = ?2 ORDER BY position",
        )?;
        let rows = statement
            .query_map(params![group, T::KIND], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<rusqlite::Result<Vec<([u8; 16], Vec<u8>)>>>()?;
        let key = self.group_key(group)?;
        rows.into_iter()
            .map(|(id, sealed)| {
                let item = open_json(&key, &item_context(group, T::KIND, &id)?, &sealed)?;
                Ok((id, item))
            })
            .collect()
    }

    pub fn has_items<T: Item>(&self, group: i64) -> Result<bool> {
        let found = self
            .connection
            .query_row(
                "SELECT 1 FROM group_items WHERE group_id = ?1 AND kind = ?2 LIMIT 1",
                params![group, T::KIND],
                |_| Ok(()),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn item<T: Item>(&self, group: i64, id: &[u8; 16]) -> Result<Option<T>> {
        let sealed: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT sealed FROM group_items WHERE group_id = ?1 AND kind = ?2 AND item_id = ?3",
                params![group, T::KIND, id],
                |row| row.get(0),
            )
            .optional()?;
        sealed
            .map(|sealed| {
                let context = item_context(group, T::KIND, id)?;
                open_json(&self.group_key(group)?, &context, &sealed)
            })
            .transpose()
    }

    /// Inserts it, or replaces the one with the same identifier without moving it.
    pub fn save_item<T: Item>(&self, group: i64, id: &[u8; 16], item: &T) -> Result<()> {
        let context = item_context(group, T::KIND, id)?;
        let sealed = seal_json(&self.group_key(group)?, &context, item)?;
        self.connection.execute(
            "INSERT INTO group_items (group_id, kind, item_id, sealed) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (group_id, kind, item_id) DO UPDATE SET sealed = ?4",
            params![group, T::KIND, id, sealed],
        )?;
        Ok(())
    }

    /// Returns whether it was there.
    pub fn delete_item<T: Item>(&self, group: i64, id: &[u8; 16]) -> Result<bool> {
        let deleted = self.connection.execute(
            "DELETE FROM group_items WHERE group_id = ?1 AND kind = ?2 AND item_id = ?3",
            params![group, T::KIND, id],
        )?;
        Ok(deleted == 1)
    }

    pub fn delete_items<T: Item>(&self, group: i64) -> Result<()> {
        self.connection.execute(
            "DELETE FROM group_items WHERE group_id = ?1 AND kind = ?2",
            params![group, T::KIND],
        )?;
        Ok(())
    }

    pub fn delete_group(&self, group: i64) -> Result<()> {
        self.connection
            .execute("DELETE FROM group_items WHERE group_id = ?1", [group])?;
        self.connection
            .execute("DELETE FROM groups WHERE id = ?1", [group])?;
        Ok(())
    }

    /// Replaces the key of a group, and encrypts what is left in it with the new one.
    pub fn change_group_key(&self, group: i64) -> Result<()> {
        let mut statement = self
            .connection
            .prepare("SELECT kind, item_id, sealed FROM group_items WHERE group_id = ?1")?;
        let items = statement
            .query_map([group], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<Vec<(i64, [u8; 16], Vec<u8>)>>>()?;
        let old = self.group_key(group)?;
        let new = SealKey::generate()?;
        for (kind, id, sealed) in items {
            let context = item_context(group, kind, &id)?;
            let sealed = new.seal(&context, &old.open(&context, &sealed)?)?;
            self.connection.execute(
                "UPDATE group_items SET sealed = ?4
                 WHERE group_id = ?1 AND kind = ?2 AND item_id = ?3",
                params![group, kind, id, sealed],
            )?;
        }
        self.save_group_key(group, &new)
    }

    fn save_group_key(&self, group: i64, key: &SealKey) -> Result<()> {
        let wrapped = self.master.wrap(&id_context("group-key", group)?, key)?;
        self.connection.execute(
            "UPDATE groups SET chat_key = ?2 WHERE id = ?1",
            params![group, wrapped],
        )?;
        Ok(())
    }

    fn group_key(&self, group: i64) -> Result<SealKey> {
        let wrapped: Vec<u8> = self.connection.query_row(
            "SELECT chat_key FROM groups WHERE id = ?1",
            [group],
            |row| row.get(0),
        )?;
        self.master
            .unwrap_key(&id_context("group-key", group)?, &wrapped)
    }

    fn chat_key(&self, contact_id: i64) -> Result<SealKey> {
        let wrapped: Vec<u8> = self.connection.query_row(
            "SELECT chat_key FROM contacts WHERE id = ?1",
            [contact_id],
            |row| row.get(0),
        )?;
        self.master
            .unwrap_key(&id_context("chat-key", contact_id)?, &wrapped)
    }
}

fn read_vault(connection: &Connection) -> Result<WrappedMasterKey> {
    let vault = connection.query_row(
        "SELECT salt, memory_kib, iterations, parallelism, wrapped_key FROM vault",
        [],
        |row| {
            Ok(WrappedMasterKey {
                salt: row.get(0)?,
                memory_kib: row.get(1)?,
                iterations: row.get(2)?,
                parallelism: row.get(3)?,
                wrapped: row.get(4)?,
            })
        },
    )?;
    Ok(vault)
}

fn connect(path: &Path) -> Result<Connection> {
    // Without the "create" flag, a missing file is an error and not a new database.
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(std::time::Duration::ZERO)?;
    // Two processes advancing the same sessions would reuse message keys.
    connection.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
    connection.pragma_update(None, "journal_mode", "WAL")?;
    // Sent messages rely on their session state having reached the disk.
    connection.pragma_update(None, "synchronous", "FULL")?;
    connection.pragma_update(None, "secure_delete", "ON")?;
    connection.pragma_update(None, "foreign_keys", "ON")?;
    connection.pragma_update(None, "temp_store", "MEMORY")?;
    connection.execute_batch("BEGIN EXCLUSIVE; COMMIT")?;
    Ok(connection)
}

fn private_file_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// SQLite gives its log file the same permissions as the database.
#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// On Windows the file inherits the permissions of the user's profile folder.
#[cfg(not(unix))]
fn restrict_permissions(path: &Path) -> Result<()> {
    fs::metadata(path)?;
    Ok(())
}

fn context(kind: &str, ids: &[&[u8]]) -> Result<Vec<u8>> {
    Ok(signing::encode(&format!("shsh/v1/local/{kind}"), ids)?)
}

fn id_context(kind: &str, id: i64) -> Result<Vec<u8>> {
    context(kind, &[&id.to_be_bytes()])
}

fn session_context(contact_id: i64, id: i64) -> Result<Vec<u8>> {
    context("session", &[&contact_id.to_be_bytes(), &id.to_be_bytes()])
}

fn message_context(contact_id: i64, id: &MessageId) -> Result<Vec<u8>> {
    context("message", &[&contact_id.to_be_bytes(), id])
}

fn item_context(group: i64, kind: i64, id: &[u8; 16]) -> Result<Vec<u8>> {
    context(
        "group-item",
        &[&group.to_be_bytes(), &kind.to_be_bytes(), id],
    )
}

/// For records with Olm or Megolm states, which need a self-describing format.
fn seal_json(key: &SealKey, context: &[u8], value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(|_| Error::Encryption)?);
    key.seal(context, &bytes)
}

fn open_json<T: DeserializeOwned>(key: &SealKey, context: &[u8], sealed: &[u8]) -> Result<T> {
    serde_json::from_slice(&key.open(context, sealed)?).map_err(|_| Error::CorruptDatabase)
}

fn seal_record(key: &SealKey, context: &[u8], value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = Zeroizing::new(postcard::to_allocvec(value).map_err(|_| Error::Encryption)?);
    key.seal(context, &bytes)
}

fn open_record<T: DeserializeOwned>(key: &SealKey, context: &[u8], sealed: &[u8]) -> Result<T> {
    postcard::from_bytes(&key.open(context, sealed)?).map_err(|_| Error::CorruptDatabase)
}
