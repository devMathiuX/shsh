//! What the server stores. Nothing here can decrypt a message.

use std::path::Path;

use hmac::{Hmac, KeyInit, Mac};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::Sha256;
use shsh_proto::{
    IdentityKeys, KeyKind, Signature, SignedIdentity, SignedKey, SignedSealingKey,
    mailbox::MailboxId, names::Username, signing,
};

use crate::{config::Limits, hub::Inbox};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const EXPIRATION_MS: u64 = 7 * DAY_MS;
/// Nobody else can tell which mailboxes were abandoned.
const UNOPENED_DAYS: i64 = 365;
const MAX_STORED_KEYS: usize = 100;
/// The version that the server of 0.1.0 creates. New databases also start with it.
const FIRST_VERSION: i64 = 2;
const SCHEMA_VERSION: i64 = 3;
const SCHEMA: &str = "
CREATE TABLE accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    ed25519 BLOB NOT NULL,
    curve25519 BLOB NOT NULL,
    signature BLOB NOT NULL
) STRICT;
CREATE TABLE one_time_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    key BLOB NOT NULL,
    signature BLOB NOT NULL,
    UNIQUE (account_id, key)
) STRICT;
CREATE TABLE fallback_keys (
    account_id INTEGER PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    key BLOB NOT NULL,
    signature BLOB NOT NULL
) STRICT;
CREATE TABLE sealing_keys (
    account_id INTEGER PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    key BLOB NOT NULL,
    signature BLOB NOT NULL
) STRICT;
CREATE TABLE requests (
    position INTEGER PRIMARY KEY AUTOINCREMENT,
    queue_id BLOB NOT NULL UNIQUE,
    delivery_id BLOB NOT NULL,
    account_id INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    received_at_ms INTEGER NOT NULL,
    sealed BLOB NOT NULL,
    UNIQUE (account_id, delivery_id)
) STRICT;
CREATE TABLE mailboxes (
    id BLOB PRIMARY KEY,
    read_key BLOB NOT NULL,
    permit_hash BLOB NOT NULL,
    opened_on_day INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE letters (
    position INTEGER PRIMARY KEY AUTOINCREMENT,
    queue_id BLOB NOT NULL UNIQUE,
    delivery_id BLOB NOT NULL,
    mailbox BLOB NOT NULL REFERENCES mailboxes (id) ON DELETE CASCADE,
    received_at_ms INTEGER NOT NULL,
    persistent INTEGER NOT NULL,
    sealed BLOB NOT NULL,
    UNIQUE (mailbox, delivery_id)
) STRICT;
CREATE INDEX letters_by_mailbox ON letters (mailbox, position);
CREATE TABLE deleted_usernames (
    hash BLOB PRIMARY KEY
) STRICT, WITHOUT ROWID;
";

/// What version 3 added.
const GROUPS: &str = "
CREATE TABLE groups (
    id BLOB PRIMARY KEY,
    manage_key BLOB NOT NULL,
    permit_hash BLOB NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE group_readers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id BLOB NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    key BLOB NOT NULL,
    -- The position of the last letter that it is done with.
    cursor INTEGER NOT NULL,
    opened_on_day INTEGER NOT NULL,
    missed INTEGER NOT NULL DEFAULT 0,
    UNIQUE (group_id, key)
) STRICT;
CREATE INDEX group_readers_by_cursor ON group_readers (group_id, cursor);
CREATE TABLE group_letters (
    position INTEGER PRIMARY KEY AUTOINCREMENT,
    queue_id BLOB NOT NULL UNIQUE,
    delivery_id BLOB NOT NULL,
    group_id BLOB NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    -- The only one it is for, if it is not for everyone.
    reader_id INTEGER REFERENCES group_readers (id) ON DELETE CASCADE,
    received_at_ms INTEGER NOT NULL,
    persistent INTEGER NOT NULL,
    sealed BLOB NOT NULL,
    UNIQUE (group_id, delivery_id)
) STRICT;
CREATE INDEX group_letters_by_group ON group_letters (group_id, persistent, position);
CREATE INDEX group_letters_by_reader ON group_letters (reader_id);
";

#[derive(Debug, thiserror::Error)]
pub enum DatabaseError {
    #[error("the database failed: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("the database was made by an unsupported version")]
    UnsupportedVersion,
    #[error("the operating system could not provide random bytes")]
    Random,
}

pub(crate) type Result<T> = std::result::Result<T, DatabaseError>;

pub struct Database {
    pub(crate) connection: Connection,
    name_key: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct Account {
    pub id: i64,
    pub identity: SignedIdentity,
}

pub struct NewLetter {
    pub mailbox: MailboxId,
    pub delivery_id: [u8; 16],
    pub persistent: bool,
    pub sealed: Vec<u8>,
}

/// Something that waits to be collected.
pub struct Pending {
    pub position: i64,
    pub queue_id: u64,
    pub delivery_id: [u8; 16],
    pub sealed: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enqueued {
    Stored,
    /// The account or the mailbox does not exist.
    Unknown,
    QueueFull,
    PersistentQuota,
    /// The only reader it was for is not in the group.
    UnknownReader,
}

/// The keys that whoever writes to an account needs.
pub struct Published {
    pub identity: SignedIdentity,
    pub sealing: SignedSealingKey,
}

pub struct Claimed {
    pub published: Published,
    pub key: SignedKey,
    pub remaining: u32,
}

impl Database {
    pub fn open(path: &Path, name_key: [u8; 32]) -> Result<Self> {
        let mut connection = Connection::open(path)?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        // An accepted message must survive a power cut: the sender forgets it.
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.pragma_update(None, "secure_delete", "ON")?;
        connection.pragma_update(None, "foreign_keys", "ON")?;

        let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if !matches!(version, 0 | FIRST_VERSION..=SCHEMA_VERSION) {
            return Err(DatabaseError::UnsupportedVersion);
        }
        if version < SCHEMA_VERSION {
            let transaction = connection.transaction()?;
            if version == 0 {
                transaction.execute_batch(SCHEMA)?;
            }
            transaction.execute_batch(GROUPS)?;
            transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            transaction.commit()?;
        }
        Ok(Self {
            connection,
            name_key,
        })
    }

    pub fn has_deleted_usernames(&self) -> Result<bool> {
        Ok(self.connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM deleted_usernames)",
            [],
            |row| row.get(0),
        )?)
    }

    /// Returns `None` if the name belongs to someone else or was deleted. Registering
    /// again with the same keys succeeds, in case the first answer was lost.
    pub fn register(&mut self, identity: &SignedIdentity) -> Result<Option<Account>> {
        let hash = self.username_hash(&identity.username);
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(account) = find_account(&transaction, &identity.username)? {
            return Ok((account.identity.keys == identity.keys).then_some(account));
        }
        let deleted: bool = transaction.query_row(
            "SELECT EXISTS (SELECT 1 FROM deleted_usernames WHERE hash = ?1)",
            [hash],
            |row| row.get(0),
        )?;
        if deleted {
            return Ok(None);
        }

        transaction.execute(
            "INSERT INTO accounts (username, ed25519, curve25519, signature)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                identity.username.as_str(),
                identity.keys.ed25519,
                identity.keys.curve25519,
                identity.signature.0
            ],
        )?;
        let id = transaction.last_insert_rowid();
        transaction.commit()?;
        Ok(Some(Account {
            id,
            identity: identity.clone(),
        }))
    }

    pub fn account(&self, username: &Username) -> Result<Option<Account>> {
        find_account(&self.connection, username)
    }

    pub fn one_time_key_count(&self, account_id: i64) -> Result<u32> {
        count_keys(&self.connection, account_id)
    }

    /// Returns `None`, without storing anything, if there would be too many keys.
    pub fn publish_keys(
        &mut self,
        account_id: i64,
        one_time: &[SignedKey],
        fallback: Option<&SignedKey>,
        sealing: Option<&SignedSealingKey>,
    ) -> Result<Option<u32>> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for key in one_time {
            transaction.execute(
                "INSERT OR IGNORE INTO one_time_keys (account_id, key, signature)
                 VALUES (?1, ?2, ?3)",
                params![account_id, key.key, key.signature.0],
            )?;
        }
        if let Some(key) = fallback {
            transaction.execute(
                "INSERT OR REPLACE INTO fallback_keys VALUES (?1, ?2, ?3)",
                params![account_id, key.key, key.signature.0],
            )?;
        }
        if let Some(key) = sealing {
            transaction.execute(
                "INSERT OR REPLACE INTO sealing_keys VALUES (?1, ?2, ?3)",
                params![account_id, key.key, key.signature.0],
            )?;
        }
        let count = count_keys(&transaction, account_id)?;
        if usize::try_from(count).is_ok_and(|count| count > MAX_STORED_KEYS) {
            return Ok(None);
        }
        transaction.commit()?;
        Ok(Some(count))
    }

    /// Returns `None` if the account does not exist or never published keys.
    pub fn published(&self, username: &Username) -> Result<Option<Published>> {
        Ok(find_published(&self.connection, username)?.map(|(_, published)| published))
    }

    /// Hands out a one-time key and forgets it, or the fallback key if there are none.
    ///
    /// Returns `None` if the account does not exist or never published keys.
    pub fn claim_key(
        &mut self,
        username: &Username,
        allow_one_time: bool,
    ) -> Result<Option<Claimed>> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some((account_id, published)) = find_published(&transaction, username)? else {
            return Ok(None);
        };
        let one_time = if allow_one_time {
            transaction
                .query_row(
                    "DELETE FROM one_time_keys WHERE id =
                        (SELECT min(id) FROM one_time_keys WHERE account_id = ?1)
                     RETURNING key, signature",
                    [account_id],
                    |row| read_key(row, KeyKind::OneTime),
                )
                .optional()?
        } else {
            None
        };
        let key = match one_time {
            Some(key) => Some(key),
            None => transaction
                .query_row(
                    "SELECT key, signature FROM fallback_keys WHERE account_id = ?1",
                    [account_id],
                    |row| read_key(row, KeyKind::Fallback),
                )
                .optional()?,
        };
        let remaining = count_keys(&transaction, account_id)?;
        transaction.commit()?;
        Ok(key.map(|key| Claimed {
            published,
            key,
            remaining,
        }))
    }

    /// Leaves a contact request for an account.
    pub fn enqueue_request(
        &mut self,
        username: &Username,
        delivery_id: &[u8; 16],
        sealed: &[u8],
        limits: &Limits,
        now_ms: u64,
    ) -> Result<Enqueued> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(account) = find_account(&transaction, username)? else {
            return Ok(Enqueued::Unknown);
        };
        let (pending, repeated): (u32, bool) = transaction.query_row(
            "SELECT count(*), ifnull(max(delivery_id = ?2), 0) FROM requests
             WHERE account_id = ?1",
            params![account.id, delivery_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if repeated {
            return Ok(Enqueued::Stored);
        }
        if pending >= limits.pending_requests {
            return Ok(Enqueued::QueueFull);
        }
        transaction.execute(
            "INSERT INTO requests (queue_id, delivery_id, account_id, received_at_ms, sealed)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                new_queue_id()?,
                delivery_id,
                account.id,
                to_sql_time(now_ms),
                sealed
            ],
        )?;
        transaction.commit()?;
        Ok(Enqueued::Stored)
    }

    /// Returns `false` if there is another mailbox with that name. Creating the same one
    /// again succeeds, in case the first answer was lost.
    pub fn create_mailbox(
        &mut self,
        id: &MailboxId,
        read_key: &[u8; 32],
        permit_hash: &[u8; 32],
        now_ms: u64,
    ) -> Result<bool> {
        self.connection.execute(
            "INSERT OR IGNORE INTO mailboxes VALUES (?1, ?2, ?3, ?4)",
            params![id, read_key, permit_hash, day(now_ms)],
        )?;
        Ok(self.connection.query_row(
            "SELECT read_key = ?2 AND permit_hash = ?3 FROM mailboxes WHERE id = ?1",
            params![id, read_key, permit_hash],
            |row| row.get(0),
        )?)
    }

    /// The key that its owner signs with, if the mailbox exists.
    pub fn read_key(&self, id: &MailboxId) -> Result<Option<[u8; 32]>> {
        self.mailbox_column("read_key", id)
    }

    /// The hash of the permit to write in a mailbox, if it exists.
    pub fn permit_hash(&self, id: &MailboxId) -> Result<Option<[u8; 32]>> {
        self.mailbox_column("permit_hash", id)
    }

    fn mailbox_column(&self, column: &str, id: &MailboxId) -> Result<Option<[u8; 32]>> {
        let sql = format!("SELECT {column} FROM mailboxes WHERE id = ?1");
        Ok(self
            .connection
            .query_row(&sql, [id], |row| row.get(0))
            .optional()?)
    }

    /// Only the day is kept, because it only matters whether a year went by.
    pub fn note_opened(&mut self, id: &MailboxId, now_ms: u64) -> Result<()> {
        self.connection.execute(
            "UPDATE mailboxes SET opened_on_day = ?2 WHERE id = ?1 AND opened_on_day <> ?2",
            params![id, day(now_ms)],
        )?;
        Ok(())
    }

    /// Deletes a mailbox with everything in it.
    pub fn delete_mailbox(&mut self, id: &MailboxId) -> Result<()> {
        self.connection
            .execute("DELETE FROM mailboxes WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Leaves a letter in a mailbox. Whoever calls it checked the permit.
    pub fn enqueue(
        &mut self,
        letter: &NewLetter,
        limits: &Limits,
        now_ms: u64,
    ) -> Result<Enqueued> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mailbox = &letter.mailbox;
        let count = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> Result<u32> {
            Ok(transaction.query_row(sql, params, |row| row.get(0))?)
        };
        let exists = count("SELECT count(*) FROM mailboxes WHERE id = ?1", &[mailbox])?;
        if exists == 0 {
            return Ok(Enqueued::Unknown);
        }
        let repeated = count(
            "SELECT count(*) FROM letters WHERE mailbox = ?1 AND delivery_id = ?2",
            &[mailbox, &letter.delivery_id],
        )?;
        if repeated > 0 {
            return Ok(Enqueued::Stored);
        }
        // They are counted apart, so that a full mailbox still gets the deletion orders.
        let pending = count(
            "SELECT count(*) FROM letters WHERE mailbox = ?1 AND persistent = ?2",
            &[mailbox, &letter.persistent],
        )?;
        if letter.persistent && pending >= limits.persistent_per_mailbox {
            return Ok(Enqueued::PersistentQuota);
        }
        if !letter.persistent && pending >= limits.pending_per_mailbox {
            return Ok(Enqueued::QueueFull);
        }
        transaction.execute(
            "INSERT INTO letters (queue_id, delivery_id, mailbox, received_at_ms, persistent,
                                  sealed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                new_queue_id()?,
                letter.delivery_id,
                mailbox,
                to_sql_time(now_ms),
                letter.persistent,
                letter.sealed
            ],
        )?;
        transaction.commit()?;
        Ok(Enqueued::Stored)
    }

    /// What waits in an inbox after `position`, in the order it arrived.
    pub fn pending(
        &self,
        inbox: &Inbox,
        position: i64,
        limit: usize,
        now_ms: u64,
    ) -> Result<Vec<Pending>> {
        let (sql, owner): (_, &dyn rusqlite::ToSql) = match inbox {
            Inbox::Requests(username) => (
                "SELECT position, queue_id, delivery_id, sealed FROM requests
                 WHERE account_id = (SELECT id FROM accounts WHERE username = ?1)
                     AND position > ?2 AND received_at_ms > ?3
                 ORDER BY position LIMIT ?4",
                &username.as_str(),
            ),
            Inbox::Mailbox(id) => (
                "SELECT position, queue_id, delivery_id, sealed FROM letters
                 WHERE mailbox = ?1
                     AND position > ?2 AND (persistent OR received_at_ms > ?3)
                 ORDER BY position LIMIT ?4",
                id,
            ),
            Inbox::Group(group, reader) => {
                return self.group_pending(group, reader, position, limit, now_ms);
            }
        };
        let mut statement = self.connection.prepare(sql)?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = statement.query_map(
            params![owner, position, expired_before(now_ms), limit],
            read_pending,
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Notes what was collected, but only from `inbox`. Everything up to the position `done`
    /// was.
    pub fn acknowledge(&mut self, inbox: &Inbox, queue_ids: &[u64], done: i64) -> Result<()> {
        let (sql, owner): (_, &dyn rusqlite::ToSql) = match inbox {
            Inbox::Requests(username) => (
                "DELETE FROM requests WHERE queue_id = ?1
                     AND account_id = (SELECT id FROM accounts WHERE username = ?2)",
                &username.as_str(),
            ),
            Inbox::Mailbox(id) => (
                "DELETE FROM letters WHERE queue_id = ?1 AND mailbox = ?2",
                id,
            ),
            Inbox::Group(group, reader) => return self.advance_reader(group, reader, done),
        };
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for queue_id in queue_ids {
            transaction.execute(sql, params![queue_id.to_be_bytes(), owner])?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Deletes the account and everything about it. Nothing here says which mailboxes
    /// were from the same person, so they have to delete those themselves.
    pub fn delete_account(&mut self, account: &Account) -> Result<()> {
        let username = &account.identity.username;
        let hash = self.username_hash(username);
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // The foreign keys delete its keys and the requests for it.
        transaction.execute("DELETE FROM accounts WHERE id = ?1", [account.id])?;
        transaction.execute(
            "INSERT OR IGNORE INTO deleted_usernames VALUES (?1)",
            [hash],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Deletes what expired, with the mailboxes that were abandoned, and removes deleted
    /// data from the write-ahead log.
    pub fn clean(&mut self, now_ms: u64) -> Result<()> {
        let expired = expired_before(now_ms);
        self.connection
            .execute("DELETE FROM requests WHERE received_at_ms <= ?1", [expired])?;
        self.connection.execute(
            "DELETE FROM letters WHERE NOT persistent AND received_at_ms <= ?1",
            [expired],
        )?;
        self.connection.execute(
            "DELETE FROM mailboxes WHERE opened_on_day < ?1",
            [day(now_ms).saturating_sub(UNOPENED_DAYS)],
        )?;
        self.clean_groups(now_ms)?;
        self.connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(())
    }

    fn username_hash(&self, username: &Username) -> [u8; 32] {
        // HMAC itself defines that a short key is filled with zeros up to the block size.
        let mut key = [0; 64];
        key[..32].copy_from_slice(&self.name_key);
        let mut mac = Hmac::<Sha256>::new(&key.into());
        mac.update(signing::DELETED_USERNAME.as_bytes());
        mac.update(&[0]);
        mac.update(username.as_str().as_bytes());
        mac.finalize().into_bytes().into()
    }
}

pub(crate) fn read_pending(row: &rusqlite::Row<'_>) -> rusqlite::Result<Pending> {
    Ok(Pending {
        position: row.get(0)?,
        queue_id: u64::from_be_bytes(row.get(1)?),
        delivery_id: row.get(2)?,
        sealed: row.get(3)?,
    })
}

fn find_account(connection: &Connection, username: &Username) -> Result<Option<Account>> {
    let account = connection
        .query_row(
            "SELECT id, ed25519, curve25519, signature FROM accounts WHERE username = ?1",
            [username.as_str()],
            |row| {
                Ok(Account {
                    id: row.get(0)?,
                    identity: SignedIdentity {
                        username: username.clone(),
                        keys: IdentityKeys {
                            ed25519: row.get(1)?,
                            curve25519: row.get(2)?,
                        },
                        signature: Signature(row.get(3)?),
                    },
                })
            },
        )
        .optional()?;
    Ok(account)
}

fn count_keys(connection: &Connection, account_id: i64) -> Result<u32> {
    Ok(connection.query_row(
        "SELECT count(*) FROM one_time_keys WHERE account_id = ?1",
        [account_id],
        |row| row.get(0),
    )?)
}

fn read_key(row: &rusqlite::Row<'_>, kind: KeyKind) -> rusqlite::Result<SignedKey> {
    Ok(SignedKey {
        kind,
        key: row.get(0)?,
        signature: Signature(row.get(1)?),
    })
}

fn find_published(
    connection: &Connection,
    username: &Username,
) -> Result<Option<(i64, Published)>> {
    let Some(account) = find_account(connection, username)? else {
        return Ok(None);
    };
    let sealing = connection
        .query_row(
            "SELECT key, signature FROM sealing_keys WHERE account_id = ?1",
            [account.id],
            |row| {
                Ok(SignedSealingKey {
                    key: row.get(0)?,
                    signature: Signature(row.get(1)?),
                })
            },
        )
        .optional()?;
    Ok(sealing.map(|sealing| {
        let identity = account.identity;
        (account.id, Published { identity, sealing })
    }))
}

/// Random, so it does not reveal how many messages go through the server.
pub(crate) fn new_queue_id() -> Result<[u8; 8]> {
    let mut id = [0; 8];
    getrandom::fill(&mut id).map_err(|_| DatabaseError::Random)?;
    Ok(id)
}

pub(crate) fn day(ms: u64) -> i64 {
    to_sql_time(ms / DAY_MS)
}

pub(crate) fn expired_before(now_ms: u64) -> i64 {
    to_sql_time(now_ms.saturating_sub(EXPIRATION_MS))
}

pub(crate) fn to_sql_time(ms: u64) -> i64 {
    i64::try_from(ms).unwrap_or(i64::MAX)
}
