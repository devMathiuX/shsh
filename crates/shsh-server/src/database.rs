//! What the server stores. Nothing here can decrypt a message.

use std::path::Path;

use hmac::{Hmac, KeyInit, Mac};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::Sha256;
use shsh_proto::{
    IdentityKeys, KeyKind, Signature, SignedIdentity, SignedKey, names::Username, signing,
};

use crate::config::Limits;

const EXPIRATION_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const MAX_STORED_KEYS: usize = 100;
const SCHEMA_VERSION: i64 = 1;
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
CREATE TABLE queue (
    position INTEGER PRIMARY KEY AUTOINCREMENT,
    queue_id BLOB NOT NULL UNIQUE,
    delivery_id BLOB NOT NULL,
    sender TEXT NOT NULL,
    recipient_id INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    received_at_ms INTEGER NOT NULL,
    persistent INTEGER NOT NULL,
    olm_type INTEGER NOT NULL,
    ciphertext BLOB NOT NULL,
    UNIQUE (sender, delivery_id)
) STRICT;
CREATE INDEX queue_by_recipient ON queue (recipient_id, position);
CREATE TABLE deleted_usernames (
    hash BLOB PRIMARY KEY
) STRICT, WITHOUT ROWID;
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

type Result<T> = std::result::Result<T, DatabaseError>;

pub struct Database {
    connection: Connection,
    name_key: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct Account {
    pub id: i64,
    pub identity: SignedIdentity,
}

pub struct NewMessage {
    pub delivery_id: [u8; 16],
    pub sender: Username,
    pub recipient: Username,
    pub persistent: bool,
    pub olm_type: u8,
    pub ciphertext: Vec<u8>,
}

pub struct Pending {
    pub position: i64,
    pub queue_id: u64,
    pub delivery_id: [u8; 16],
    pub sender: Username,
    pub olm_type: u8,
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enqueued {
    Stored,
    UnknownUser,
    QueueFull,
    PersistentQuota,
}

pub struct Claimed {
    pub identity: SignedIdentity,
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
        match version {
            0 => {
                let transaction = connection.transaction()?;
                transaction.execute_batch(SCHEMA)?;
                transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                transaction.commit()?;
            }
            SCHEMA_VERSION => {}
            _ => return Err(DatabaseError::UnsupportedVersion),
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
        let count = count_keys(&transaction, account_id)?;
        if usize::try_from(count).is_ok_and(|count| count > MAX_STORED_KEYS) {
            return Ok(None);
        }
        transaction.commit()?;
        Ok(Some(count))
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
        let Some(account) = find_account(&transaction, username)? else {
            return Ok(None);
        };
        let one_time = if allow_one_time {
            transaction
                .query_row(
                    "DELETE FROM one_time_keys WHERE id =
                        (SELECT min(id) FROM one_time_keys WHERE account_id = ?1)
                     RETURNING key, signature",
                    [account.id],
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
                    [account.id],
                    |row| read_key(row, KeyKind::Fallback),
                )
                .optional()?,
        };
        let remaining = count_keys(&transaction, account.id)?;
        transaction.commit()?;
        Ok(key.map(|key| Claimed {
            identity: account.identity,
            key,
            remaining,
        }))
    }

    pub fn enqueue(
        &mut self,
        message: &NewMessage,
        limits: &Limits,
        now_ms: u64,
    ) -> Result<Enqueued> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sender = message.sender.as_str();
        let count = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> Result<u32> {
            Ok(transaction.query_row(sql, params, |row| row.get(0))?)
        };

        let repeated = count(
            "SELECT count(*) FROM queue WHERE sender = ?1 AND delivery_id = ?2",
            &[&sender, &message.delivery_id],
        )?;
        if repeated > 0 {
            return Ok(Enqueued::Stored);
        }
        let Some(recipient) = find_account(&transaction, &message.recipient)? else {
            return Ok(Enqueued::UnknownUser);
        };

        if message.persistent {
            let from_sender = count(
                "SELECT count(*) FROM queue WHERE sender = ?1 AND persistent",
                &[&sender],
            )?;
            let in_pair = count(
                "SELECT count(*) FROM queue
                 WHERE sender = ?1 AND persistent AND recipient_id = ?2",
                &[&sender, &recipient.id],
            )?;
            if from_sender >= limits.persistent_per_sender || in_pair >= limits.persistent_per_pair
            {
                return Ok(Enqueued::PersistentQuota);
            }
        }
        let for_recipient = count(
            "SELECT count(*) FROM queue WHERE recipient_id = ?1",
            &[&recipient.id],
        )?;
        let in_pair = count(
            "SELECT count(*) FROM queue WHERE recipient_id = ?1 AND sender = ?2",
            &[&recipient.id, &sender],
        )?;
        if for_recipient >= limits.pending_per_recipient || in_pair >= limits.pending_per_pair {
            return Ok(Enqueued::QueueFull);
        }

        // Random, so it does not reveal how many messages go through the server.
        let mut queue_id = [0; 8];
        getrandom::fill(&mut queue_id).map_err(|_| DatabaseError::Random)?;
        transaction.execute(
            "INSERT INTO queue (queue_id, delivery_id, sender, recipient_id, received_at_ms,
                                persistent, olm_type, ciphertext)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                queue_id,
                message.delivery_id,
                sender,
                recipient.id,
                to_sql_time(now_ms),
                message.persistent,
                message.olm_type,
                message.ciphertext
            ],
        )?;
        transaction.commit()?;
        Ok(Enqueued::Stored)
    }

    /// Messages for one account after `position`, in the order they arrived.
    pub fn pending(
        &self,
        account_id: i64,
        position: i64,
        limit: usize,
        now_ms: u64,
    ) -> Result<Vec<Pending>> {
        let mut statement = self.connection.prepare(
            "SELECT position, queue_id, delivery_id, sender, olm_type, ciphertext FROM queue
             WHERE recipient_id = ?1 AND position > ?2 AND (persistent OR received_at_ms > ?3)
             ORDER BY position LIMIT ?4",
        )?;
        let rows = statement.query_map(
            params![
                account_id,
                position,
                expired_before(now_ms),
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
            |row| {
                Ok(Pending {
                    position: row.get(0)?,
                    queue_id: u64::from_be_bytes(row.get(1)?),
                    delivery_id: row.get(2)?,
                    sender: read_username(row, 3)?,
                    olm_type: row.get(4)?,
                    ciphertext: row.get(5)?,
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Deletes messages, but only from the queue of `account_id`.
    pub fn acknowledge(&mut self, account_id: i64, queue_ids: &[u64]) -> Result<()> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for queue_id in queue_ids {
            transaction.execute(
                "DELETE FROM queue WHERE queue_id = ?1 AND recipient_id = ?2",
                params![queue_id.to_be_bytes(), account_id],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Deletes the account and everything about it, except the deletion orders it sent.
    pub fn delete_account(&mut self, account: &Account) -> Result<()> {
        let username = &account.identity.username;
        let hash = self.username_hash(username);
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "DELETE FROM queue WHERE sender = ?1 AND NOT persistent",
            [username.as_str()],
        )?;
        // The foreign keys delete its keys and its own queue.
        transaction.execute("DELETE FROM accounts WHERE id = ?1", [account.id])?;
        transaction.execute(
            "INSERT OR IGNORE INTO deleted_usernames VALUES (?1)",
            [hash],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Deletes expired messages and removes deleted data from the write-ahead log.
    pub fn clean(&mut self, now_ms: u64) -> Result<()> {
        self.connection.execute(
            "DELETE FROM queue WHERE NOT persistent AND received_at_ms <= ?1",
            [expired_before(now_ms)],
        )?;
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

fn read_username(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Username> {
    row.get::<_, String>(index)?.try_into().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            Box::new(error),
        )
    })
}

fn expired_before(now_ms: u64) -> i64 {
    to_sql_time(now_ms.saturating_sub(EXPIRATION_MS))
}

fn to_sql_time(ms: u64) -> i64 {
    i64::try_from(ms).unwrap_or(i64::MAX)
}
