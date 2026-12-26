//! The mailboxes that the members of a group share.
//!
//! Each letter is stored once. A reader only has a cursor, and a letter is deleted when the
//! cursor of everyone it is for went past it. The server knows how many readers there are,
//! but not which accounts they are nor who wrote a letter.

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use shsh_proto::{group::MAX_MEMBERS, mailbox::MailboxId};

use crate::{
    config::Limits,
    database::{
        Database, Enqueued, NewLetter, Pending, Result, day, expired_before, new_queue_id,
        read_pending, to_sql_time,
    },
};

/// One that stays away for longer has to be invited again. Until then, the deletion orders
/// wait for them.
const UNOPENED_DAYS: i64 = 90;

/// A letter that is for this reader and that they are not done with.
const WAITS: &str = "group_letters.group_id = group_readers.group_id
    AND group_letters.position > group_readers.cursor
    AND (group_letters.reader_id IS NULL OR group_letters.reader_id = group_readers.id)";

/// The public key that a reader signs with.
pub type ReaderKey = [u8; 32];

pub struct NewGroup {
    pub id: MailboxId,
    pub manage_key: [u8; 32],
    pub reader: ReaderKey,
    pub permit_hash: [u8; 32],
}

pub struct GroupUpdate {
    pub readers: Vec<ReaderKey>,
    pub permit_hash: [u8; 32],
    pub manage_key: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Added {
    Yes,
    UnknownGroup,
    Full,
}

impl Database {
    /// Returns `false` if there is another group with that identifier. Creating the same
    /// one again succeeds, in case the first answer was lost.
    pub fn create_group(&mut self, group: &NewGroup, now_ms: u64) -> Result<bool> {
        let transaction = self.write_transaction()?;
        let new = transaction.execute(
            "INSERT OR IGNORE INTO groups VALUES (?1, ?2, ?3)",
            params![group.id, group.manage_key, group.permit_hash],
        )?;
        if new == 1 {
            transaction.execute(
                "INSERT INTO group_readers (group_id, key, cursor, opened_on_day)
                 VALUES (?1, ?2, 0, ?3)",
                params![group.id, group.reader, day(now_ms)],
            )?;
            transaction.commit()?;
            return Ok(true);
        }
        Ok(transaction.query_row(
            "SELECT manage_key = ?2 AND permit_hash = ?3 AND EXISTS (
                 SELECT 1 FROM group_readers WHERE group_id = ?1 AND key = ?4
             ) FROM groups WHERE id = ?1",
            params![group.id, group.manage_key, group.permit_hash, group.reader],
            |row| row.get(0),
        )?)
    }

    pub fn manage_key(&self, group: &MailboxId) -> Result<Option<[u8; 32]>> {
        self.group_column("manage_key", group)
    }

    pub fn group_permit_hash(&self, group: &MailboxId) -> Result<Option<[u8; 32]>> {
        self.group_column("permit_hash", group)
    }

    fn group_column(&self, column: &str, group: &MailboxId) -> Result<Option<[u8; 32]>> {
        let sql = format!("SELECT {column} FROM groups WHERE id = ?1");
        Ok(self
            .connection
            .query_row(&sql, [group], |row| row.get(0))
            .optional()?)
    }

    /// Notes that a reader is here. Returns whether they missed something, or `None` if
    /// they are not a reader of the group.
    pub fn open_group(
        &mut self,
        group: &MailboxId,
        reader: &ReaderKey,
        now_ms: u64,
    ) -> Result<Option<bool>> {
        Ok(self
            .connection
            .query_row(
                "UPDATE group_readers SET opened_on_day = ?3 WHERE group_id = ?1 AND key = ?2
                 RETURNING missed",
                params![group, reader, day(now_ms)],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn is_reader(&self, group: &MailboxId, reader: &ReaderKey) -> Result<bool> {
        Ok(self.connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM group_readers WHERE group_id = ?1 AND key = ?2)",
            params![group, reader],
            |row| row.get(0),
        )?)
    }

    pub fn group_readers(&self, group: &MailboxId) -> Result<Vec<ReaderKey>> {
        let mut statement = self
            .connection
            .prepare("SELECT key FROM group_readers WHERE group_id = ?1")?;
        let rows = statement.query_map([group], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Adds someone who can read what arrives from now on. Whoever calls it checked the
    /// permit. Adding the same one again changes nothing.
    pub fn add_reader(
        &mut self,
        group: &MailboxId,
        reader: &ReaderKey,
        now_ms: u64,
    ) -> Result<Added> {
        let transaction = self.write_transaction()?;
        let count = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> Result<usize> {
            let count: i64 = transaction.query_row(sql, params, |row| row.get(0))?;
            Ok(usize::try_from(count).unwrap_or(usize::MAX))
        };
        if count("SELECT count(*) FROM groups WHERE id = ?1", &[group])? == 0 {
            return Ok(Added::UnknownGroup);
        }
        let known = "SELECT count(*) FROM group_readers WHERE group_id = ?1 AND key = ?2";
        if count(known, &[group, reader])? > 0 {
            return Ok(Added::Yes);
        }
        let readers = "SELECT count(*) FROM group_readers WHERE group_id = ?1";
        if count(readers, &[group])? >= MAX_MEMBERS {
            return Ok(Added::Full);
        }
        transaction.execute(
            "INSERT INTO group_readers (group_id, key, cursor, opened_on_day)
             VALUES (?1, ?2,
                     (SELECT ifnull(max(position), 0) FROM group_letters WHERE group_id = ?1),
                     ?3)",
            params![group, reader, day(now_ms)],
        )?;
        transaction.commit()?;
        Ok(Added::Yes)
    }

    /// Returns the readers that were removed. Whoever calls it checked the signature.
    pub fn update_group(
        &mut self,
        group: &MailboxId,
        update: &GroupUpdate,
    ) -> Result<Vec<ReaderKey>> {
        let mut removed = self.group_readers(group)?;
        removed.retain(|reader| !update.readers.contains(reader));
        let transaction = self.write_transaction()?;
        transaction.execute(
            "UPDATE groups SET manage_key = ?2, permit_hash = ?3 WHERE id = ?1",
            params![group, update.manage_key, update.permit_hash],
        )?;
        remove_readers(&transaction, group, &removed)?;
        transaction.commit()?;
        Ok(removed)
    }

    /// Whoever calls it checked the signature.
    pub fn leave_group(&mut self, group: &MailboxId, reader: &ReaderKey) -> Result<()> {
        let transaction = self.write_transaction()?;
        remove_readers(&transaction, group, &[*reader])?;
        transaction.commit()?;
        Ok(())
    }

    /// Returns the readers that it had.
    pub fn delete_group(&mut self, group: &MailboxId) -> Result<Vec<ReaderKey>> {
        let readers = self.group_readers(group)?;
        self.connection
            .execute("DELETE FROM groups WHERE id = ?1", [group])?;
        Ok(readers)
    }

    /// Leaves a letter for one reader or for all. Whoever calls it checked the permit.
    pub fn enqueue_for_group(
        &mut self,
        letter: &NewLetter,
        only: Option<&ReaderKey>,
        limits: &Limits,
        now_ms: u64,
    ) -> Result<Enqueued> {
        let group = &letter.mailbox;
        let transaction = self.write_transaction()?;
        let exists: bool = transaction.query_row(
            "SELECT EXISTS (SELECT 1 FROM groups WHERE id = ?1)",
            [group],
            |row| row.get(0),
        )?;
        if !exists {
            return Ok(Enqueued::Unknown);
        }
        let mut reader_id: Option<i64> = None;
        if let Some(only) = only {
            reader_id = transaction
                .query_row(
                    "SELECT id FROM group_readers WHERE group_id = ?1 AND key = ?2",
                    params![group, only],
                    |row| row.get(0),
                )
                .optional()?;
            if reader_id.is_none() {
                return Ok(Enqueued::UnknownReader);
            }
        }
        let repeated: bool = transaction.query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM group_letters WHERE group_id = ?1 AND delivery_id = ?2)",
            params![group, letter.delivery_id],
            |row| row.get(0),
        )?;
        if repeated {
            return Ok(Enqueued::Stored);
        }
        let pending: u32 = transaction.query_row(
            "SELECT count(*) FROM group_letters WHERE group_id = ?1 AND persistent = ?2",
            params![group, letter.persistent],
            |row| row.get(0),
        )?;
        if letter.persistent && pending >= limits.persistent_per_group {
            return Ok(Enqueued::PersistentQuota);
        }
        if !letter.persistent && pending >= limits.pending_per_group {
            drop_oldest(&transaction, group)?;
        }
        transaction.execute(
            "INSERT INTO group_letters (queue_id, delivery_id, group_id, reader_id,
                                        received_at_ms, persistent, sealed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                new_queue_id()?,
                letter.delivery_id,
                group,
                reader_id,
                to_sql_time(now_ms),
                letter.persistent,
                letter.sealed
            ],
        )?;
        transaction.commit()?;
        Ok(Enqueued::Stored)
    }

    /// Returns nothing for someone who is not a reader anymore.
    pub(crate) fn group_pending(
        &self,
        group: &MailboxId,
        reader: &ReaderKey,
        position: i64,
        limit: usize,
        now_ms: u64,
    ) -> Result<Vec<Pending>> {
        let mut statement = self.connection.prepare(&format!(
            "SELECT position, queue_id, delivery_id, sealed
             FROM group_readers JOIN group_letters ON {WAITS}
             WHERE group_readers.group_id = ?1 AND key = ?2 AND position > ?3
                 AND (persistent OR received_at_ms > ?4)
             ORDER BY position LIMIT ?5"
        ))?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = statement.query_map(
            params![group, reader, position, expired_before(now_ms), limit],
            read_pending,
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Notes that a reader is done with everything up to the position `done`, and deletes
    /// what nobody else waits for.
    pub(crate) fn advance_reader(
        &mut self,
        group: &MailboxId,
        reader: &ReaderKey,
        done: i64,
    ) -> Result<()> {
        // Each letter for a big group brings many of these. Losing one in a power cut only
        // makes the letter arrive again, so they do not wait for the disk.
        self.connection
            .pragma_update(None, "synchronous", "NORMAL")?;
        let result = self.advance(group, reader, done);
        self.connection.pragma_update(None, "synchronous", "FULL")?;
        result
    }

    fn advance(&mut self, group: &MailboxId, reader: &ReaderKey, done: i64) -> Result<()> {
        let transaction = self.write_transaction()?;
        let before: Option<i64> = transaction
            .query_row(
                "SELECT cursor FROM group_readers WHERE group_id = ?1 AND key = ?2",
                params![group, reader],
                |row| row.get(0),
            )
            .optional()?;
        let Some(before) = before else {
            return Ok(());
        };
        transaction.execute(
            "UPDATE group_readers SET cursor = max(cursor, ?3), missed = 0
             WHERE group_id = ?1 AND key = ?2",
            params![group, reader, done],
        )?;
        delete_finished(&transaction, group, before, done)?;
        transaction.commit()?;
        Ok(())
    }

    /// Deletes what expired, and the readers and groups that were abandoned.
    pub(crate) fn clean_groups(&mut self, now_ms: u64) -> Result<()> {
        let transaction = self.write_transaction()?;
        let expired = expired_before(now_ms);
        transaction.execute(
            &format!(
                "UPDATE group_readers SET missed = 1 WHERE EXISTS (
                     SELECT 1 FROM group_letters
                     WHERE {WAITS} AND NOT persistent AND received_at_ms <= ?1)"
            ),
            [expired],
        )?;
        transaction.execute(
            "DELETE FROM group_letters WHERE NOT persistent AND received_at_ms <= ?1",
            [expired],
        )?;

        let mut abandoned: Vec<(MailboxId, ReaderKey)> = Vec::new();
        {
            let mut statement = transaction
                .prepare("SELECT group_id, key FROM group_readers WHERE opened_on_day < ?1")?;
            let oldest = day(now_ms).saturating_sub(UNOPENED_DAYS);
            let rows = statement.query_map([oldest], |row| Ok((row.get(0)?, row.get(1)?)))?;
            for row in rows {
                abandoned.push(row?);
            }
        }
        for (group, reader) in abandoned {
            remove_readers(&transaction, &group, &[reader])?;
        }
        transaction.commit()?;
        Ok(())
    }

    fn write_transaction(&mut self) -> Result<Transaction<'_>> {
        Ok(self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?)
    }
}

/// Also deletes what only they were waiting for, and the group if nobody is left.
fn remove_readers(
    transaction: &Transaction<'_>,
    group: &MailboxId,
    readers: &[ReaderKey],
) -> Result<()> {
    for reader in readers {
        // The foreign keys delete the letters that were only for them.
        transaction.execute(
            "DELETE FROM group_readers WHERE group_id = ?1 AND key = ?2",
            params![group, reader],
        )?;
    }
    transaction.execute(
        "DELETE FROM groups WHERE id = ?1
             AND NOT EXISTS (SELECT 1 FROM group_readers WHERE group_id = ?1)",
        [group],
    )?;
    delete_finished(transaction, group, 0, i64::MAX)
}

/// Deletes the letters after `from` and up to `to` that nobody waits for.
fn delete_finished(
    transaction: &Transaction<'_>,
    group: &MailboxId,
    from: i64,
    to: i64,
) -> Result<()> {
    transaction.execute(
        &format!(
            "DELETE FROM group_letters WHERE group_id = ?1 AND position > ?2 AND position <= ?3
                 AND NOT EXISTS (SELECT 1 FROM group_readers WHERE {WAITS})"
        ),
        params![group, from, to],
    )?;
    Ok(())
}

/// Makes room for a new letter, and notes who did not collect the one that goes away.
fn drop_oldest(transaction: &Transaction<'_>, group: &MailboxId) -> Result<()> {
    let oldest = "SELECT min(position) FROM group_letters WHERE group_id = ?1 AND NOT persistent";
    transaction.execute(
        &format!(
            "UPDATE group_readers SET missed = 1 WHERE group_id = ?1 AND EXISTS (
                 SELECT 1 FROM group_letters WHERE {WAITS} AND position = ({oldest}))"
        ),
        [group],
    )?;
    transaction.execute(
        &format!("DELETE FROM group_letters WHERE position = ({oldest})"),
        [group],
    )?;
    Ok(())
}
