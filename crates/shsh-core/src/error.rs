use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

/// Errors never carry keys, passwords, message text or raw received bytes.
#[derive(Debug, Error)]
pub enum Error {
    #[error("the password needs at least {} characters", crate::MIN_PASSWORD_CHARS)]
    PasswordTooShort,
    #[error("the password is wrong or the key data was altered")]
    WrongPassword,
    #[error("the database is already open in another process")]
    DatabaseInUse,
    #[error("the database is damaged or was altered")]
    CorruptDatabase,
    #[error("the database was made by an unsupported version")]
    UnsupportedDatabase,
    #[error("a signature or key is not valid")]
    InvalidKey,
    #[error("the contact does not exist")]
    UnknownContact,
    #[error("the identity key does not match the pinned one")]
    IdentityChanged,
    #[error("the contact has not accepted the request, or is blocked")]
    NotAllowed,
    #[error("there is no session with the contact")]
    NoSession,
    #[error("too many messages were sent without an answer from the contact")]
    SendWindowFull,
    #[error("too many deletions were not confirmed by the contact")]
    TooManyDeletions,
    #[error("the group does not exist")]
    UnknownGroup,
    #[error("the role in the group does not allow it")]
    NotAllowedInGroup,
    #[error("there is no such invitation, or it was already answered")]
    UnknownInvitation,
    #[error("too many invitations were not answered")]
    TooManyInvitations,
    #[error("the person is already in the group")]
    AlreadyInGroup,
    #[error("the group has no room for anyone else")]
    GroupFull,
    #[error("a change of the group does not follow from the one before")]
    InvalidGroupChange,
    #[error("the message is too large")]
    MessageTooLarge,
    #[error("the operating system could not provide random bytes")]
    Random,
    #[error("the password could not be processed")]
    KeyDerivation,
    #[error("encryption failed")]
    Encryption,
    #[error("the data file could not be used: {0}")]
    Io(#[from] std::io::Error),
    #[error("the database failed: {0}")]
    Database(rusqlite::Error),
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                Self::DatabaseInUse
            }
            Some(rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt) => {
                Self::CorruptDatabase
            }
            _ => Self::Database(error),
        }
    }
}

impl From<shsh_proto::signing::FieldTooLong> for Error {
    fn from(_: shsh_proto::signing::FieldTooLong) -> Self {
        Self::MessageTooLarge
    }
}
