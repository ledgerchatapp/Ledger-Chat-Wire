//! The message engine of one device of one person.
//!
//! It does not talk to the network, read the clock or draw random numbers: whoever runs it does, and hands it what
//! comes. [`Engine::next_request`] says what to ask the server now, and [`Engine::handle`] takes the answer. If the
//! answer never comes, or the program dies in between, asking again is always right: every request can be repeated.

mod content;
mod db;
mod engine;
mod extra;
mod group;
mod log;
mod old;

pub use content::{Content, KIND_LEAVE, MAX_BODY};
pub use db::State;
pub use engine::{Chat, Engine, Message, News, Query, Setup, Trouble};
pub use extra::{Profile, KIND_HIDDEN};
pub use old::{OldChat, OldMessage};

/// Why a step could not be done. Nothing of it was kept.
#[derive(Debug)]
pub enum Error {
    /// The database did not answer: the device is full, or is closing. Try again.
    Db(rusqlite::Error),
    /// The group encryption refused.
    Mls(String),
    Rule(wire_policy::Deny),
    /// Something that is not possible as things stand, such as writing in a group one is not in.
    No(&'static str),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::Db(e)
    }
}
impl From<wire_policy::Deny> for Error {
    fn from(d: wire_policy::Deny) -> Self {
        Self::Rule(d)
    }
}
pub type Res<T> = Result<T, Error>;

/// The kind of the error and nothing of what was being read: errors end up in logs.
///
/// OpenMLS wraps the errors of the database in many different ones of its own. A full disk is not a group that does not
/// hold: it has to be told apart, because the first is tried again for as long as it takes.
pub(crate) fn mls(e: impl std::fmt::Debug) -> Error {
    let text = format!("{e:?}");
    if text.contains("SqliteFailure(") {
        return Error::Db(rusqlite::Error::InvalidQuery);
    }
    Error::Mls(text.split(['"', '[', '{']).next().unwrap_or_default().chars().take(120).collect())
}
