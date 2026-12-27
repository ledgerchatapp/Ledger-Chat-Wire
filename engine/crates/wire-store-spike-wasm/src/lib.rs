//! F0, task 3 (docs/plan/PROMPT_MOTOR_PROPIO_2026-12-27.md): an encrypted SQLite in the private files of the browser.
//!
//! Only to measure and to try to break. It is not `wire-store`: there are no migrations, no outbox and no search here.
#![cfg(target_arch = "wasm32")]
#![deny(unsafe_code)]

use rusqlite::{params, Connection, OpenFlags};
use sqlite_wasm_rs::WasmOsCallback;
use sqlite_wasm_vfs::sahpool::{install, OpfsSAHPoolCfgBuilder};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// The browser's files, and the layer that encrypts what goes to them: the second name is "multipleciphers-" and the first.
const FILES: &core::ffi::CStr = c"wire-f0";
const SEALED: &str = "multipleciphers-wire-f0";

/// Prepares the folder. A second tab with the same folder is refused: the files have one owner.
#[allow(unsafe_code)]
#[wasm_bindgen]
pub async fn prepare(folder: &str) -> Result<(), JsError> {
    let options = OpfsSAHPoolCfgBuilder::new().vfs_name(&FILES.to_string_lossy()).directory(folder).build();
    install::<WasmOsCallback>(&options, false).await?;
    // SAFETY: the name ends in zero and SQLite copies it.
    let code = unsafe { sqlite_wasm_rs::sqlite3mc_vfs_create(FILES.as_ptr(), 0) };
    if code == 0 {
        Ok(())
    } else {
        Err(JsError::new(&format!("no encrypting layer ({code})")))
    }
}

/// Hands over the key as it is, without the derivation meant for passwords: `raw:` and its 64 hexadecimal digits. With any other
/// length SQLite3 Multiple Ciphers 2.6.1 would take the text for a password and say nothing, so the length is checked here.
#[allow(unsafe_code)]
fn unlock(db: &Connection, key: &[u8]) -> Result<(), JsError> {
    if key.len() != 32 {
        return Err(JsError::new("the key must have 32 bytes"));
    }
    let mut text = Zeroizing::new(Vec::with_capacity(68));
    text.extend_from_slice(b"raw:");
    for byte in key {
        text.push(b"0123456789abcdef"[usize::from(byte >> 4)]);
        text.push(b"0123456789abcdef"[usize::from(byte & 15)]);
    }
    // SAFETY: `db` is open through the call, the pointer and the length are those of `text`, and SQLite copies what it needs.
    let code = unsafe {
        sqlite_wasm_rs::sqlite3_key(db.handle().cast(), text.as_ptr().cast(), text.len() as core::ffi::c_int)
    };
    if code == 0 {
        Ok(())
    } else {
        Err(JsError::new(&format!("the key was refused ({code})")))
    }
}

#[wasm_bindgen]
pub struct Store {
    db: Connection,
}

#[wasm_bindgen]
impl Store {
    /// `key`: 32 bytes, or none for the control without encryption.
    #[wasm_bindgen(constructor)]
    pub fn new(name: &str, key: Option<Vec<u8>>) -> Result<Store, JsError> {
        let key = key.map(Zeroizing::new);
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE;
        let db = Connection::open_with_flags_and_vfs(name, flags, SEALED)?;
        if let Some(key) = &key {
            unlock(&db, key)?;
        }
        // One owner, so no shared memory. FULL: what was answered "kept" is kept if the page dies.
        // The first real reading comes right after: with another key it fails here and not later.
        db.execute_batch(
            "PRAGMA locking_mode = EXCLUSIVE;
             PRAGMA journal_mode = TRUNCATE;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY, chat INTEGER NOT NULL, body TEXT NOT NULL) STRICT;
             CREATE INDEX IF NOT EXISTS by_chat ON messages (chat, id);",
        )?;
        Ok(Store { db })
    }

    /// Messages `from..from + count` in one transaction, spread over fifty chats.
    pub fn add(&mut self, from: i32, count: i32, body: &str) -> Result<(), JsError> {
        let all = self.db.transaction()?;
        {
            let mut one = all.prepare_cached("INSERT INTO messages (id, chat, body) VALUES (?1, ?2, ?3)")?;
            for id in from..from + count {
                one.execute(params![id, id % 50, format!("{id} {body}")])?;
            }
        }
        all.commit()?;
        Ok(())
    }

    /// The last messages of a chat, as when it is opened.
    pub fn last(&self, chat: i32, count: i32) -> Result<Vec<String>, JsError> {
        let mut find = self.db.prepare_cached("SELECT body FROM messages WHERE chat = ?1 ORDER BY id DESC LIMIT ?2")?;
        let rows = find.query_map([chat, count], |row| row.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn count(&self) -> Result<i32, JsError> {
        Ok(self.db.query_row("SELECT count(*) FROM messages", [], |row| row.get(0))?)
    }

    /// "ok" when every page is whole.
    pub fn whole(&self) -> Result<String, JsError> {
        Ok(self.db.query_row("PRAGMA integrity_check", [], |row| row.get(0))?)
    }

    pub fn cipher(&self) -> Result<String, JsError> {
        Ok(self.db.query_row("PRAGMA cipher", [], |row| row.get(0))?)
    }
}
