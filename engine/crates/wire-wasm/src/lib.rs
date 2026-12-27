//! The engine inside a worker of a web page.
//!
//! It is `wire-app` with a database in the page's private files. `lib/wire/worker.ts` runs it and has the connection.
//! Nothing here knows what a server is, except in the laboratory (`lab`).
#![cfg(target_arch = "wasm32")]

#[cfg(feature = "lab")]
mod lab;

use rsqlite_vfs::VfsFilesManager;
use rusqlite::{Connection, OpenFlags};
use sqlite_wasm_vfs::sahpool::{install, OpfsSAHPoolCfgBuilder, OpfsSAHPoolUtil};
use wasm_bindgen::prelude::*;
use wire_app::App;
use wire_types::hex;
use zeroize::Zeroizing;

const VFS: &str = "wire";
const CIPHERED: &str = "multipleciphers-wire";

fn fail(e: impl std::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}
fn fixed<const N: usize>(b: &[u8], what: &str) -> Result<[u8; N], JsError> {
    b.try_into().map_err(|_| JsError::new(what))
}
fn random(out: &mut [u8]) {
    // Without good randomness there is no engine: it stops here and not later, with weak keys.
    if getrandom::fill(out).is_err() {
        wasm_bindgen::throw_str("this browser gives no randomness");
    }
}

/// Hands over the key as it is, without the derivation meant for passwords: `raw:` and its 64 digits. With any other length
/// SQLite3 Multiple Ciphers 2.6.1 takes the text for a password and says nothing (docs/wire/STATUS.md), so it is checked here.
#[allow(unsafe_code)]
fn unlock(db: &Connection, key: &[u8]) -> Result<(), JsError> {
    let key = Zeroizing::new(fixed::<32>(key, "the key of the database has 32 bytes")?);
    let text = Zeroizing::new(format!("raw:{}", *Zeroizing::new(hex(&*key))));
    // SAFETY: `db` is open through the call, the pointer and the length are those of `text`, and SQLite copies what it needs.
    let code = unsafe {
        sqlite_wasm_rs::sqlite3_key(db.handle().cast(), text.as_ptr().cast(), text.len() as core::ffi::c_int)
    };
    if code == 0 {
        Ok(())
    } else {
        Err(fail(format!("the key was refused ({code})")))
    }
}

/// The private files of the page, open for this worker only.
#[wasm_bindgen]
pub struct Disk {
    pool: OpfsSAHPoolUtil,
}

#[wasm_bindgen]
impl Disk {
    /// Fails if another worker has them: there is one engine for each folder.
    pub async fn open(folder: String) -> Result<Disk, JsError> {
        let config = OpfsSAHPoolCfgBuilder::new().vfs_name(VFS).directory(&folder).build();
        let pool =
            install::<sqlite_wasm_rs::WasmOsCallback>(&config, false).await.map_err(|e| fail(format!("{e:?}")))?;
        // SAFETY: both names are static and end in zero, and SQLite copies what it needs. It is called once, right after
        // the layer below was registered under the first name.
        #[allow(unsafe_code)]
        let done = unsafe { sqlite_wasm_rs::sqlite3mc_vfs_create(c"wire".as_ptr().cast(), 0) };
        if done != 0 {
            return Err(fail(format!("the ciphered layer answered {done}")));
        }
        Ok(Self { pool })
    }
    /// Throws a database away. For one whose key is lost: nobody can open it any more.
    pub fn forget(&self, name: &str) -> Result<(), JsError> {
        for file in [name.to_owned(), format!("{name}-journal")] {
            self.pool.remove(&file).map_err(|e| fail(format!("{e:?}")))?;
        }
        Ok(())
    }
    /// How many files there is room for. Each database needs two while it writes.
    pub fn room(&self) -> usize {
        self.pool.capacity()
    }

    /// Opens the database of an account, whole behind `key` (32 bytes): text, names and the keys of the groups.
    pub(crate) fn database(&self, name: &str, key: &[u8]) -> Result<Connection, JsError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE;
        let db = Connection::open_with_flags_and_vfs(name, flags, CIPHERED).map_err(fail)?;
        unlock(&db, key)?;
        db.execute_batch("PRAGMA journal_mode = TRUNCATE; PRAGMA synchronous = FULL; PRAGMA temp_store = MEMORY;")
            .map_err(fail)?;
        // With another key this is where it is seen.
        db.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(()))
            .map_err(|_| JsError::new("the database does not open with this key"))?;
        Ok(db)
    }
}

/// One device of one person (`wire-app`), over its encrypted database.
#[wasm_bindgen]
pub struct Wire {
    app: App,
}

#[wasm_bindgen]
impl Wire {
    #[wasm_bindgen(constructor)]
    pub fn new(disk: &Disk, name: &str, key: &[u8], address: &[u8]) -> Result<Wire, JsError> {
        let address = fixed(address, "an address has 20 bytes")?;
        Ok(Self { app: App::open(disk.database(name, key)?, address, random).map_err(fail)? })
    }
    /// A socket is open. This is the token of the web app for it.
    pub fn opened(&mut self, token: String) {
        self.app.opened(token.into_bytes());
    }
    pub fn closed(&mut self) {
        self.app.closed();
    }
    pub fn received(&mut self, bytes: &[u8], now_ms: f64) -> Result<(), JsError> {
        self.app.received(bytes, now_ms as u64).map_err(fail)
    }
    /// What has to be sent now, in order.
    pub fn outgoing(&mut self, now_ms: f64) -> Result<Vec<js_sys::Uint8Array>, JsError> {
        let all = self.app.outgoing(now_ms as u64).map_err(fail)?;
        Ok(all.iter().map(|b| js_sys::Uint8Array::from(b.as_slice())).collect())
    }
    #[wasm_bindgen(js_name = wakeAt)]
    pub fn wake_at(&self) -> Option<f64> {
        self.app.wake_at().map(|t| t as f64)
    }
    /// A list in JSON.
    pub fn news(&mut self) -> String {
        serde_json::Value::Array(self.app.news()).to_string()
    }
    pub fn signed(&mut self, signature: &[u8], at: f64) -> Result<(), JsError> {
        self.app.signed(signature, at as u64).map_err(fail)
    }
    /// A question or an order, with what it takes and what it gives in JSON.
    pub fn call(&mut self, name: &str, args: &str, now_ms: f64) -> Result<String, JsError> {
        let args = serde_json::from_str(args).map_err(fail)?;
        self.app.call(name, &args, now_ms as u64).map(|v| v.to_string()).map_err(fail)
    }
}
