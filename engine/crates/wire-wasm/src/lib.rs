//! The engine inside a worker of a web page.
//!
//! Bytes in, bytes out: requests, answers and news go to `lib/wire`, which has the connection. Nothing here knows what
//! a server is, except in the laboratory (`lab`).
#![cfg(target_arch = "wasm32")]

#[cfg(feature = "lab")]
mod lab;

use rusqlite::{Connection, OpenFlags};
use sqlite_wasm_vfs::sahpool::{install, OpfsSAHPoolCfgBuilder, OpfsSAHPoolUtil};
use wasm_bindgen::prelude::*;
use wire_core::{Engine, Setup};
use wire_types::*;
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

/// A device that its account may not have let in yet.
#[wasm_bindgen]
pub struct NewDevice {
    setup: Setup,
}

#[wasm_bindgen]
impl NewDevice {
    #[wasm_bindgen(constructor)]
    pub fn new(disk: &Disk, name: &str, key: &[u8]) -> Result<NewDevice, JsError> {
        Ok(Self { setup: Setup::open(disk.database(name, key)?, random).map_err(fail)? })
    }
    pub fn id(&self) -> Vec<u8> {
        self.setup.device().0.to_vec()
    }
    /// The text that the person signs. `chain` is what the account has said before, as the server gives it.
    pub fn text(&self, address: &[u8], chain: &[u8], now_ms: f64) -> Result<String, JsError> {
        Ok(self.statement(address, chain, now_ms)?.0.text())
    }
    fn statement(&self, address: &[u8], chain: &[u8], now_ms: f64) -> Result<(Statement, Chain), JsError> {
        let chain = if chain.is_empty() { Chain::default() } else { Chain::from_bytes(chain).map_err(fail)? };
        let address = fixed(address, "an address has 20 bytes")?;
        Ok((self.setup.statement(address, &chain.0, now_ms as u64).map_err(fail)?, chain))
    }
    /// With the signature of that same text, the device is in.
    pub fn admit(self, address: &[u8], chain: &[u8], now_ms: f64, signature: &[u8]) -> Result<Device, JsError> {
        let (statement, mut chain) = self.statement(address, chain, now_ms)?;
        chain.0.push(SignedStatement { statement, signature: fixed(signature, "a signature has 65 bytes")? });
        Ok(Device { engine: self.setup.admit(&chain.0).map_err(fail)? })
    }
    /// A device that was let in before, or nothing.
    pub fn start(self) -> Result<Option<Device>, JsError> {
        Ok(self.setup.start().map_err(fail)?.ok().map(|engine| Device { engine }))
    }
}

#[wasm_bindgen]
pub struct Device {
    engine: Engine,
}

#[wasm_bindgen]
impl Device {
    pub fn account(&self) -> Vec<u8> {
        self.engine.me().account.0.to_vec()
    }
    /// The answer to the greeting of the server.
    pub fn auth(&self, hello: &[u8], token: Vec<u8>) -> Result<Vec<u8>, JsError> {
        let hello = Hello::from_bytes(hello).map_err(fail)?;
        Ok(Auth::new(self.engine.device_key(), &hello, token).to_bytes())
    }
    pub fn connected(&mut self) {
        self.engine.connected();
    }
    pub fn heard(&mut self, push: &[u8]) -> Result<(), JsError> {
        self.engine.heard(&Push::from_bytes(push).map_err(fail)?).map_err(fail)
    }
    pub fn next(&mut self, now_ms: f64) -> Result<Option<Vec<u8>>, JsError> {
        Ok(self.engine.next_request(now_ms as u64).map_err(fail)?.map(|r| r.to_bytes()))
    }
    pub fn answer(&mut self, request: &[u8], response: &[u8], now_ms: f64) -> Result<(), JsError> {
        let (r, a) = (Request::from_bytes(request).map_err(fail)?, Response::from_bytes(response).map_err(fail)?);
        self.engine.handle(&r, a, now_ms as u64).map_err(fail)
    }
    #[wasm_bindgen(js_name = openPrivate)]
    pub fn open_private(&mut self, account: &[u8]) -> Result<Vec<u8>, JsError> {
        Ok(self.engine.open_dm(AccountId(fixed(account, "an account has 32 bytes")?)).map_err(fail)?.0.to_vec())
    }
    pub fn send(&mut self, group: &[u8], kind: u16, body: &[u8], now_ms: f64) -> Result<Vec<u8>, JsError> {
        let group = GroupId(fixed(group, "a group has 32 bytes")?);
        Ok(self.engine.send(group, kind, body, now_ms as u64).map_err(fail)?.to_vec())
    }
}
