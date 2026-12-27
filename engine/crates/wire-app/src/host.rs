//! `wire-app-host`: the same [`App`] as in the browser, as a program. A question in JSON on each line of its standard
//! input, and an answer on each line of its output. For the tests of `lib/wire`, and for the agent.
//!
//! `{"i": 1, "do": "open", "address": "0x…", "db": "/a/file"}` → `{"i": 1, "ok": null}` or `{"i": 1, "error": "…"}`

use rusqlite::Connection;
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::time::{SystemTime, UNIX_EPOCH};
use wire_app::App;

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let all = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok());
    all.collect()
}

fn answer(app: &mut Option<App>, q: &Value) -> Result<Value, String> {
    let at = |name: &str| q.get(name).unwrap_or(&Value::Null);
    let text = |name: &str| at(name).as_str().ok_or_else(|| format!("{name} is missing"));
    let raw = |name: &str| text(name).and_then(|t| unhex(t).ok_or_else(|| format!("{name} is not hexadecimal")));
    let real = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    let now = at("now").as_u64().unwrap_or(real);
    if text("do")? == "open" {
        let db = match text("db")? {
            ":memory:" => Connection::open_in_memory(),
            path => Connection::open(path),
        };
        let address = raw("address")?.try_into().map_err(|_| "an address has 20 bytes")?;
        let random = |out: &mut [u8]| {
            // Without good randomness there is no engine.
            if getrandom::fill(out).is_err() {
                std::process::abort();
            }
        };
        *app = None;
        *app = Some(App::open(db.map_err(|e| e.to_string())?, address, random)?);
        return Ok(Value::Null);
    }
    let app = app.as_mut().ok_or("nothing is open")?;
    Ok(match text("do")? {
        "opened" => {
            app.opened(text("token")?.as_bytes().to_vec());
            Value::Null
        }
        "closed" => {
            app.closed();
            Value::Null
        }
        "received" => {
            app.received(&raw("bytes")?, now)?;
            Value::Null
        }
        "outgoing" => app.outgoing(now)?.iter().map(|b| wire_types::hex(b)).collect(),
        "news" => Value::Array(app.news()),
        "wakeAt" => json!(app.wake_at()),
        "toSign" => json!(app.to_sign(now)?),
        "signed" => {
            app.signed(&raw("signature")?, at("at").as_u64().ok_or("at is missing")?)?;
            Value::Null
        }
        "call" => app.call(text("name")?, at("args"), now)?,
        other => return Err(format!("nobody knows how to «{other}»")),
    })
}

fn main() -> std::io::Result<()> {
    let mut app = None;
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let q: Value = serde_json::from_str(&line?).unwrap_or(Value::Null);
        let i = q.get("i").cloned().unwrap_or(Value::Null);
        let said = match answer(&mut app, &q) {
            Ok(v) => json!({ "i": i, "ok": v }),
            Err(e) => json!({ "i": i, "error": e }),
        };
        writeln!(out, "{said}")?;
        out.flush()?;
    }
    Ok(())
}
