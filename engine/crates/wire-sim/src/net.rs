//! What the tools that connect to a real server need: a clock, and the papers that the web app would give.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use std::time::{SystemTime, UNIX_EPOCH};
use wire_types::AccountId;

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn token_key() -> SigningKey {
    SigningKey::from_slice(&[7; 32]).unwrap()
}
/// The public half, for the server that is going to be tried.
pub fn keys() -> String {
    let p = token_key().verifying_key().to_sec1_point(false);
    format!(
        r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"load","x":"{}","y":"{}"}}]}}"#,
        B64.encode(p.x().unwrap()),
        B64.encode(p.y().unwrap())
    )
}
fn write(key: &SigningKey, head: &str, claims: &str) -> Vec<u8> {
    let body = format!("{}.{}", B64.encode(head), B64.encode(claims));
    let s: Signature = key.sign(body.as_bytes());
    format!("{body}.{}", B64.encode(s.to_bytes())).into_bytes()
}
const HEAD: &str = r#"{"alg":"ES256","kid":"load"}"#;
fn claims(a: AccountId, issuer: &str, audience: &str, from: u64) -> String {
    format!(r#"{{"iss":"{issuer}","aud":"{audience}","iat":{from},"exp":{},"acc":"{}"}}"#, from + 600, hex(&a.0))
}
const OURS: &str = "https://ledgerchat.org";
pub fn token(a: AccountId) -> Vec<u8> {
    write(&token_key(), HEAD, &claims(a, OURS, "wire", now() / 1000))
}

/// One that the web app gave ten minutes ago: the server takes it for some seconds more, and then never again.
pub fn token_that_ends(a: AccountId, in_seconds: u64) -> Vec<u8> {
    // The server allows a minute of difference between clocks.
    write(&token_key(), HEAD, &claims(a, OURS, "wire", now() / 1000 - 660 + in_seconds))
}

/// Tokens that must not open anything.
#[derive(Clone, Copy, Debug)]
pub enum Forged {
    Expired,
    OfTomorrow,
    ForAnotherThing,
    OfAnotherApp,
    WithoutSignature,
    OfAnotherAlgorithm,
    SignedByAnother,
    ChangedAfterwards,
    ForSomeYears,
    Nothing,
}
impl Forged {
    pub const ALL: [Self; 10] = [
        Self::Expired,
        Self::OfTomorrow,
        Self::ForAnotherThing,
        Self::OfAnotherApp,
        Self::WithoutSignature,
        Self::OfAnotherAlgorithm,
        Self::SignedByAnother,
        Self::ChangedAfterwards,
        Self::ForSomeYears,
        Self::Nothing,
    ];
}
pub fn forged(a: AccountId, how: Forged) -> Vec<u8> {
    let (key, t) = (token_key(), now() / 1000);
    let good = claims(a, OURS, "wire", t);
    match how {
        Forged::Expired => write(&key, HEAD, &claims(a, OURS, "wire", t - 700)),
        Forged::OfTomorrow => write(&key, HEAD, &claims(a, OURS, "wire", t + 86_400)),
        // The one that the same app signs for the old network.
        Forged::ForAnotherThing => write(&key, HEAD, &claims(a, OURS, "xmtp", t)),
        Forged::OfAnotherApp => write(&key, HEAD, &claims(a, "https://example.org", "wire", t)),
        Forged::WithoutSignature => {
            format!("{}.{}.", B64.encode(r#"{"alg":"none","kid":"load"}"#), B64.encode(good)).into_bytes()
        }
        Forged::OfAnotherAlgorithm => write(&key, r#"{"alg":"HS256","kid":"load"}"#, &good),
        Forged::SignedByAnother => write(&SigningKey::from_slice(&[8; 32]).unwrap(), HEAD, &good),
        Forged::ChangedAfterwards => {
            let of_another =
                String::from_utf8(write(&key, HEAD, &claims(AccountId([1; 32]), OURS, "wire", t))).unwrap();
            let signature = of_another.rsplit('.').next().unwrap();
            format!("{}.{}.{signature}", B64.encode(HEAD), B64.encode(good)).into_bytes()
        }
        Forged::ForSomeYears => {
            write(&key, HEAD, &good.replace(&format!("\"exp\":{}", t + 600), &format!("\"exp\":{}", t + 90_000_000)))
        }
        Forged::Nothing => Vec::new(),
    }
}
