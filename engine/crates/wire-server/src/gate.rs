//! The door: who may talk to the server at all.
//!
//! The token is the one that the web app signs after a session (ES256, ten minutes). Its public keys are written in the
//! configuration and not downloaded: if the web app is down, the messages go on.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde_json::Value;
use std::collections::BTreeMap;
use wire_types::AccountId;

pub const AUDIENCE: &str = "wire";
const SLACK_SECS: u64 = 60;

pub struct Gate {
    keys: BTreeMap<String, VerifyingKey>,
    issuer: String,
}

fn at<'a>(v: &'a Value, name: &str) -> &'a Value {
    v.get(name).unwrap_or(&Value::Null)
}

impl Gate {
    /// `jwks` is a public key set with P-256 keys. Without a key that can be read there is no server: it does not open
    /// the door to everybody, it does not start.
    pub fn new(jwks: &str, issuer: &str) -> Result<Self, String> {
        let set: Value = serde_json::from_str(jwks).map_err(|_| "the key set is not JSON")?;
        let mut keys = BTreeMap::new();
        for k in at(&set, "keys").as_array().ok_or("the key set has no keys")? {
            if k.get("d").is_some() {
                return Err("the key set has a private key in it".into());
            }
            let part =
                |n: &str| at(k, n).as_str().and_then(|v| URL_SAFE_NO_PAD.decode(v).ok()).filter(|v| v.len() == 32);
            let (Some(x), Some(y), Some(kid), Some("P-256")) =
                (part("x"), part("y"), at(k, "kid").as_str(), at(k, "crv").as_str())
            else {
                return Err("the key set has a key that cannot be read".into());
            };
            let point = [&[4u8][..], &x, &y].concat();
            keys.insert(
                kid.to_owned(),
                VerifyingKey::from_sec1_bytes(&point).map_err(|_| "a key is not on its curve")?,
            );
        }
        if keys.is_empty() {
            return Err("the key set is empty".into());
        }
        Ok(Self { keys, issuer: issuer.to_owned() })
    }

    /// The account that the token speaks for.
    pub fn account(&self, token: &[u8], now_secs: u64) -> Option<AccountId> {
        let token = std::str::from_utf8(token).ok()?;
        let mut parts = token.split('.');
        let (head, claims, signature) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        let json = |p: &str| serde_json::from_slice::<Value>(&URL_SAFE_NO_PAD.decode(p).ok()?).ok();
        let h = json(head)?;
        if at(&h, "alg") != "ES256" || h.get("crit").is_some() {
            return None;
        }
        let key = self.keys.get(at(&h, "kid").as_str()?)?;
        let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature).ok()?).ok()?;
        key.verify(token.get(..head.len() + 1 + claims.len())?.as_bytes(), &signature).ok()?;
        let c = json(claims)?;
        let time = |n: &str| at(&c, n).as_u64();
        let good = at(&c, "iss") == self.issuer.as_str()
            && at(&c, "aud") == AUDIENCE
            && time("exp")? + SLACK_SECS > now_secs
            && time("iat")? <= now_secs + SLACK_SECS
            && time("exp")? <= now_secs + 3_600;
        let account = at(&c, "acc").as_str().filter(|_| good)?;
        let bytes = (0..64)
            .step_by(2)
            .map(|i| u8::from_str_radix(account.get(i..i + 2)?, 16).ok())
            .collect::<Option<Vec<_>>>()?;
        (account.len() == 64).then(|| bytes.try_into().ok().map(AccountId))?
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};

    const NOW: u64 = 1_800_000_000;
    fn b64(v: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(v)
    }
    fn key(n: u8) -> SigningKey {
        SigningKey::from_slice(&[n; 32]).unwrap()
    }
    fn set(k: &SigningKey, extra: &str) -> String {
        let p = k.verifying_key().to_sec1_point(false);
        let (x, y) = (b64(p.x().unwrap()), b64(p.y().unwrap()));
        format!(r#"{{"keys":[{{"kty":"EC","crv":"P-256","kid":"a","x":"{x}","y":"{y}"{extra}}}]}}"#)
    }
    fn token(k: &SigningKey, head: &str, claims: &str) -> Vec<u8> {
        let body = format!("{}.{}", b64(head.as_bytes()), b64(claims.as_bytes()));
        let s: Signature = k.sign(body.as_bytes());
        format!("{body}.{}", b64(&s.to_bytes())).into_bytes()
    }
    fn claims(iss: &str, aud: &str, iat: u64, exp: u64) -> String {
        format!(r#"{{"iss":"{iss}","aud":"{aud}","iat":{iat},"exp":{exp},"acc":"{}"}}"#, "ab".repeat(32))
    }
    const HEAD: &str = r#"{"alg":"ES256","kid":"a"}"#;

    #[test]
    fn a_good_token_says_whose_it_is() {
        let g = Gate::new(&set(&key(1), ""), "https://l").unwrap();
        let t = token(&key(1), HEAD, &claims("https://l", "wire", NOW, NOW + 600));
        assert_eq!(g.account(&t, NOW), Some(AccountId([0xab; 32])));
    }

    /// W10.
    #[test]
    fn any_other_is_turned_away() {
        let g = Gate::new(&set(&key(1), ""), "https://l").unwrap();
        let good = claims("https://l", "wire", NOW, NOW + 600);
        let none = r#"{"alg":"none","kid":"a"}"#;
        let bad = [
            ("signed with another key", token(&key(2), HEAD, &good)),
            ("of another key", token(&key(1), r#"{"alg":"ES256","kid":"b"}"#, &good)),
            ("without a signature", format!("{}.{}.", b64(none.as_bytes()), b64(good.as_bytes())).into_bytes()),
            ("that says it needs none", token(&key(1), none, &good)),
            ("over", token(&key(1), HEAD, &claims("https://l", "wire", NOW - 900, NOW - 100))),
            ("from the future", token(&key(1), HEAD, &claims("https://l", "wire", NOW + 900, NOW + 1_000))),
            ("good for years", token(&key(1), HEAD, &claims("https://l", "wire", NOW, NOW + 90_000_000))),
            ("for another service", token(&key(1), HEAD, &claims("https://l", "xmtp-backend", NOW, NOW + 600))),
            ("from somebody else", token(&key(1), HEAD, &claims("https://m", "wire", NOW, NOW + 600))),
            (
                "with no account",
                token(&key(1), HEAD, r#"{"iss":"https://l","aud":"wire","iat":1800000000,"exp":1800000600}"#),
            ),
            ("empty", Vec::new()),
            ("that is not text", vec![255; 50]),
        ];
        for (what, t) in bad {
            assert_eq!(g.account(&t, NOW), None, "a token {what}");
        }
        let mut t = token(&key(1), HEAD, &good);
        for i in 0..t.len() {
            t[i] ^= 1;
            assert_eq!(g.account(&t, NOW), None, "byte {i} changed");
            t[i] ^= 1;
        }
    }

    #[test]
    fn without_keys_there_is_no_server() {
        for bad in ["", "{}", r#"{"keys":[]}"#, &set(&key(1), r#","d":"AA""#)] {
            assert!(Gate::new(bad, "https://l").is_err(), "{bad}");
        }
    }
}
