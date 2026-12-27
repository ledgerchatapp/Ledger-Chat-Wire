//! The door between `wire-spike` and a page. It holds one conversation, and the page does the timing with its own clock.
#![cfg(target_arch = "wasm32")]
// wasm-bindgen writes `unsafe` in what it generates; there is none written by hand here.
#![deny(unsafe_op_in_unsafe_fn)]

use wasm_bindgen::prelude::*;
use wire_spike::{check, group, read, wire, Pair, SpikeError, SUITE};

#[cfg(feature = "libcrux")]
mod chosen {
    pub type Provider = openmls_libcrux_crypto::Provider;
    pub const NAME: &str = "libcrux";
    pub fn provider() -> super::Out<Provider> {
        Provider::new().map_err(|e| super::SpikeError("provider", format!("{e:?}")))
    }
}
#[cfg(not(feature = "libcrux"))]
mod chosen {
    pub type Provider = openmls_rust_crypto::OpenMlsRustCrypto;
    pub const NAME: &str = "rustcrypto";
    pub fn provider() -> super::Out<Provider> {
        Ok(Provider::default())
    }
}
type Out<T> = std::result::Result<T, SpikeError>;
fn told(e: SpikeError) -> JsError {
    JsError::new(&e.to_string())
}

#[wasm_bindgen]
pub struct Chat {
    pair: Pair<chosen::Provider>,
    text_bytes: usize,
    /// Written by Ana and not read yet.
    waiting: Vec<Vec<u8>>,
}

#[wasm_bindgen]
impl Chat {
    /// Makes the chat and does every check of `wire_spike::check`. An error if any fails.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<Chat, JsError> {
        let (pair, text_bytes) =
            check(chosen::provider().map_err(told)?, chosen::provider().map_err(told)?).map_err(told)?;
        Ok(Chat { pair, text_bytes, waiting: Vec::new() })
    }

    /// [suite, key package, chat of two, one text], in bytes but for the first.
    pub fn sizes(&self) -> Vec<u32> {
        [usize::from(u16::from(SUITE)), self.pair.key_package_bytes, self.pair.creation_bytes, self.text_bytes]
            .map(|n| n as u32)
            .to_vec()
    }

    pub fn write(&mut self, how_many: u32) -> Result<(), JsError> {
        for n in 0..how_many {
            let sent = self.pair.ana.say(&mut self.pair.of_ana, format!("mensaje {n}").as_bytes()).map_err(told)?;
            self.waiting.push(wire(&sent).map_err(told)?);
        }
        Ok(())
    }

    /// Bruno reads what is waiting. Gives how many he read.
    pub fn read(&mut self) -> Result<u32, JsError> {
        let mut n = 0;
        for bytes in std::mem::take(&mut self.waiting) {
            let text = self.pair.bruno.open(&mut self.pair.of_bruno, read(&bytes).map_err(told)?).map_err(told)?;
            if text.as_deref() != Some(format!("mensaje {n}").as_bytes()) {
                return Err(JsError::new("Bruno read something else"));
            }
            n += 1;
        }
        Ok(n)
    }
}

#[wasm_bindgen]
pub fn provider_name() -> String {
    chosen::NAME.into()
}

/// [change, welcome, renewal just after], in bytes.
#[wasm_bindgen]
pub fn make_group(size: u32) -> Result<Vec<u32>, JsError> {
    Ok(group(size as usize, chosen::provider).map_err(told)?.map(|n| n as u32).to_vec())
}
