//! What travels on a connection, around the requests.

use crate::{sign, verify, wire_enum, wire_struct, Blob, DeviceId, Push, Refusal, Request, Response, Wire};
use ed25519_dalek::SigningKey;

wire_struct! {
    /// The first thing the server says.
    pub struct Hello {
        /// Its name. A device signs it, so what it signs for one server is no use on another.
        pub server: Blob<100>,
        pub challenge: [u8; 32],
        /// Milliseconds since 1970, by the clock of the server. There are phones with another year, and the keys that a device
        /// leaves say until when they are good.
        pub now: u64,
    }
    /// Two keys for one door: the token says that the person is signed in to Ledger Chat, and the signature that this is
    /// one of their devices. With one of them alone nobody comes in.
    pub struct Auth {
        pub device: DeviceId,
        pub token: Blob<4096>,
        pub signature: [u8; 64],
    }
    pub struct Ask { pub n: u32, pub request: Request }
    pub struct Answer { pub n: u32, pub response: Response }
}
wire_enum! {
    pub enum FromServer {
        1 => Hello(Hello),
        2 => Ready,
        3 => Answer(Answer),
        4 => Push(Push),
        5 => Goodbye(Refusal),
    }
}
wire_enum! {
    pub enum FromDevice {
        1 => Auth(Auth),
        2 => Ask(Ask),
    }
}

impl Auth {
    pub fn new(key: &SigningKey, hello: &Hello, token: Vec<u8>) -> Self {
        let device = DeviceId(key.verifying_key().to_bytes());
        Self { device, token: Blob(token), signature: sign(key, "hello", &hello.to_bytes()) }
    }
    pub fn is_for(&self, hello: &Hello) -> bool {
        verify(&self.device.0, "hello", &hello.to_bytes(), &self.signature)
    }
}
