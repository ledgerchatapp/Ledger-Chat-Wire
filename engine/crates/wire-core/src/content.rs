//! What goes inside a sealed message.

use wire_types::{wire_struct, Blob, DecodeError, MessageId, Reader, Wire};

/// The text, or whatever the app puts there. Files travel apart, with their key in here.
pub const MAX_BODY: usize = 500 * 1024;
/// A message of the engine itself: its writer leaves the group. The app never sees it.
pub const KIND_LEAVE: u16 = 0xFFFE;

wire_struct! {
    pub struct Content {
        /// The same as outside: what the server put on the envelope has to match what is inside.
        pub id: MessageId,
        /// 1, 2, 3… for each device in each group. A number that is missing is a message that did not arrive.
        pub counter: u64,
        /// Milliseconds since 1970, by the clock of who writes.
        pub sent_at: u64,
        pub kind: u16,
        pub body: Blob<MAX_BODY>,
    }
}

/// The sizes that an envelope can have. From outside, only which of them it is can be told.
const SIZES: [usize; 7] = [256, 1024, 4 * 1024, 16 * 1024, 64 * 1024, 256 * 1024, 512 * 1024];

impl Content {
    pub fn padded(&self) -> Vec<u8> {
        let mut out = self.to_bytes();
        let size = SIZES.into_iter().find(|s| *s >= out.len()).unwrap_or(out.len());
        out.resize(size, 0);
        out
    }
    pub fn from_padded(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let c = Self::read(&mut r)?;
        let used = c.to_bytes().len();
        if bytes.iter().skip(used).any(|b| *b != 0) {
            return Err(DecodeError::Trailing);
        }
        // SQLite counts up to here. A larger number is not a message: it is somebody trying to stop this device.
        if c.counter > i64::MAX as u64 || c.sent_at > i64::MAX as u64 {
            return Err(DecodeError::Invalid);
        }
        Ok(c)
    }
}
