//! One way to write bytes and one way to read them.
//!
//! Every length is checked against its limit, and against what is left to read, before any memory is set aside: a
//! message that says it is a gigabyte long costs nothing. Whatever is left over at the end is an error, so two
//! different strings of bytes never mean the same thing.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// It ends before it should.
    Short,
    /// Longer than its limit.
    TooLong,
    /// Bytes left over at the end.
    Trailing,
    /// A value that means nothing here.
    Invalid,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DecodeError::Short => "the message is cut short",
            DecodeError::TooLong => "the message is longer than allowed",
            DecodeError::Trailing => "the message has bytes left over",
            DecodeError::Invalid => "the message has a value with no meaning",
        })
    }
}
impl std::error::Error for DecodeError {}

pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or(DecodeError::Short)?;
        self.rest = tail;
        Ok(head)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        self.take(N)?.try_into().map_err(|_| DecodeError::Short)
    }
    /// A length, never above `max`.
    pub fn length(&mut self, max: usize) -> Result<usize, DecodeError> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        if n > max {
            return Err(DecodeError::TooLong);
        }
        Ok(n)
    }
    pub fn end(self) -> Result<(), DecodeError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::Trailing)
        }
    }
}

pub trait Wire: Sized {
    fn write(&self, out: &mut Vec<u8>);
    fn read(from: &mut Reader<'_>) -> Result<Self, DecodeError>;

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }
    fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let v = Self::read(&mut r)?;
        r.end()?;
        Ok(v)
    }
}

macro_rules! number {
    ($($t:ty),*) => {$(
        impl Wire for $t {
            fn write(&self, out: &mut Vec<u8>) { out.extend_from_slice(&self.to_be_bytes()); }
            fn read(from: &mut Reader<'_>) -> Result<Self, DecodeError> { Ok(<$t>::from_be_bytes(from.array()?)) }
        }
    )*};
}
number!(u8, u16, u32, u64);

impl Wire for bool {
    fn write(&self, out: &mut Vec<u8>) {
        out.push(u8::from(*self));
    }
    fn read(from: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match u8::read(from)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError::Invalid),
        }
    }
}

impl<const N: usize> Wire for [u8; N] {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
    fn read(from: &mut Reader<'_>) -> Result<Self, DecodeError> {
        from.array()
    }
}

impl<T: Wire> Wire for Option<T> {
    fn write(&self, out: &mut Vec<u8>) {
        self.is_some().write(out);
        if let Some(v) = self {
            v.write(out);
        }
    }
    fn read(from: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(if bool::read(from)? { Some(T::read(from)?) } else { None })
    }
}

impl<T: Wire> Wire for Box<T> {
    fn write(&self, out: &mut Vec<u8>) {
        self.as_ref().write(out);
    }
    fn read(from: &mut Reader<'_>) -> Result<Self, DecodeError> {
        T::read(from).map(Self::new)
    }
}

/// Bytes, at most `MAX`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Blob<const MAX: usize>(pub Vec<u8>);

impl<const MAX: usize> fmt::Debug for Blob<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} bytes", self.0.len())
    }
}
impl<const MAX: usize> Wire for Blob<MAX> {
    fn write(&self, out: &mut Vec<u8>) {
        (self.0.len() as u32).write(out);
        out.extend_from_slice(&self.0);
    }
    fn read(from: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let n = from.length(MAX)?;
        Ok(Self(from.take(n)?.to_vec()))
    }
}

/// A list, at most `MAX` long.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct List<T, const MAX: usize>(pub Vec<T>);

impl<T, const MAX: usize> Default for List<T, MAX> {
    fn default() -> Self {
        Self(Vec::new())
    }
}
impl<T: Wire, const MAX: usize> Wire for List<T, MAX> {
    fn write(&self, out: &mut Vec<u8>) {
        (self.0.len() as u32).write(out);
        self.0.iter().for_each(|v| v.write(out));
    }
    fn read(from: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let n = from.length(MAX)?;
        // Grows as it reads: the length alone never reserves anything.
        let mut v = Vec::new();
        for _ in 0..n {
            v.push(T::read(from)?);
        }
        Ok(Self(v))
    }
}

/// A struct whose bytes are its fields, in order.
#[macro_export]
macro_rules! wire_struct {
    ($($(#[$m:meta])* pub struct $n:ident { $($(#[$fm:meta])* pub $f:ident : $t:ty),* $(,)? })*) => {$(
        $(#[$m])* #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $n { $($(#[$fm])* pub $f: $t),* }
        impl $crate::Wire for $n {
            fn write(&self, _out: &mut Vec<u8>) { $($crate::Wire::write(&self.$f, _out);)* }
            fn read(_from: &mut $crate::Reader<'_>) -> Result<Self, $crate::DecodeError> {
                Ok(Self { $($f: $crate::Wire::read(_from)?),* })
            }
        }
    )*};
}

/// An enum written as one byte that says which, and then its value.
#[macro_export]
macro_rules! wire_enum {
    ($(#[$m:meta])* pub enum $n:ident { $($(#[$vm:meta])* $tag:literal => $v:ident $(($t:ty))?),* $(,)? }) => {
        $(#[$m])* #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum $n { $($(#[$vm])* $v $(($t))?),* }
        impl $crate::Wire for $n {
            fn write(&self, out: &mut Vec<u8>) {
                match self { $($crate::wire_enum!(@pat $n $v x $(($t))?) => { out.push($tag); $crate::wire_enum!(@write out x $(($t))?); }),* }
            }
            fn read(from: &mut $crate::Reader<'_>) -> Result<Self, $crate::DecodeError> {
                match <u8 as $crate::Wire>::read(from)? {
                    $($tag => Ok($crate::wire_enum!(@read from $n $v $(($t))?)),)*
                    _ => Err($crate::DecodeError::Invalid),
                }
            }
        }
    };
    (@pat $n:ident $v:ident $x:ident ($t:ty)) => { $n::$v($x) };
    (@pat $n:ident $v:ident $x:ident) => { $n::$v };
    (@write $o:ident $x:ident ($t:ty)) => { $crate::Wire::write($x, $o) };
    (@write $o:ident $x:ident) => { let _ = &$o; };
    (@read $f:ident $n:ident $v:ident ($t:ty)) => { $n::$v(<$t as $crate::Wire>::read($f)?) };
    (@read $f:ident $n:ident $v:ident) => { $n::$v };
}
