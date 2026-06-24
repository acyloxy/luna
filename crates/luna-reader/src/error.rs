use luna_base::ids::ByteOffset;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReadErrorKind {
    Truncated,
    Overflow,
    InvalidLeb128,
    InvalidAlignment,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadError {
    pub kind: ReadErrorKind,
    pub offset: ByteOffset,
    pub message: String,
}

impl ReadError {
    pub fn new(kind: ReadErrorKind, offset: usize, message: impl Into<String>) -> Self {
        Self {
            kind,
            offset: ByteOffset(offset),
            message: message.into(),
        }
    }
}
