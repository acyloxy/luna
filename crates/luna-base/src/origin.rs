use crate::ids::{ByteSpan, PcSpan, ProtoId};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Origin {
    pub proto: Option<ProtoId>,
    pub pc: Option<PcSpan>,
    pub bytes: Option<ByteSpan>,
}

impl Origin {
    pub const fn unknown() -> Self {
        Self {
            proto: None,
            pc: None,
            bytes: None,
        }
    }

    pub const fn bytes(span: ByteSpan) -> Self {
        Self {
            proto: None,
            pc: None,
            bytes: Some(span),
        }
    }
}
