#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ProtoId(pub usize);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct InstId(pub usize);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Pc(pub u32);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ByteOffset(pub usize);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ByteSpan {
    pub start: ByteOffset,
    pub len: usize,
}

impl ByteSpan {
    pub const fn new(start: usize, len: usize) -> Self {
        Self {
            start: ByteOffset(start),
            len,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PcSpan {
    pub start: Pc,
    pub len: u32,
}

impl PcSpan {
    pub const fn single(pc: Pc) -> Self {
        Self { start: pc, len: 1 }
    }
}
