use luna_base::ids::{ByteSpan, ProtoId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DialectId {
    Lua51,
    Lua52,
    Lua53,
    Lua54,
    Lua55,
    LuaJit20 {
        big_endian: bool,
        ffi: bool,
    },
    LuaJit21 {
        big_endian: bool,
        ffi: bool,
        fr2: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DialectFamily {
    Lua,
    LuaJit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DialectVersion {
    Lua51,
    Lua52,
    Lua53,
    Lua54,
    Lua55,
    LuaJit20,
    LuaJit21,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AbiDescriptor {
    pub big_endian: bool,
    pub fr2: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DialectFlags {
    pub ffi: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DialectDescriptor {
    pub family: DialectFamily,
    pub version: DialectVersion,
    pub abi: AbiDescriptor,
    pub flags: DialectFlags,
}

impl DialectDescriptor {
    pub const fn new(family: DialectFamily, version: DialectVersion) -> Self {
        Self {
            family,
            version,
            abi: AbiDescriptor {
                big_endian: false,
                fr2: false,
            },
            flags: DialectFlags { ffi: false },
        }
    }

    pub const fn with_abi(mut self, abi: AbiDescriptor) -> Self {
        self.abi = abi;
        self
    }

    pub const fn with_flags(mut self, flags: DialectFlags) -> Self {
        self.flags = flags;
        self
    }

    pub fn legacy_id(self) -> DialectId {
        match (self.family, self.version) {
            (DialectFamily::Lua, DialectVersion::Lua51) => DialectId::Lua51,
            (DialectFamily::Lua, DialectVersion::Lua52) => DialectId::Lua52,
            (DialectFamily::Lua, DialectVersion::Lua53) => DialectId::Lua53,
            (DialectFamily::Lua, DialectVersion::Lua54) => DialectId::Lua54,
            (DialectFamily::Lua, DialectVersion::Lua55) => DialectId::Lua55,
            (DialectFamily::LuaJit, DialectVersion::LuaJit20) => DialectId::LuaJit20 {
                big_endian: self.abi.big_endian,
                ffi: self.flags.ffi,
            },
            (DialectFamily::LuaJit, DialectVersion::LuaJit21) => DialectId::LuaJit21 {
                big_endian: self.abi.big_endian,
                ffi: self.flags.ffi,
                fr2: self.abi.fr2,
            },
            (DialectFamily::Lua, _) => DialectId::Lua51,
            (DialectFamily::LuaJit, _) => DialectId::LuaJit21 {
                big_endian: self.abi.big_endian,
                ffi: self.flags.ffi,
                fr2: self.abi.fr2,
            },
        }
    }
}

impl From<DialectId> for DialectDescriptor {
    fn from(dialect: DialectId) -> Self {
        match dialect {
            DialectId::Lua51 => Self::new(DialectFamily::Lua, DialectVersion::Lua51),
            DialectId::Lua52 => Self::new(DialectFamily::Lua, DialectVersion::Lua52),
            DialectId::Lua53 => Self::new(DialectFamily::Lua, DialectVersion::Lua53),
            DialectId::Lua54 => Self::new(DialectFamily::Lua, DialectVersion::Lua54),
            DialectId::Lua55 => Self::new(DialectFamily::Lua, DialectVersion::Lua55),
            DialectId::LuaJit20 { big_endian, ffi } => {
                Self::new(DialectFamily::LuaJit, DialectVersion::LuaJit20)
                    .with_abi(AbiDescriptor {
                        big_endian,
                        fr2: false,
                    })
                    .with_flags(DialectFlags { ffi })
            }
            DialectId::LuaJit21 {
                big_endian,
                ffi,
                fr2,
            } => Self::new(DialectFamily::LuaJit, DialectVersion::LuaJit21)
                .with_abi(AbiDescriptor { big_endian, fr2 })
                .with_flags(DialectFlags { ffi }),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ByteString(pub Vec<u8>);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtoArena {
    items: Vec<RawProto>,
}

impl Default for ProtoArena {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtoArena {
    pub fn new() -> Self {
        Self { items: Vec::new() }
    }

    pub fn push(&mut self, item: RawProto) -> ProtoId {
        let id = ProtoId(self.items.len());
        self.items.push(item);
        id
    }

    pub fn get(&self, id: ProtoId) -> Option<&RawProto> {
        self.items.get(id.0)
    }

    pub fn get_mut(&mut self, id: ProtoId) -> Option<&mut RawProto> {
        self.items.get_mut(id.0)
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (ProtoId, &RawProto)> + '_ {
        self.items
            .iter()
            .enumerate()
            .map(|(index, item)| (ProtoId(index), item))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawChunk {
    pub descriptor: DialectDescriptor,
    pub main: ProtoId,
    pub protos: ProtoArena,
    pub metadata: ChunkMetadata,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChunkMetadata {
    pub format_name: &'static str,
    pub stripped: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawProto {
    pub parent: Option<ProtoId>,
    pub source_name: Option<ByteString>,
    pub line_defined: Option<u32>,
    pub last_line_defined: Option<u32>,
    pub num_params: u8,
    pub is_vararg: bool,
    pub vararg_flags: u8,
    pub max_stack: u16,
    pub raw_code: Vec<RawInstruction>,
    pub constants: Vec<Constant>,
    pub number_constant_start: Option<usize>,
    pub upvalues: Vec<RawUpvalue>,
    pub children: Vec<ProtoId>,
    pub debug: DebugInfo,
    pub origin: ByteSpan,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawInstruction {
    pub word: u32,
    pub offset: ByteSpan,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Constant {
    Nil,
    Boolean(bool),
    Integer(i64),
    Int64(i64),
    UInt64(u64),
    Number(FloatBits),
    String(ByteString),
    ChildProto(ProtoId),
    Opaque { tag: u64, bytes: Vec<u8> },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FloatBits(pub u64);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawUpvalue {
    pub raw: u16,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DebugInfo {
    pub line_info_count: usize,
    pub lines: Vec<u32>,
    pub local_count: usize,
    pub locals: Vec<DebugLocal>,
    pub upvalue_name_count: usize,
    pub upvalue_names: Vec<ByteString>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DebugLocal {
    pub name: ByteString,
    pub start_pc: u32,
    pub end_pc: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proto_arena_assigns_stable_proto_ids() {
        let mut arena = ProtoArena::new();
        let first = arena.push(RawProto {
            parent: None,
            source_name: None,
            line_defined: None,
            last_line_defined: None,
            num_params: 0,
            is_vararg: false,
            vararg_flags: 0x00,
            max_stack: 0,
            raw_code: Vec::new(),
            constants: Vec::new(),
            number_constant_start: None,
            upvalues: Vec::new(),
            children: Vec::new(),
            debug: DebugInfo::default(),
            origin: ByteSpan::new(0, 0),
        });

        let second = arena.push(RawProto {
            parent: Some(first),
            source_name: None,
            line_defined: None,
            last_line_defined: None,
            num_params: 0,
            is_vararg: false,
            vararg_flags: 0x00,
            max_stack: 0,
            raw_code: Vec::new(),
            constants: Vec::new(),
            number_constant_start: None,
            upvalues: Vec::new(),
            children: Vec::new(),
            debug: DebugInfo::default(),
            origin: ByteSpan::new(0, 0),
        });

        assert_eq!(first, ProtoId(0));
        assert_eq!(second, ProtoId(1));
        assert_eq!(arena.len(), 2);
    }

    #[test]
    fn proto_arena_iter_preserves_ids() {
        let mut arena = ProtoArena::new();
        let first = arena.push(RawProto {
            parent: None,
            source_name: None,
            line_defined: None,
            last_line_defined: None,
            num_params: 0,
            is_vararg: false,
            vararg_flags: 0x00,
            max_stack: 0,
            raw_code: Vec::new(),
            constants: Vec::new(),
            number_constant_start: None,
            upvalues: Vec::new(),
            children: Vec::new(),
            debug: DebugInfo::default(),
            origin: ByteSpan::new(0, 0),
        });
        let second = arena.push(RawProto {
            parent: Some(first),
            source_name: None,
            line_defined: None,
            last_line_defined: None,
            num_params: 0,
            is_vararg: false,
            vararg_flags: 0x80,
            max_stack: 0,
            raw_code: Vec::new(),
            constants: Vec::new(),
            number_constant_start: None,
            upvalues: Vec::new(),
            children: Vec::new(),
            debug: DebugInfo::default(),
            origin: ByteSpan::new(0, 0),
        });
        let third = arena.push(RawProto {
            parent: Some(second),
            source_name: None,
            line_defined: None,
            last_line_defined: None,
            num_params: 0,
            is_vararg: true,
            vararg_flags: 0xFF,
            max_stack: 0,
            raw_code: Vec::new(),
            constants: Vec::new(),
            number_constant_start: None,
            upvalues: Vec::new(),
            children: Vec::new(),
            debug: DebugInfo::default(),
            origin: ByteSpan::new(0, 0),
        });

        let ids: Vec<ProtoId> = arena.iter().map(|(id, _)| id).collect();
        assert_eq!(ids, vec![first, second, third]);
    }

    #[test]
    fn bytestring_preserves_non_utf8_bytes() {
        let bytes = vec![0x00, 0xFF, 0x41];
        let bytestring = ByteString(bytes.clone());
        assert_eq!(bytestring.0, bytes);
    }
}
