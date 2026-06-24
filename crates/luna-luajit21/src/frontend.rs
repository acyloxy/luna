use crate::{LuaJit21Format, LuaJit21InstructionSet};
use luna_bytecode::raw::{DialectId, RawChunk};
use luna_dialect_api::frontend::DialectFrontend;
use luna_dialect_api::traits::{ChunkFormat, InstructionSet};

pub struct LuaJit21Frontend {
    format: LuaJit21Format,
}

impl LuaJit21Frontend {
    pub fn new() -> Self {
        Self {
            format: LuaJit21Format::new(),
        }
    }
}

impl Default for LuaJit21Frontend {
    fn default() -> Self {
        Self::new()
    }
}

impl DialectFrontend for LuaJit21Frontend {
    fn format(&self) -> &dyn ChunkFormat {
        &self.format
    }

    fn instruction_set_for_chunk(&self, chunk: &RawChunk) -> Option<Box<dyn InstructionSet>> {
        matches!(chunk.descriptor.legacy_id(), DialectId::LuaJit21 { .. })
            .then(|| Box::new(LuaJit21InstructionSet::new()) as Box<dyn InstructionSet>)
    }
}
