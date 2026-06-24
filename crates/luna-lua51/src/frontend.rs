use crate::{Lua51Format, Lua51InstructionSet};
use luna_bytecode::raw::{DialectId, RawChunk};
use luna_dialect_api::frontend::DialectFrontend;
use luna_dialect_api::traits::{ChunkFormat, InstructionSet};

pub struct Lua51Frontend {
    format: Lua51Format,
}

impl Lua51Frontend {
    pub fn new() -> Self {
        Self {
            format: Lua51Format::new(),
        }
    }
}

impl Default for Lua51Frontend {
    fn default() -> Self {
        Self::new()
    }
}

impl DialectFrontend for Lua51Frontend {
    fn format(&self) -> &dyn ChunkFormat {
        &self.format
    }

    fn instruction_set_for_chunk(&self, chunk: &RawChunk) -> Option<Box<dyn InstructionSet>> {
        matches!(chunk.descriptor.legacy_id(), DialectId::Lua51)
            .then(|| Box::new(Lua51InstructionSet::for_chunk(chunk)) as Box<dyn InstructionSet>)
    }
}
