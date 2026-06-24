use luna_ast::LuaChunk;
use luna_base::artifact::ConfidenceSummary;
use luna_base::diagnostic::Diagnostic;
use luna_bytecode::decoded::DecodedProto;
use luna_bytecode::raw::{DialectDescriptor, DialectId, RawChunk};
use luna_bytecode::validated::ValidatedChunk;
use luna_graph::GraphFunction;
use luna_mir::MirProgram;
use luna_recover::RegionTree;
use luna_ssa::SsaFunction;
use luna_symbol::SymbolTables;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnalysisArtifacts {
    pub raw_chunk: RawChunk,
    pub validated_chunk: ValidatedChunk,
    pub decoded: Vec<DecodedProto>,
    pub mir: MirProgram,
    pub graphs: Vec<GraphFunction>,
    pub ssa: Vec<SsaFunction>,
    pub regions: Vec<RegionTree>,
    pub ast: Option<LuaChunk>,
    pub symbols: Option<SymbolTables>,
    pub disassembly: Option<String>,
    pub json: Option<String>,
    pub pseudo: Option<String>,
    pub lua: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutputArtifact {
    Disassembly(String),
    Json(String),
    Pseudo(String),
    Lua {
        source: String,
        completeness: OutputCompleteness,
    },
}

impl OutputArtifact {
    pub fn source(&self) -> &str {
        match self {
            Self::Disassembly(source)
            | Self::Json(source)
            | Self::Pseudo(source)
            | Self::Lua { source, .. } => source,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputCompleteness {
    Complete,
    Partial,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecompileReport {
    pub detected: DialectId,
    pub descriptor: DialectDescriptor,
    pub source: Option<String>,
    pub output: OutputArtifact,
    pub diagnostics: Vec<Diagnostic>,
    pub confidence: ConfidenceSummary,
    pub artifacts: AnalysisArtifacts,
}
