use luna_base::diagnostic::Diagnostic;
use luna_bytecode::decoded::DecodedProto;
use luna_bytecode::raw::RawChunk;
use luna_graph::GraphFunction;
use luna_mir::{MirFunction, MirProgram, MirTerminator};
use luna_recover::RegionTree;
use luna_ssa::SsaFunction;

pub struct DebugArtifacts<'a> {
    pub raw_chunk: &'a RawChunk,
    pub decoded: &'a [DecodedProto],
    pub mir: &'a MirProgram,
    pub graphs: &'a [GraphFunction],
    pub ssa: &'a [SsaFunction],
    pub regions: &'a [RegionTree],
    pub diagnostics: &'a [Diagnostic],
}

pub fn emit_disassembly(
    raw_chunk: &RawChunk,
    decoded: &[DecodedProto],
    mir: &[MirFunction],
    graphs: &[GraphFunction],
) -> String {
    let mut output = format!("dialect: {:?}\n", raw_chunk.descriptor.legacy_id());
    for decoded_proto in decoded {
        output.push_str(&format!("proto #{}\n", decoded_proto.proto.0));
        for inst in &decoded_proto.instructions {
            output.push_str(&format!(
                "  pc {:04}: {} raw=0x{:08x}\n",
                inst.pc.0, inst.opcode.name, inst.raw
            ));
        }
    }
    for function in mir {
        output.push_str(&format!("mir proto #{}\n", function.proto.0));
        for block in &function.blocks {
            output.push_str(&format!(
                "  block #{} insts={} term={}\n",
                block.id.0,
                block.instructions.len(),
                terminator_name(block.terminator.as_ref())
            ));
        }
    }
    for graph in graphs {
        output.push_str(&format!(
            "graph proto #{} nodes={} edges={}\n",
            graph.proto.0,
            graph.nodes.len(),
            graph.edges.len()
        ));
    }
    output
}

pub fn emit_pseudo_report(
    raw_chunk: &RawChunk,
    mir: &[MirFunction],
    graphs: &[GraphFunction],
) -> String {
    let mut output = format!(
        "pseudo MIR fallback for {:?}\n",
        raw_chunk.descriptor.legacy_id()
    );
    for function in mir {
        output.push_str(&format!("proto #{}\n", function.proto.0));
        for block in &function.blocks {
            output.push_str(&format!("  block #{}\n", block.id.0));
            for inst in &block.instructions {
                output.push_str(&format!("    {:?}\n", inst.op));
            }
            output.push_str(&format!(
                "    terminator {}\n",
                terminator_name(block.terminator.as_ref())
            ));
        }
    }
    for graph in graphs {
        output.push_str(&format!(
            "graph proto #{} rpo={:?}\n",
            graph.proto.0, graph.rpo
        ));
    }
    output
}

pub fn emit_json_report(artifacts: &DebugArtifacts<'_>) -> String {
    let mut output = format!(
        "{{\"dialect\":\"{:?}\",\"decoded\":[",
        artifacts.raw_chunk.descriptor.legacy_id()
    );
    for (proto_index, proto) in artifacts.decoded.iter().enumerate() {
        if proto_index > 0 {
            output.push(',');
        }
        output.push_str(&format!("{{\"proto\":{},\"instructions\":[", proto.proto.0));
        for (inst_index, inst) in proto.instructions.iter().enumerate() {
            if inst_index > 0 {
                output.push(',');
            }
            output.push_str(&format!(
                "{{\"pc\":{},\"op\":\"{}\"}}",
                inst.pc.0,
                escape_json(inst.opcode.name)
            ));
        }
        output.push_str("]}");
    }
    output.push_str("],\"mir\":[");
    for (index, function) in artifacts.mir.functions.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push_str(&format!(
            "{{\"proto\":{},\"blocks\":{},\"packs\":{}}}",
            function.proto.0,
            function.blocks.len(),
            function.packs.len()
        ));
    }
    output.push_str("],\"graph\":[");
    for (index, graph) in artifacts.graphs.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push_str(&format!(
            "{{\"proto\":{},\"nodes\":{},\"edges\":{},\"sccs\":{}}}",
            graph.proto.0,
            graph.nodes.len(),
            graph.edges.len(),
            graph.sccs.len()
        ));
    }
    output.push_str("],\"ssa\":[");
    for (index, function) in artifacts.ssa.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push_str(&format!(
            "{{\"proto\":{},\"blocks\":{},\"values\":{},\"packs\":{},\"effects\":{}}}",
            function.proto.0,
            function.blocks.len(),
            function.values.len(),
            function.packs.len(),
            function.effects.len()
        ));
    }
    output.push_str("],\"regions\":[");
    for (index, tree) in artifacts.regions.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push_str(&format!(
            "{{\"proto\":{},\"root\":{},\"nodes\":{}}}",
            tree.proto.0,
            tree.root.0,
            tree.regions.len()
        ));
    }
    output.push_str("],\"diagnostics\":[");
    for (index, diagnostic) in artifacts.diagnostics.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push_str(&format!(
            "{{\"code\":\"{:?}\",\"stage\":\"{:?}\",\"message\":\"{}\"}}",
            diagnostic.code,
            diagnostic.stage,
            escape_json(&diagnostic.message)
        ));
    }
    output.push_str("]}");
    output
}

fn terminator_name(terminator: Option<&MirTerminator>) -> &'static str {
    match terminator {
        Some(MirTerminator::Goto(_)) => "goto",
        Some(MirTerminator::Branch { .. }) => "branch",
        Some(MirTerminator::Return { .. }) => "return",
        Some(MirTerminator::TailCall { .. }) => "tailcall",
        Some(MirTerminator::UnknownControl { .. }) => "unknown-control",
        None => "missing",
    }
}

fn escape_json(value: &str) -> String {
    let mut escaped = String::new();
    for ch in value.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            ch if ch.is_control() => escaped.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => escaped.push(ch),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use luna_bytecode::raw::{ChunkMetadata, DialectId, RawChunk};
    use luna_mir::MirProgram;

    #[test]
    fn json_report_names_new_backend_sections() {
        let chunk = RawChunk {
            descriptor: DialectId::Lua51.into(),
            main: luna_base::ids::ProtoId(0),
            protos: luna_bytecode::raw::ProtoArena::new(),
            metadata: ChunkMetadata {
                format_name: "Lua 5.1",
                stripped: true,
            },
        };
        let artifacts = DebugArtifacts {
            raw_chunk: &chunk,
            decoded: &[],
            mir: &MirProgram { functions: vec![] },
            graphs: &[],
            ssa: &[],
            regions: &[],
            diagnostics: &[],
        };

        let json = emit_json_report(&artifacts);

        assert!(json.contains("\"mir\""));
        assert!(json.contains("\"graph\""));
        assert!(json.contains("\"ssa\""));
        assert!(json.contains("\"regions\""));
        assert!(!json.contains("\"vmir\""));
        assert!(!json.contains("\"semantic\""));
    }
}
