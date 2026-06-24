use crate::frontends::default_frontend_registry;
use crate::options::{DecompileOptions, EmitTarget};
use crate::report::{AnalysisArtifacts, DecompileReport, OutputArtifact, OutputCompleteness};
use luna_base::artifact::{Confidence, ConfidenceSummary};
use luna_base::diagnostic::{Diagnostic, DiagnosticKind, FatalError};
use luna_base::ids::{ByteSpan, ProtoId};
use luna_base::origin::Origin;
use luna_bytecode::validated::validate_chunk;
use luna_dialect_api::frontend::FrontendRegistry;
use luna_emit_debug::{DebugArtifacts, emit_disassembly, emit_json_report, emit_pseudo_report};
use luna_emit_lua::render_lua;
use luna_graph::build_graph;
use luna_lift_lua::{LiftedLua, lift_lua_chunk};
use luna_mir::MirProgram;
use luna_reader::{BoundedReader, Endian};
use luna_recover::recover_regions;
use luna_ssa::build_ssa;

pub fn decompile(input: &[u8], options: &DecompileOptions) -> Result<DecompileReport, FatalError> {
    let registry = default_frontend_registry();
    decompile_with_frontends(input, options, &registry)
}

pub fn decompile_with_frontends(
    input: &[u8],
    options: &DecompileOptions,
    registry: &FrontendRegistry,
) -> Result<DecompileReport, FatalError> {
    if input.len() > options.limits.max_input_bytes {
        return Err(FatalError::new(
            DiagnosticKind::AnalysisBudgetExceeded,
            Origin::bytes(ByteSpan::new(0, input.len())),
            "input exceeds configured byte limit",
        ));
    }

    let detected = registry
        .detect(input)
        .map_err(|diagnostic| FatalError { diagnostic })?;

    let mut reader = BoundedReader::new(input, Endian::Little);
    let raw_chunk = detected
        .format
        .parse(&mut reader, &options.limits)
        .map_err(|diagnostic| FatalError { diagnostic })?;
    let descriptor = raw_chunk.descriptor;
    let instruction_set = registry
        .instruction_set_for_chunk(&raw_chunk)
        .map_err(|diagnostic| FatalError { diagnostic })?;

    let mut decoded = Vec::new();
    let mut validations = Vec::new();
    let proto_order = proto_ids_main_first(&raw_chunk);
    for proto_id in &proto_order {
        let proto = raw_chunk.protos.get(*proto_id).ok_or_else(|| {
            FatalError::new(
                DiagnosticKind::InvalidCount,
                Origin::unknown(),
                format!("prototype #{} is missing from parsed chunk", proto_id.0),
            )
        })?;
        let decoded_proto = instruction_set
            .decode_proto(*proto_id, proto)
            .map_err(|diagnostic| FatalError { diagnostic })?;
        let validation = instruction_set
            .validate_proto(*proto_id, proto, &decoded_proto)
            .map_err(|diagnostic| FatalError { diagnostic })?;
        decoded.push(decoded_proto);
        validations.push(validation);
    }

    let validated_chunk =
        validate_chunk(&raw_chunk, &validations).map_err(|diagnostic| FatalError { diagnostic })?;

    let mut diagnostics = Vec::new();
    let mut mir_functions = Vec::new();
    let mut graphs = Vec::new();
    let mut ssa = Vec::new();
    let mut regions = Vec::new();
    for decoded_proto in &decoded {
        let lower_outcome =
            instruction_set.lower_proto(&validated_chunk, decoded_proto.proto, decoded_proto);
        let (mir_function, mir_diagnostics) = lower_outcome
            .into_parts()
            .map_err(fatal_from_pass_diagnostics)?;
        diagnostics.extend(mir_diagnostics);
        let graph = build_graph(&mir_function).map_err(|error| {
            FatalError::new(
                DiagnosticKind::VerifierViolation,
                Origin::unknown(),
                format!("MIR graph verifier failed: {error}"),
            )
        })?;
        let (ssa_function, ssa_diagnostics) = build_ssa(&mir_function, &graph)
            .into_parts()
            .map_err(fatal_from_pass_diagnostics)?;
        diagnostics.extend(ssa_diagnostics);
        let (region_tree, region_diagnostics) =
            recover_regions(&mir_function, &graph, &ssa_function)
                .into_parts()
                .map_err(fatal_from_pass_diagnostics)?;
        diagnostics.extend(region_diagnostics);
        graphs.push(graph);
        ssa.push(ssa_function);
        regions.push(region_tree);
        mir_functions.push(mir_function);
    }

    let mir = MirProgram {
        functions: mir_functions,
    };
    let mut ast = None;
    let mut symbols = None;
    let mut lua = None;
    let selected = match options.target {
        EmitTarget::Disasm => OutputArtifact::Disassembly(emit_disassembly(
            &raw_chunk,
            &decoded,
            &mir.functions,
            &graphs,
        )),
        EmitTarget::Json => OutputArtifact::Json(emit_json_report(&DebugArtifacts {
            raw_chunk: &raw_chunk,
            decoded: &decoded,
            mir: &mir,
            graphs: &graphs,
            ssa: &ssa,
            regions: &regions,
            diagnostics: &diagnostics,
        })),
        EmitTarget::Pseudo => {
            OutputArtifact::Pseudo(emit_pseudo_report(&raw_chunk, &mir.functions, &graphs))
        }
        EmitTarget::Lua => {
            let lift_outcome = lift_lua_chunk(&raw_chunk, &mir.functions, &ssa, &regions);
            let completeness = if lift_outcome.is_complete() {
                OutputCompleteness::Complete
            } else {
                OutputCompleteness::Partial
            };
            let (lifted, lift_diagnostics): (LiftedLua, _) = lift_outcome
                .into_parts()
                .map_err(fatal_from_pass_diagnostics)?;
            diagnostics.extend(lift_diagnostics);
            let source = render_lua(&lifted.chunk, &lifted.symbols);
            ast = Some(lifted.chunk);
            symbols = Some(lifted.symbols);
            lua = Some(source.clone());
            OutputArtifact::Lua {
                source,
                completeness,
            }
        }
    };
    let source = Some(selected.source().to_string());
    let disassembly =
        matches!(selected, OutputArtifact::Disassembly(_)).then(|| selected.source().to_string());
    let json = matches!(selected, OutputArtifact::Json(_)).then(|| selected.source().to_string());
    let pseudo =
        matches!(selected, OutputArtifact::Pseudo(_)).then(|| selected.source().to_string());

    Ok(DecompileReport {
        detected: descriptor.legacy_id(),
        descriptor,
        source,
        output: selected,
        diagnostics: diagnostics.clone(),
        confidence: ConfidenceSummary {
            overall: confidence_for(&diagnostics),
        },
        artifacts: AnalysisArtifacts {
            raw_chunk,
            validated_chunk,
            decoded,
            mir,
            graphs,
            ssa,
            regions,
            ast,
            symbols,
            disassembly,
            json,
            pseudo,
            lua,
        },
    })
}

fn confidence_for(diagnostics: &[Diagnostic]) -> Confidence {
    if diagnostics.is_empty() {
        Confidence::Heuristic
    } else {
        Confidence::Fallback
    }
}

fn proto_ids_main_first(raw_chunk: &luna_bytecode::raw::RawChunk) -> Vec<ProtoId> {
    let mut order = Vec::with_capacity(raw_chunk.protos.len());
    order.push(raw_chunk.main);
    order.extend(
        raw_chunk
            .protos
            .iter()
            .map(|(proto_id, _)| proto_id)
            .filter(|proto_id| *proto_id != raw_chunk.main),
    );
    order
}

fn fatal_from_pass_diagnostics(mut diagnostics: Vec<Diagnostic>) -> FatalError {
    diagnostics.drain(..).next().map_or_else(
        || {
            FatalError::new(
                DiagnosticKind::VerifierViolation,
                Origin::unknown(),
                "pass failed without diagnostics",
            )
        },
        |diagnostic| FatalError { diagnostic },
    )
}

#[cfg(all(test, feature = "default-frontends"))]
mod tests {
    use super::decompile;
    use crate::{DecompileOptions, EmitTarget};
    use luna_base::artifact::Confidence;
    use luna_base::diagnostic::DiagnosticCode;
    use luna_bytecode::raw::DialectId;

    fn lua51_fixture(name: &str) -> &'static [u8] {
        match name {
            "constant_return" => {
                include_bytes!("../../../tests/fixtures/lua-5.1.5/constant_return.luac")
            }
            other => panic!("unknown Lua 5.1 fixture {other}"),
        }
    }

    fn luajit21_fixture(name: &str) -> &'static [u8] {
        match name {
            "constant_return" => {
                include_bytes!("../../../tests/fixtures/luajit-2.1/constant_return.ljbc")
            }
            other => panic!("unknown LuaJIT 2.1 fixture {other}"),
        }
    }

    #[test]
    fn lua51_disassembly_uses_mir_graph_and_ssa_artifacts() {
        let options = DecompileOptions {
            target: EmitTarget::Disasm,
            ..DecompileOptions::default()
        };

        let report = decompile(lua51_fixture("constant_return"), &options).unwrap();

        assert_eq!(report.detected, DialectId::Lua51);
        assert_ne!(report.confidence.overall, Confidence::ProvenByCfg);
        assert_eq!(
            report.source.as_deref(),
            report.artifacts.disassembly.as_deref()
        );
        assert_eq!(report.artifacts.mir.functions.len(), 1);
        assert_eq!(report.artifacts.graphs.len(), 1);
        assert_eq!(report.artifacts.ssa.len(), 1);
        assert!(report.source.as_deref().unwrap().contains("mir proto #0"));
        assert!(report.source.as_deref().unwrap().contains("graph proto #0"));
    }

    #[test]
    fn luajit_json_reports_new_backend_sections() {
        let options = DecompileOptions {
            target: EmitTarget::Json,
            ..DecompileOptions::default()
        };

        let report = decompile(luajit21_fixture("constant_return"), &options).unwrap();

        assert_eq!(
            report.detected,
            DialectId::LuaJit21 {
                big_endian: false,
                ffi: false,
                fr2: true,
            }
        );
        let json = report.source.as_deref().unwrap();
        assert!(json.contains("\"decoded\""));
        assert!(json.contains("\"mir\""));
        assert!(json.contains("\"graph\""));
        assert!(json.contains("\"ssa\""));
        assert!(json.contains("\"regions\""));
        assert_eq!(report.artifacts.regions.len(), 1);
        assert!(!json.contains("\"vmir\""));
        assert!(!json.contains("\"semantic\""));
    }

    #[test]
    fn pseudo_target_is_explicitly_mir_pseudo() {
        let options = DecompileOptions {
            target: EmitTarget::Pseudo,
            ..DecompileOptions::default()
        };

        let report = decompile(lua51_fixture("constant_return"), &options).unwrap();

        assert_eq!(report.source.as_deref(), report.artifacts.pseudo.as_deref());
        assert!(
            report
                .source
                .as_deref()
                .unwrap()
                .contains("pseudo MIR fallback")
        );
    }

    #[test]
    fn lua_target_emits_rendered_lua_for_constant_return() {
        let options = DecompileOptions {
            target: EmitTarget::Lua,
            ..DecompileOptions::default()
        };

        let report = decompile(lua51_fixture("constant_return"), &options).unwrap();

        assert_eq!(report.source.as_deref(), Some("-- proto #0\nreturn 42\n"));
        assert_eq!(report.source.as_deref(), report.output.source().into());
    }

    #[test]
    fn oversized_input_fails_before_format_detection() {
        let options = DecompileOptions {
            limits: luna_base::limits::Limits {
                max_input_bytes: 3,
                ..Default::default()
            },
            ..Default::default()
        };

        let error = decompile(b"\x1bLua", &options).expect_err("oversized input should fail");

        assert_eq!(
            error.diagnostic.code,
            DiagnosticCode::AnalysisBudgetExceeded
        );
    }
}
