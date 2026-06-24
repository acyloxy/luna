pub mod frontends;
pub mod options;
pub mod pipeline;
pub mod report;

pub use luna_base::artifact::{Confidence, ConfidenceSummary};
pub use luna_base::diagnostic::{Diagnostic, DiagnosticKind, FatalError};
pub use luna_base::limits::Limits;
pub use options::{DecompileOptions, EmitTarget};
pub use pipeline::{decompile, decompile_with_frontends};
pub use report::{AnalysisArtifacts, DecompileReport, OutputArtifact, OutputCompleteness};

#[cfg(test)]
mod tests {
    use crate::{
        AnalysisArtifacts, Confidence, ConfidenceSummary, DecompileReport, Diagnostic,
        DiagnosticKind, FatalError, Limits, OutputArtifact, OutputCompleteness,
    };
    use std::path::Path;

    #[test]
    fn reexports_public_signature_types() {
        fn accepts_report(_: Option<DecompileReport>) {}
        fn accepts_artifacts(_: Option<AnalysisArtifacts>) {}
        fn accepts_output(_: Option<OutputArtifact>) {}
        fn accepts_output_completeness(_: Option<OutputCompleteness>) {}
        fn accepts_confidence(_: Option<Confidence>) {}
        fn accepts_confidence_summary(_: Option<ConfidenceSummary>) {}
        fn accepts_fatal_error(_: Option<FatalError>) {}
        fn accepts_diagnostic(_: Option<Diagnostic>) {}
        fn accepts_diagnostic_kind(_: Option<DiagnosticKind>) {}
        fn accepts_limits(_: Option<Limits>) {}

        let _ = accepts_report;
        let _ = accepts_artifacts;
        let _ = accepts_output;
        let _ = accepts_output_completeness;
        let _ = accepts_confidence;
        let _ = accepts_confidence_summary;
        let _ = accepts_fatal_error;
        let _ = accepts_diagnostic;
        let _ = accepts_diagnostic_kind;
        let _ = accepts_limits;
    }

    #[test]
    fn concrete_frontend_crates_are_optional_api_dependencies() {
        let manifest =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
                .unwrap();

        for dependency in ["luna-lua51", "luna-luajit21"] {
            let dependency_line = manifest
                .lines()
                .find(|line| line.trim_start().starts_with(dependency))
                .unwrap_or_else(|| panic!("{dependency} dependency not found"));

            assert!(
                dependency_line.contains("optional = true"),
                "{dependency} must be optional so luna-api can build without concrete frontends"
            );
        }
    }

    #[test]
    fn api_manifest_does_not_depend_on_v1_backend_crates() {
        let manifest =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
                .unwrap();

        for dependency in ["luna-format", "luna-cfg", "luna-vmir", "luna-structure"] {
            assert!(
                !manifest.contains(dependency),
                "luna-api production pipeline must not depend on V1 backend crate {dependency}"
            );
        }
    }

    #[test]
    fn bytecode_models_are_owned_by_luna_bytecode_crate() {
        fn accepts_raw_chunk(_: Option<luna_bytecode::raw::RawChunk>) {}
        fn accepts_decoded_proto(_: Option<luna_bytecode::decoded::DecodedProto>) {}

        let _ = accepts_raw_chunk;
        let _ = accepts_decoded_proto;

        let workspace_manifest = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(Path::parent)
                .expect("luna-api must live under crates/")
                .join("Cargo.toml"),
        )
        .unwrap();

        assert!(
            workspace_manifest.contains("\"crates/luna-bytecode\""),
            "workspace must include the dedicated bytecode crate"
        );
        assert!(
            !workspace_manifest.contains("\"crates/luna-core\""),
            "bytecode ownership must move out of the broad luna-core crate"
        );
    }

    #[test]
    fn mir_model_is_owned_by_luna_mir_crate() {
        fn accepts_function(_: Option<luna_mir::MirFunction>) {}
        fn accepts_terminator(_: Option<luna_mir::MirTerminator>) {}
        fn accepts_pack(_: Option<luna_mir::ValuePack>) {}

        let _ = accepts_function;
        let _ = accepts_terminator;
        let _ = accepts_pack;

        let workspace_manifest = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(Path::parent)
                .expect("luna-api must live under crates/")
                .join("Cargo.toml"),
        )
        .unwrap();

        assert!(
            workspace_manifest.contains("\"crates/luna-mir\""),
            "workspace must include the dedicated MIR crate"
        );
        assert!(
            !workspace_manifest.contains("\"crates/luna-vmir\""),
            "linear VMIR must not remain a workspace production member"
        );
    }

    #[test]
    fn dialect_contract_is_owned_by_luna_dialect_api_crate() {
        fn accepts_format(_: Option<&dyn luna_dialect_api::traits::ChunkFormat>) {}
        fn accepts_instruction_set(_: Option<&dyn luna_dialect_api::traits::InstructionSet>) {}
        fn accepts_registry(_: Option<luna_dialect_api::frontend::FrontendRegistry>) {}

        let _ = accepts_format;
        let _ = accepts_instruction_set;
        let _ = accepts_registry;

        let workspace_manifest = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(Path::parent)
                .expect("luna-api must live under crates/")
                .join("Cargo.toml"),
        )
        .unwrap();

        assert!(
            workspace_manifest.contains("\"crates/luna-dialect-api\""),
            "workspace must include the dedicated dialect API crate"
        );
        assert!(
            !workspace_manifest.contains("\"crates/luna-format\""),
            "legacy format/lift contract must not remain a workspace production member"
        );
    }

    #[test]
    fn graph_analysis_is_owned_by_luna_graph_crate() {
        fn accepts_graph(_: Option<luna_graph::GraphFunction>) {}
        fn accepts_dominators(_: Option<luna_graph::DominatorTree>) {}
        fn accepts_scc(_: Option<luna_graph::Scc>) {}

        let _ = accepts_graph;
        let _ = accepts_dominators;
        let _ = accepts_scc;

        let workspace_manifest = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(Path::parent)
                .expect("luna-api must live under crates/")
                .join("Cargo.toml"),
        )
        .unwrap();

        assert!(
            workspace_manifest.contains("\"crates/luna-graph\""),
            "workspace must include the dedicated MIR graph crate"
        );
        assert!(
            !workspace_manifest.contains("\"crates/luna-cfg\""),
            "production graph ownership must move out of the legacy luna-cfg crate"
        );
    }

    #[test]
    fn symbol_and_output_layers_have_dedicated_crates() {
        fn accepts_lifted_lua(_: Option<luna_lift_lua::LiftedLua>) {}
        let _ = accepts_lifted_lua;

        let manifest =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
                .unwrap();
        let workspace_manifest = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(Path::parent)
                .expect("luna-api must live under crates/")
                .join("Cargo.toml"),
        )
        .unwrap();

        assert!(
            manifest.contains("luna-emit-debug"),
            "API debug reports must be emitted through luna-emit-debug"
        );
        assert!(
            workspace_manifest.contains("\"crates/luna-symbol\""),
            "workspace must include the dedicated symbol crate"
        );
        assert!(
            workspace_manifest.contains("\"crates/luna-lift-lua\""),
            "workspace must include the dedicated Lua AST/symbol lifting crate"
        );
        assert!(
            workspace_manifest.contains("\"crates/luna-emit-lua\""),
            "workspace must include the dedicated Lua emitter crate"
        );
        assert!(
            workspace_manifest.contains("\"crates/luna-emit-debug\""),
            "workspace must include the dedicated debug emitter crate"
        );
        assert!(
            !workspace_manifest.contains("\"crates/luna-names\""),
            "luna-names must be replaced by luna-symbol, not kept as a parallel naming track"
        );
        assert!(
            manifest.contains("luna-lift-lua"),
            "API must consume AST/symbol lifting from luna-lift-lua, not from luna-recover"
        );
        assert!(
            !manifest.contains("luna-recover = { path = \"../luna-recover\", features"),
            "luna-recover must not expose lifting through feature-gated compatibility paths"
        );
    }
}
