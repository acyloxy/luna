use crate::probe::{ProbeConfidence, ProbeResult};
use crate::traits::{ChunkFormat, InstructionSet};
use luna_base::diagnostic::{Diagnostic, DiagnosticCode, DiagnosticSeverity, DiagnosticStage};
use luna_base::origin::Origin;
use luna_bytecode::raw::RawChunk;
use std::cmp::Reverse;

pub trait DialectFrontend: Send + Sync {
    fn format(&self) -> &dyn ChunkFormat;

    fn instruction_set_for_chunk(&self, chunk: &RawChunk) -> Option<Box<dyn InstructionSet>>;
}

pub struct FrontendRegistry {
    frontends: Vec<Box<dyn DialectFrontend>>,
}

impl FrontendRegistry {
    pub fn new(frontends: Vec<Box<dyn DialectFrontend>>) -> Self {
        Self { frontends }
    }

    pub fn detect(&self, input: &[u8]) -> Result<DetectedFrontend<'_>, Diagnostic> {
        let mut matches = self
            .frontends
            .iter()
            .filter_map(|frontend| {
                let probe = frontend.format().probe(input);
                (probe.confidence != ProbeConfidence::No).then_some((frontend.as_ref(), probe))
            })
            .collect::<Vec<_>>();

        matches.sort_by_key(|(_, probe)| Reverse(probe.confidence));

        let Some((frontend, probe)) = matches.first().copied() else {
            return Err(Diagnostic::new(
                DiagnosticCode::UnknownFormat,
                Origin::unknown(),
                "input did not match any registered Lua bytecode format",
            ));
        };

        if matches
            .get(1)
            .is_some_and(|(_, other)| other.confidence == probe.confidence)
        {
            return Err(Diagnostic::builder(
                DiagnosticCode::UnsupportedFeature,
                DiagnosticSeverity::Error,
                DiagnosticStage::Decode,
                Origin::unknown(),
                "ambiguous bytecode format probe",
            )
            .build());
        }

        Ok(DetectedFrontend {
            frontend,
            format: frontend.format(),
            probe,
        })
    }

    pub fn instruction_set_for_chunk(
        &self,
        chunk: &RawChunk,
    ) -> Result<Box<dyn InstructionSet>, Diagnostic> {
        self.frontends
            .iter()
            .find_map(|frontend| frontend.instruction_set_for_chunk(chunk))
            .ok_or_else(|| {
                Diagnostic::new(
                    DiagnosticCode::UnknownFormat,
                    Origin::unknown(),
                    "no registered instruction set accepts parsed Lua dialect",
                )
            })
    }
}

pub struct DetectedFrontend<'a> {
    pub frontend: &'a dyn DialectFrontend,
    pub format: &'a dyn ChunkFormat,
    pub probe: ProbeResult,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialect::DialectFamily;
    use crate::probe::ProbeResult;
    use luna_base::artifact::PassOutcome;
    use luna_base::diagnostic::{Diagnostic, DiagnosticCode, DiagnosticStage};
    use luna_base::ids::ProtoId;
    use luna_base::limits::Limits;
    use luna_bytecode::decoded::DecodedProto;
    use luna_bytecode::raw::{
        ChunkMetadata, DialectDescriptor, DialectId, ProtoArena, RawChunk, RawProto,
    };
    use luna_bytecode::validated::{ProtoValidation, ValidatedChunk};
    use luna_mir::MirFunction;
    use luna_reader::BoundedReader;

    struct FakeFormat {
        family: DialectFamily,
        probe_result: ProbeResult,
    }

    impl FakeFormat {
        fn new(family: DialectFamily, probe_result: ProbeResult) -> Self {
            Self {
                family,
                probe_result,
            }
        }
    }

    impl ChunkFormat for FakeFormat {
        fn family(&self) -> DialectFamily {
            self.family
        }

        fn probe(&self, prefix: &[u8]) -> ProbeResult {
            if prefix.starts_with(b"\x1bLua") {
                self.probe_result
            } else {
                ProbeResult::no(self.family, "not matching magic")
            }
        }

        fn parse(
            &self,
            _reader: &mut BoundedReader<'_>,
            _limits: &Limits,
        ) -> Result<RawChunk, Diagnostic> {
            Err(Diagnostic::new(
                DiagnosticCode::UnknownFormat,
                Origin::unknown(),
                "fake format cannot parse chunks",
            ))
        }
    }

    struct FakeFrontend {
        format: FakeFormat,
        descriptor: DialectDescriptor,
    }

    impl FakeFrontend {
        fn new(
            family: DialectFamily,
            descriptor: DialectDescriptor,
            probe_result: ProbeResult,
        ) -> Self {
            Self {
                format: FakeFormat::new(family, probe_result),
                descriptor,
            }
        }
    }

    impl DialectFrontend for FakeFrontend {
        fn format(&self) -> &dyn ChunkFormat {
            &self.format
        }

        fn instruction_set_for_chunk(&self, chunk: &RawChunk) -> Option<Box<dyn InstructionSet>> {
            (chunk.descriptor == self.descriptor)
                .then(|| Box::new(FakeInstructionSet(self.descriptor)) as Box<dyn InstructionSet>)
        }
    }

    struct FakeInstructionSet(DialectDescriptor);

    impl InstructionSet for FakeInstructionSet {
        fn descriptor(&self) -> DialectDescriptor {
            self.0
        }

        fn decode_proto(
            &self,
            _proto_id: ProtoId,
            _proto: &RawProto,
        ) -> Result<DecodedProto, Diagnostic> {
            unreachable!("frontend registry tests do not decode")
        }

        fn validate_proto(
            &self,
            proto_id: ProtoId,
            _proto: &RawProto,
            _decoded: &DecodedProto,
        ) -> Result<ProtoValidation, Diagnostic> {
            Ok(ProtoValidation {
                proto: proto_id,
                jump_targets: Vec::new(),
                constant_refs: Vec::new(),
                upvalue_refs: Vec::new(),
                child_refs: Vec::new(),
            })
        }

        fn lower_proto(
            &self,
            _chunk: &ValidatedChunk,
            _proto_id: ProtoId,
            _decoded: &DecodedProto,
        ) -> PassOutcome<MirFunction> {
            unreachable!("frontend registry tests do not lower")
        }
    }

    #[test]
    fn frontend_registry_detects_using_registered_format() {
        let registry = FrontendRegistry::new(vec![Box::new(FakeFrontend::new(
            DialectFamily::Lua51,
            DialectId::Lua51.into(),
            ProbeResult::certain(DialectFamily::Lua51, "fake Lua 5.1"),
        ))]);

        let detected = registry.detect(b"\x1bLua").unwrap();

        assert_eq!(detected.format.family(), DialectFamily::Lua51);
        assert_eq!(
            detected.probe,
            ProbeResult::certain(DialectFamily::Lua51, "fake Lua 5.1")
        );
    }

    #[test]
    fn frontend_registry_rejects_ambiguous_probe_ties() {
        let registry = FrontendRegistry::new(vec![
            Box::new(FakeFrontend::new(
                DialectFamily::Lua52,
                DialectId::Lua52.into(),
                ProbeResult::likely(DialectFamily::Lua52, "first likely"),
            )),
            Box::new(FakeFrontend::new(
                DialectFamily::Lua53,
                DialectId::Lua53.into(),
                ProbeResult::likely(DialectFamily::Lua53, "second likely"),
            )),
        ]);

        let err = match registry.detect(b"\x1bLua") {
            Ok(_) => panic!("unexpectedly accepted ambiguous probe results"),
            Err(err) => err,
        };

        assert_eq!(err.code, DiagnosticCode::UnsupportedFeature);
        assert_eq!(err.stage, DiagnosticStage::Decode);
        assert_eq!(err.message, "ambiguous bytecode format probe");
    }

    #[test]
    fn frontend_registry_creates_instruction_set_for_parsed_chunk() {
        let registry = FrontendRegistry::new(vec![Box::new(FakeFrontend::new(
            DialectFamily::Lua51,
            DialectId::Lua51.into(),
            ProbeResult::certain(DialectFamily::Lua51, "fake Lua 5.1"),
        ))]);

        let chunk = raw_chunk(DialectId::Lua51.into());
        let instruction_set = registry.instruction_set_for_chunk(&chunk).unwrap();

        assert_eq!(instruction_set.descriptor(), DialectId::Lua51.into());
    }

    #[test]
    fn frontend_registry_reports_missing_instruction_set() {
        let registry = FrontendRegistry::new(vec![Box::new(FakeFrontend::new(
            DialectFamily::Lua51,
            DialectId::Lua51.into(),
            ProbeResult::certain(DialectFamily::Lua51, "fake Lua 5.1"),
        ))]);

        let err = match registry.instruction_set_for_chunk(&raw_chunk(DialectId::Lua52.into())) {
            Ok(_) => panic!("unexpectedly created an instruction set for Lua 5.2"),
            Err(err) => err,
        };

        assert_eq!(err.code, DiagnosticCode::UnknownFormat);
        assert_eq!(
            err.message,
            "no registered instruction set accepts parsed Lua dialect"
        );
    }

    fn raw_chunk(descriptor: DialectDescriptor) -> RawChunk {
        RawChunk {
            descriptor,
            main: ProtoId(0),
            protos: ProtoArena::new(),
            metadata: ChunkMetadata {
                format_name: "fake",
                stripped: false,
            },
        }
    }
}
