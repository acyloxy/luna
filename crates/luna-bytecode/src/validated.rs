use crate::raw::{RawChunk, RawProto};
use luna_base::diagnostic::{
    Diagnostic, DiagnosticCode, DiagnosticSeverity, DiagnosticStage, RecoveryAction,
};
use luna_base::ids::{Pc, ProtoId};
use luna_base::origin::Origin;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtoValidation {
    pub proto: ProtoId,
    pub jump_targets: Vec<Pc>,
    pub constant_refs: Vec<u32>,
    pub upvalue_refs: Vec<u16>,
    pub child_refs: Vec<ProtoId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedChunk {
    raw: RawChunk,
}

impl ValidatedChunk {
    pub fn raw(&self) -> &RawChunk {
        &self.raw
    }

    pub fn main(&self) -> ProtoId {
        self.raw.main
    }

    pub fn proto(&self, id: ProtoId) -> Option<&RawProto> {
        self.raw.protos.get(id)
    }

    pub fn protos(&self) -> impl Iterator<Item = (ProtoId, &RawProto)> + '_ {
        self.raw.protos.iter()
    }
}

pub fn validate_chunk(
    chunk: &RawChunk,
    validations: &[ProtoValidation],
) -> Result<ValidatedChunk, Diagnostic> {
    if chunk.protos.get(chunk.main).is_none() {
        return Err(validation_error(
            DiagnosticCode::InvalidCount,
            "main prototype id is missing from chunk arena",
        ));
    }

    for validation in validations {
        let proto = chunk.protos.get(validation.proto).ok_or_else(|| {
            validation_error(
                DiagnosticCode::InvalidCount,
                "validation references a prototype outside the chunk arena",
            )
        })?;

        for target in &validation.jump_targets {
            if target.0 as usize >= proto.raw_code.len() {
                return Err(validation_error(
                    DiagnosticCode::MalformedControlTarget,
                    "jump target is outside prototype instruction range",
                ));
            }
        }

        for constant in &validation.constant_refs {
            if *constant as usize >= proto.constants.len() {
                return Err(validation_error(
                    DiagnosticCode::InvalidConstant,
                    "constant reference is outside prototype constant table",
                ));
            }
        }

        for upvalue in &validation.upvalue_refs {
            if *upvalue as usize >= proto.upvalues.len() {
                return Err(validation_error(
                    DiagnosticCode::InvalidOperand,
                    "upvalue reference is outside prototype upvalue table",
                ));
            }
        }

        for child in &validation.child_refs {
            if !proto.children.contains(child) || chunk.protos.get(*child).is_none() {
                return Err(validation_error(
                    DiagnosticCode::InvalidOperand,
                    "child prototype reference is not owned by the parent prototype",
                ));
            }
        }
    }

    Ok(ValidatedChunk { raw: chunk.clone() })
}

fn validation_error(code: DiagnosticCode, message: impl Into<String>) -> Diagnostic {
    Diagnostic::builder(
        code,
        DiagnosticSeverity::Error,
        DiagnosticStage::Validate,
        Origin::unknown(),
        message,
    )
    .with_recovery(RecoveryAction::Abort)
    .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raw::{
        ChunkMetadata, Constant, DebugInfo, DialectDescriptor, DialectFamily, DialectVersion,
        ProtoArena, RawChunk, RawInstruction, RawProto,
    };
    use luna_base::diagnostic::DiagnosticCode;
    use luna_base::ids::{ByteSpan, Pc, ProtoId};

    fn chunk_with_references(target: i32) -> RawChunk {
        let mut protos = ProtoArena::new();
        let child = protos.push(RawProto {
            parent: Some(ProtoId(0)),
            source_name: None,
            line_defined: None,
            last_line_defined: None,
            num_params: 0,
            is_vararg: false,
            vararg_flags: 0,
            max_stack: 1,
            raw_code: Vec::new(),
            constants: Vec::new(),
            number_constant_start: None,
            upvalues: Vec::new(),
            children: Vec::new(),
            debug: DebugInfo::default(),
            origin: ByteSpan::new(4, 0),
        });
        let main = protos.push(RawProto {
            parent: None,
            source_name: None,
            line_defined: None,
            last_line_defined: None,
            num_params: 0,
            is_vararg: false,
            vararg_flags: 0,
            max_stack: 2,
            raw_code: vec![RawInstruction {
                word: target as u32,
                offset: ByteSpan::new(0, 4),
            }],
            constants: vec![Constant::Nil],
            number_constant_start: None,
            upvalues: Vec::new(),
            children: vec![child],
            debug: DebugInfo::default(),
            origin: ByteSpan::new(0, 4),
        });

        RawChunk {
            descriptor: DialectDescriptor::new(DialectFamily::Lua, DialectVersion::Lua51),
            main,
            protos,
            metadata: ChunkMetadata {
                format_name: "test",
                stripped: true,
            },
        }
    }

    #[test]
    fn validator_rejects_jump_outside_proto() {
        let chunk = chunk_with_references(99);
        let error = validate_chunk(
            &chunk,
            &[ProtoValidation {
                proto: chunk.main,
                jump_targets: vec![Pc(99)],
                constant_refs: Vec::new(),
                upvalue_refs: Vec::new(),
                child_refs: Vec::new(),
            }],
        )
        .unwrap_err();

        assert_eq!(error.code, DiagnosticCode::MalformedControlTarget);
    }

    #[test]
    fn validator_accepts_in_range_references() {
        let chunk = chunk_with_references(0);
        let child = chunk.protos.get(chunk.main).unwrap().children[0];
        let validated = validate_chunk(
            &chunk,
            &[ProtoValidation {
                proto: chunk.main,
                jump_targets: vec![Pc(0)],
                constant_refs: vec![0],
                upvalue_refs: Vec::new(),
                child_refs: vec![child],
            }],
        )
        .expect("chunk should validate");

        assert_eq!(validated.main(), chunk.main);
        assert_eq!(validated.proto(chunk.main).unwrap().max_stack, 2);
    }
}
