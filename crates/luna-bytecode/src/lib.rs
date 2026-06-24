pub mod decoded;
pub mod raw;
pub mod validated;

#[cfg(test)]
mod phase2_model_tests {
    use crate::decoded::{DecodedInst, DecodedProto, OpcodeId, Operand, OperandValue};
    use crate::raw::DialectId;
    use luna_base::artifact::PassOutcome;
    use luna_base::diagnostic::{Diagnostic, DiagnosticKind};
    use luna_base::ids::{ByteSpan, Pc, PcSpan, ProtoId};
    use luna_base::origin::Origin;

    #[test]
    fn decoded_instruction_preserves_pc_operands_and_origin() {
        let inst = DecodedInst {
            pc: Pc(7),
            raw: 0x0040_0001,
            opcode: OpcodeId {
                dialect: DialectId::Lua51,
                code: 1,
                name: "LOADK",
            },
            operands: vec![
                Operand::new("A", OperandValue::Register(2)),
                Operand::new("Bx", OperandValue::Constant(3)),
            ],
            origin: Origin {
                proto: Some(ProtoId(4)),
                pc: Some(PcSpan::single(Pc(7))),
                bytes: Some(ByteSpan::new(32, 4)),
            },
        };

        assert_eq!(inst.pc, Pc(7));
        assert_eq!(inst.opcode.name, "LOADK");
        assert_eq!(inst.operands[0].to_string(), "A=R2");
        assert_eq!(inst.operands[1].to_string(), "Bx=K3");
        assert_eq!(inst.origin.bytes, Some(ByteSpan::new(32, 4)));
    }

    #[test]
    fn pass_outcome_collects_non_fatal_diagnostics() {
        let mut result = PassOutcome::complete(DecodedProto {
            proto: ProtoId(0),
            instructions: Vec::new(),
        });
        result.push_diagnostic(Diagnostic::new(
            DiagnosticKind::UnsupportedFeature,
            Origin::unknown(),
            "opaque opcode lifted conservatively",
        ));

        assert!(result.is_partial());
        assert_eq!(
            result.artifact().map(|artifact| artifact.proto),
            Some(ProtoId(0))
        );
        assert_eq!(result.diagnostics().len(), 1);
        assert_eq!(
            result.diagnostics()[0].code,
            DiagnosticKind::UnsupportedFeature
        );
    }
}
