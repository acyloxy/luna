use crate::dialect::DialectFamily;
use crate::probe::ProbeResult;
use luna_base::artifact::PassOutcome;
use luna_base::diagnostic::Diagnostic;
use luna_base::ids::ProtoId;
use luna_base::limits::Limits;
use luna_bytecode::decoded::DecodedProto;
use luna_bytecode::raw::{DialectDescriptor, RawChunk, RawProto};
use luna_bytecode::validated::{ProtoValidation, ValidatedChunk};
use luna_mir::MirFunction;
use luna_reader::BoundedReader;

pub trait ChunkFormat: Send + Sync {
    fn family(&self) -> DialectFamily;

    fn probe(&self, prefix: &[u8]) -> ProbeResult;

    fn parse(
        &self,
        reader: &mut BoundedReader<'_>,
        limits: &Limits,
    ) -> Result<RawChunk, Diagnostic>;
}

pub trait InstructionSet: Send + Sync {
    fn descriptor(&self) -> DialectDescriptor;

    fn decode_proto(&self, proto_id: ProtoId, proto: &RawProto)
    -> Result<DecodedProto, Diagnostic>;

    fn validate_proto(
        &self,
        proto_id: ProtoId,
        proto: &RawProto,
        decoded: &DecodedProto,
    ) -> Result<ProtoValidation, Diagnostic>;

    fn lower_proto(
        &self,
        chunk: &ValidatedChunk,
        proto_id: ProtoId,
        decoded: &DecodedProto,
    ) -> PassOutcome<MirFunction>;
}
