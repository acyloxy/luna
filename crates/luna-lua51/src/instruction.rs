use luna_base::artifact::PassOutcome;
use luna_base::diagnostic::{Diagnostic, DiagnosticKind};
use luna_base::ids::{InstId, Pc, PcSpan, ProtoId};
use luna_base::origin::Origin;
use luna_bytecode::decoded::{DecodedInst, DecodedProto, OpcodeId, Operand, OperandValue};
use luna_bytecode::raw::{DialectId, RawChunk, RawInstruction, RawProto};
use luna_bytecode::validated::{ProtoValidation, ValidatedChunk};
use luna_dialect_api::traits::InstructionSet;
use luna_mir::PackArity;
use std::collections::{BTreeMap, VecDeque};

const SIZE_OP: u32 = 6;
const SIZE_A: u32 = 8;
const SIZE_C: u32 = 9;
const POS_A: u32 = SIZE_OP;
const POS_C: u32 = POS_A + SIZE_A;
const POS_B: u32 = POS_C + SIZE_C;
const POS_BX: u32 = POS_C;
const MAXARG_SBX: i32 = 131_071;
const BITRK: u32 = 1 << (SIZE_C - 1);

#[derive(Clone, Debug, Default)]
pub struct Lua51InstructionSet {
    child_upvalue_counts: Vec<usize>,
}

impl Lua51InstructionSet {
    pub const fn new() -> Self {
        Self {
            child_upvalue_counts: Vec::new(),
        }
    }

    pub fn for_chunk(chunk: &RawChunk) -> Self {
        let mut child_upvalue_counts = vec![0; chunk.protos.len()];
        for (proto_id, proto) in chunk.protos.iter() {
            if proto_id.0 >= child_upvalue_counts.len() {
                child_upvalue_counts.resize(proto_id.0 + 1, 0);
            }
            child_upvalue_counts[proto_id.0] = proto.upvalues.len();
        }
        Self {
            child_upvalue_counts,
        }
    }
}

impl InstructionSet for Lua51InstructionSet {
    fn descriptor(&self) -> luna_bytecode::raw::DialectDescriptor {
        DialectId::Lua51.into()
    }

    fn decode_proto(
        &self,
        proto_id: ProtoId,
        proto: &RawProto,
    ) -> Result<DecodedProto, Diagnostic> {
        let mut instructions = Vec::with_capacity(proto.raw_code.len());
        for (index, raw) in proto.raw_code.iter().enumerate() {
            let pc = Pc(index as u32);
            let opcode = opcode(raw.word);
            let info = opcode_info(opcode).ok_or_else(|| {
                Diagnostic::new(
                    DiagnosticKind::InvalidOpcode,
                    origin(proto_id, pc, raw),
                    format!("invalid Lua 5.1 opcode {opcode}"),
                )
            })?;
            instructions.push(DecodedInst {
                pc,
                raw: raw.word,
                opcode: OpcodeId {
                    dialect: DialectId::Lua51,
                    code: u16::from(opcode),
                    name: info.name,
                },
                operands: decode_operands(raw.word, pc, info),
                origin: origin(proto_id, pc, raw),
            });
        }

        Ok(DecodedProto {
            proto: proto_id,
            instructions,
        })
    }

    fn validate_proto(
        &self,
        proto_id: ProtoId,
        proto: &RawProto,
        decoded: &DecodedProto,
    ) -> Result<ProtoValidation, Diagnostic> {
        lua51_proto_validation(self, proto_id, proto, decoded)
    }

    fn lower_proto(
        &self,
        chunk: &ValidatedChunk,
        proto_id: ProtoId,
        decoded: &DecodedProto,
    ) -> PassOutcome<luna_mir::MirFunction> {
        lower_lua51_proto_to_mir(chunk, proto_id, decoded)
    }
}

fn lua51_proto_validation(
    instruction_set: &Lua51InstructionSet,
    proto_id: ProtoId,
    proto: &RawProto,
    decoded: &DecodedProto,
) -> Result<ProtoValidation, Diagnostic> {
    let mut jump_targets = Vec::new();
    let mut constant_refs = Vec::new();
    let mut upvalue_refs = Vec::new();
    let mut child_refs = Vec::new();
    let mut consumed_extra = vec![false; decoded.instructions.len()];

    let mut index = 0;
    while index < decoded.instructions.len() {
        if consumed_extra[index] {
            index += 1;
            continue;
        }

        let inst = &decoded.instructions[index];
        validate_lua51_registers(proto_id, proto, inst)?;
        match opcode(inst.raw) {
            1 | 5 | 7 => constant_refs.push(bx(inst.raw)),
            2 if c(inst.raw) != 0 => jump_targets.push(Pc(index as u32 + 2)),
            4 | 8 => upvalue_refs.push(b(inst.raw) as u16),
            6 | 9 | 11..=17 => {
                collect_lua51_rk_constant(b(inst.raw), &mut constant_refs);
                collect_lua51_rk_constant(c(inst.raw), &mut constant_refs);
            }
            23..=25 => {
                collect_lua51_rk_constant(b(inst.raw), &mut constant_refs);
                collect_lua51_rk_constant(c(inst.raw), &mut constant_refs);
                if let Some(next) = decoded.instructions.get(index + 1)
                    && opcode(next.raw) == 22
                {
                    jump_targets.push(checked_jump_target(index + 1, sbx(next.raw)));
                    jump_targets.push(Pc(index as u32 + 2));
                }
            }
            22 => jump_targets.push(checked_jump_target(index, sbx(inst.raw))),
            26 | 27 => {
                if let Some(next) = decoded.instructions.get(index + 1)
                    && opcode(next.raw) == 22
                {
                    jump_targets.push(checked_jump_target(index + 1, sbx(next.raw)));
                }
                jump_targets.push(Pc(index as u32 + 2));
            }
            31 | 32 => jump_targets.push(checked_jump_target(index, sbx(inst.raw))),
            33 => {
                if let Some(next) = decoded.instructions.get(index + 1)
                    && opcode(next.raw) == 22
                {
                    jump_targets.push(checked_jump_target(index + 1, sbx(next.raw)));
                }
            }
            36 => {
                let child_index = bx(inst.raw) as usize;
                let child = proto.children.get(child_index).copied().ok_or_else(|| {
                    Diagnostic::new(
                        DiagnosticKind::InvalidCount,
                        origin(proto_id, Pc(index as u32), &proto.raw_code[index]),
                        format!("Lua 5.1 CLOSURE child index {child_index} is out of range"),
                    )
                })?;
                let capture_count = instruction_set
                    .child_upvalue_counts
                    .get(child.0)
                    .copied()
                    .unwrap_or(0);
                if index + 1 + capture_count > decoded.instructions.len() {
                    return Err(Diagnostic::new(
                        DiagnosticKind::InvalidCount,
                        origin(proto_id, Pc(index as u32), &proto.raw_code[index]),
                        "Lua 5.1 CLOSURE capture descriptors exceed prototype code",
                    ));
                }
                for (descriptor_index, consumed) in consumed_extra
                    .iter_mut()
                    .enumerate()
                    .skip(index + 1)
                    .take(capture_count)
                {
                    *consumed = true;
                    collect_lua51_closure_capture_refs(
                        proto_id,
                        proto,
                        &decoded.instructions[descriptor_index],
                        &mut upvalue_refs,
                    )?;
                }
                child_refs.push(child);
            }
            _ => {}
        }
        index += 1;
    }

    for target in &jump_targets {
        if consumed_extra
            .get(target.0 as usize)
            .copied()
            .unwrap_or(false)
        {
            return Err(Diagnostic::new(
                DiagnosticKind::MalformedControlTarget,
                Origin {
                    proto: Some(proto_id),
                    pc: None,
                    bytes: Some(proto.origin),
                },
                format!(
                    "Lua 5.1 control target pc{} enters a consumed instruction range",
                    target.0
                ),
            ));
        }
    }

    Ok(ProtoValidation {
        proto: proto_id,
        jump_targets,
        constant_refs,
        upvalue_refs,
        child_refs,
    })
}

fn validate_lua51_registers(
    proto_id: ProtoId,
    proto: &RawProto,
    inst: &DecodedInst,
) -> Result<(), Diagnostic> {
    let pc = inst.pc;
    match opcode(inst.raw) {
        0 => {
            validate_register_span(proto_id, pc, proto.max_stack, a(inst.raw), 1, "MOVE dst")?;
            validate_register_span(proto_id, pc, proto.max_stack, b(inst.raw), 1, "MOVE src")?;
        }
        1 | 5 | 10 | 36 => {
            validate_register_span(
                proto_id,
                pc,
                proto.max_stack,
                a(inst.raw),
                1,
                "Lua 5.1 register dst",
            )?;
        }
        2 => validate_register_span(
            proto_id,
            pc,
            proto.max_stack,
            a(inst.raw),
            1,
            "LOADBOOL dst",
        )?,
        3 => validate_register_range(
            proto_id,
            pc,
            proto.max_stack,
            a(inst.raw),
            b(inst.raw),
            "LOADNIL range",
        )?,
        4 => validate_register_span(
            proto_id,
            pc,
            proto.max_stack,
            a(inst.raw),
            1,
            "GETUPVAL dst",
        )?,
        6 => {
            validate_register_span(
                proto_id,
                pc,
                proto.max_stack,
                a(inst.raw),
                1,
                "GETTABLE dst",
            )?;
            validate_register_span(
                proto_id,
                pc,
                proto.max_stack,
                b(inst.raw),
                1,
                "GETTABLE table",
            )?;
            validate_rk_register(proto_id, pc, proto.max_stack, c(inst.raw), "GETTABLE key")?;
        }
        7 | 8 => validate_register_span(
            proto_id,
            pc,
            proto.max_stack,
            a(inst.raw),
            1,
            "Lua 5.1 register src",
        )?,
        9 => {
            validate_register_span(
                proto_id,
                pc,
                proto.max_stack,
                a(inst.raw),
                1,
                "SETTABLE table",
            )?;
            validate_rk_register(proto_id, pc, proto.max_stack, b(inst.raw), "SETTABLE key")?;
            validate_rk_register(proto_id, pc, proto.max_stack, c(inst.raw), "SETTABLE value")?;
        }
        11 => {
            validate_register_span(
                proto_id,
                pc,
                proto.max_stack,
                a(inst.raw),
                2,
                "SELF outputs",
            )?;
            validate_register_span(proto_id, pc, proto.max_stack, b(inst.raw), 1, "SELF table")?;
            validate_rk_register(proto_id, pc, proto.max_stack, c(inst.raw), "SELF key")?;
        }
        12..=17 => {
            validate_register_span(proto_id, pc, proto.max_stack, a(inst.raw), 1, "binary dst")?;
            validate_rk_register(proto_id, pc, proto.max_stack, b(inst.raw), "binary left")?;
            validate_rk_register(proto_id, pc, proto.max_stack, c(inst.raw), "binary right")?;
        }
        18..=20 => {
            validate_register_span(proto_id, pc, proto.max_stack, a(inst.raw), 1, "unary dst")?;
            validate_register_span(proto_id, pc, proto.max_stack, b(inst.raw), 1, "unary value")?;
        }
        21 => {
            validate_register_span(proto_id, pc, proto.max_stack, a(inst.raw), 1, "CONCAT dst")?;
            validate_register_range(
                proto_id,
                pc,
                proto.max_stack,
                b(inst.raw),
                c(inst.raw),
                "CONCAT values",
            )?;
        }
        23..=25 => {
            validate_rk_register(proto_id, pc, proto.max_stack, b(inst.raw), "compare left")?;
            validate_rk_register(proto_id, pc, proto.max_stack, c(inst.raw), "compare right")?;
        }
        26 => validate_register_span(
            proto_id,
            pc,
            proto.max_stack,
            a(inst.raw),
            1,
            "TEST condition",
        )?,
        27 => {
            validate_register_span(proto_id, pc, proto.max_stack, a(inst.raw), 1, "TESTSET dst")?;
            validate_register_span(
                proto_id,
                pc,
                proto.max_stack,
                b(inst.raw),
                1,
                "TESTSET value",
            )?;
        }
        28 | 29 => validate_lua51_call_registers(proto_id, proto, inst)?,
        30 => {
            if let PackArity::Fixed(count) = lua_return_arity(b(inst.raw))
                && count > 0
            {
                validate_register_span(
                    proto_id,
                    pc,
                    proto.max_stack,
                    a(inst.raw),
                    u32::from(count),
                    "RETURN values",
                )?;
            }
        }
        31 | 32 => validate_register_span(
            proto_id,
            pc,
            proto.max_stack,
            a(inst.raw),
            4,
            "numeric for control registers",
        )?,
        33 => validate_register_span(
            proto_id,
            pc,
            proto.max_stack,
            a(inst.raw),
            3 + c(inst.raw),
            "generic for registers",
        )?,
        34 => {
            validate_register_span(
                proto_id,
                pc,
                proto.max_stack,
                a(inst.raw),
                1,
                "SETLIST table",
            )?;
            if b(inst.raw) != 0 {
                validate_register_span(
                    proto_id,
                    pc,
                    proto.max_stack,
                    a(inst.raw).saturating_add(1),
                    b(inst.raw),
                    "SETLIST values",
                )?;
            }
        }
        35 => validate_register_span(proto_id, pc, proto.max_stack, a(inst.raw), 1, "CLOSE start")?,
        37 => {
            if b(inst.raw) > 1 {
                validate_register_span(
                    proto_id,
                    pc,
                    proto.max_stack,
                    a(inst.raw),
                    b(inst.raw) - 1,
                    "VARARG values",
                )?;
            }
        }
        22 => {}
        _ => {}
    }
    Ok(())
}

fn validate_lua51_call_registers(
    proto_id: ProtoId,
    proto: &RawProto,
    inst: &DecodedInst,
) -> Result<(), Diagnostic> {
    let base = a(inst.raw);
    let pc = inst.pc;
    validate_register_span(proto_id, pc, proto.max_stack, base, 1, "CALL base")?;
    if let PackArity::Fixed(count) = lua_call_arity(b(inst.raw)) {
        validate_register_span(
            proto_id,
            pc,
            proto.max_stack,
            base,
            u32::from(count) + 1,
            "CALL function and arguments",
        )?;
    }
    if let PackArity::Fixed(count) = lua_call_arity(c(inst.raw))
        && count > 0
    {
        validate_register_span(
            proto_id,
            pc,
            proto.max_stack,
            base,
            u32::from(count),
            "CALL returns",
        )?;
    }
    Ok(())
}

fn validate_register_span(
    proto: ProtoId,
    pc: Pc,
    max_stack: u16,
    first: u32,
    count: u32,
    label: &'static str,
) -> Result<(), Diagnostic> {
    let Some(last) = count
        .checked_sub(1)
        .and_then(|delta| first.checked_add(delta))
    else {
        return Err(invalid_register_span(
            proto, pc, max_stack, first, count, label,
        ));
    };
    if count == 0 {
        return Err(invalid_register_span(
            proto, pc, max_stack, first, count, label,
        ));
    }
    if last >= u32::from(max_stack) {
        return Err(invalid_register_span(
            proto, pc, max_stack, first, count, label,
        ));
    }
    Ok(())
}

fn validate_register_range(
    proto: ProtoId,
    pc: Pc,
    max_stack: u16,
    first: u32,
    last: u32,
    label: &'static str,
) -> Result<(), Diagnostic> {
    if last < first {
        return Err(invalid_register_span(proto, pc, max_stack, first, 0, label));
    }
    validate_register_span(proto, pc, max_stack, first, last - first + 1, label)
}

fn invalid_register_span(
    proto: ProtoId,
    pc: Pc,
    max_stack: u16,
    first: u32,
    count: u32,
    label: &'static str,
) -> Diagnostic {
    Diagnostic::new(
        DiagnosticKind::InvalidCount,
        Origin {
            proto: Some(proto),
            pc: Some(PcSpan::single(pc)),
            bytes: None,
        },
        format!("{label} register span R{first} count {count} exceeds max stack {max_stack}"),
    )
}

fn validate_rk_register(
    proto: ProtoId,
    pc: Pc,
    max_stack: u16,
    raw: u32,
    label: &'static str,
) -> Result<(), Diagnostic> {
    if raw & BITRK == 0 {
        validate_register_span(proto, pc, max_stack, raw, 1, label)?;
    }
    Ok(())
}

fn collect_lua51_closure_capture_refs(
    proto_id: ProtoId,
    proto: &RawProto,
    descriptor: &DecodedInst,
    upvalue_refs: &mut Vec<u16>,
) -> Result<(), Diagnostic> {
    match opcode(descriptor.raw) {
        0 => validate_register_span(
            proto_id,
            descriptor.pc,
            proto.max_stack,
            b(descriptor.raw),
            1,
            "CLOSURE register capture",
        ),
        4 => {
            upvalue_refs.push(b(descriptor.raw) as u16);
            Ok(())
        }
        _ => Ok(()),
    }
}

fn collect_lua51_rk_constant(raw: u32, refs: &mut Vec<u32>) {
    if raw & BITRK != 0 {
        refs.push(raw & !BITRK);
    }
}

fn lower_lua51_proto_to_mir(
    chunk: &ValidatedChunk,
    proto_id: ProtoId,
    decoded: &DecodedProto,
) -> PassOutcome<luna_mir::MirFunction> {
    let Some(proto) = chunk.proto(proto_id) else {
        return PassOutcome::failed(Diagnostic::new(
            DiagnosticKind::InvalidCount,
            Origin::unknown(),
            "validated chunk does not contain requested Lua 5.1 prototype",
        ));
    };

    let mut lowerer = Lua51MirLowerer::new();
    let lowered_blocks = lowerer.lower_blocks(chunk, proto_id, proto, decoded);
    let function = luna_mir::MirFunction {
        proto: proto_id,
        register_count: proto.max_stack,
        entry: luna_mir::BlockId(0),
        normal_exit: lowered_blocks.normal_exit,
        unknown_exit: lowered_blocks.unknown_exit,
        params: (0..proto.num_params)
            .map(|slot| luna_mir::Slot(slot.into()))
            .collect(),
        captures: Vec::new(),
        blocks: lowered_blocks.blocks,
        packs: lowerer.packs,
    };

    match luna_mir::verify_mir(&function) {
        Ok(()) if lowerer.diagnostics.is_empty() => PassOutcome::complete(function),
        Ok(()) => PassOutcome::partial(function, lowerer.diagnostics),
        Err(error) => PassOutcome::failed(Diagnostic::new(
            DiagnosticKind::VerifierViolation,
            Origin::unknown(),
            format!("Lua 5.1 MIR verifier failed: {error}"),
        )),
    }
}

enum LoweredLua51Mir {
    Instruction(luna_mir::MirOp),
    InstructionAndTerminator(luna_mir::MirOp, luna_mir::MirTerminator),
    Terminator(luna_mir::MirTerminator),
}

struct Lua51MirLowerer {
    diagnostics: Vec<Diagnostic>,
    packs: Vec<luna_mir::ValuePack>,
    next_inst: usize,
    next_call: usize,
    next_effect: usize,
    current_effect: Option<luna_mir::EffectId>,
    last_open_call_pack: Option<(luna_mir::Slot, luna_mir::PackId)>,
    needs_unknown_exit: bool,
}

#[derive(Clone, Copy)]
struct Lua51BlockSource<'a> {
    chunk: &'a ValidatedChunk,
    proto_id: ProtoId,
    proto: &'a RawProto,
    decoded: &'a DecodedProto,
}

struct LoweredLua51Blocks {
    blocks: Vec<luna_mir::MirBlock>,
    normal_exit: luna_mir::BlockId,
    unknown_exit: Option<luna_mir::BlockId>,
}

struct Lua51CfgBuilder<'a, 'b> {
    lowerer: &'b mut Lua51MirLowerer,
    source: Lua51BlockSource<'a>,
    pc_to_block: BTreeMap<usize, luna_mir::BlockId>,
    pending: VecDeque<usize>,
    blocks: Vec<Option<luna_mir::MirBlock>>,
}

impl Lua51MirLowerer {
    fn new() -> Self {
        Self {
            diagnostics: Vec::new(),
            packs: Vec::new(),
            next_inst: 0,
            next_call: 0,
            next_effect: 0,
            current_effect: None,
            last_open_call_pack: None,
            needs_unknown_exit: false,
        }
    }

    fn lower_blocks(
        &mut self,
        chunk: &ValidatedChunk,
        proto_id: ProtoId,
        proto: &RawProto,
        decoded: &DecodedProto,
    ) -> LoweredLua51Blocks {
        Lua51CfgBuilder::new(
            self,
            Lua51BlockSource {
                chunk,
                proto_id,
                proto,
                decoded,
            },
        )
        .lower()
    }

    fn make_block(
        &self,
        id: luna_mir::BlockId,
        instructions: Vec<luna_mir::MirInst>,
        terminator: luna_mir::MirTerminator,
        proto_id: ProtoId,
        proto: &RawProto,
        pc: Option<Pc>,
    ) -> luna_mir::MirBlock {
        luna_mir::MirBlock {
            id,
            params: Vec::new(),
            instructions,
            terminator: Some(terminator),
            origin: Origin {
                proto: Some(proto_id),
                pc: pc.map(PcSpan::single),
                bytes: Some(proto.origin),
            },
        }
    }

    fn push_inst(
        &mut self,
        instructions: &mut Vec<luna_mir::MirInst>,
        origin: Origin,
        op: luna_mir::MirOp,
    ) {
        let id = InstId(self.next_inst);
        self.next_inst += 1;
        instructions.push(luna_mir::MirInst { id, origin, op });
    }

    fn unknown_control(&mut self) -> luna_mir::MirTerminator {
        self.needs_unknown_exit = true;
        luna_mir::MirTerminator::UnknownControl {
            successors: Vec::new(),
            may_exit: true,
        }
    }
}

impl Lua51CfgBuilder<'_, '_> {
    fn new<'a, 'b>(
        lowerer: &'b mut Lua51MirLowerer,
        source: Lua51BlockSource<'a>,
    ) -> Lua51CfgBuilder<'a, 'b> {
        Lua51CfgBuilder {
            lowerer,
            source,
            pc_to_block: BTreeMap::new(),
            pending: VecDeque::new(),
            blocks: Vec::new(),
        }
    }

    fn lower(mut self) -> LoweredLua51Blocks {
        self.seed_leader_blocks();
        self.real_block_for_pc(0);
        while let Some(start) = self.pending.pop_front() {
            let Some(block_id) = self.pc_to_block.get(&start).copied() else {
                continue;
            };
            if self.blocks.get(block_id.0).is_some_and(Option::is_some) {
                continue;
            }
            let block = self.lower_real_block(block_id, start);
            self.blocks[block_id.0] = Some(block);
        }
        let mut remaining = self
            .pc_to_block
            .iter()
            .filter_map(|(pc, block)| self.blocks[block.0].is_none().then_some((*pc, *block)))
            .collect::<Vec<_>>();
        remaining.sort_by_key(|(pc, _)| *pc);
        for (start, block_id) in remaining {
            let block = self.lower_real_block(block_id, start);
            self.blocks[block_id.0] = Some(block);
        }

        let normal_exit = self.push_synthetic_block(None);
        self.blocks[normal_exit.0] = Some(self.lowerer.make_block(
            normal_exit,
            Vec::new(),
            luna_mir::MirTerminator::Return {
                values: luna_mir::PackUse::Explicit(Vec::new()),
            },
            self.source.proto_id,
            self.source.proto,
            None,
        ));

        let unknown_exit = if self.lowerer.needs_unknown_exit {
            let id = self.push_synthetic_block(None);
            self.blocks[id.0] = Some(self.lowerer.make_block(
                id,
                Vec::new(),
                luna_mir::MirTerminator::Return {
                    values: luna_mir::PackUse::Explicit(Vec::new()),
                },
                self.source.proto_id,
                self.source.proto,
                None,
            ));
            Some(id)
        } else {
            None
        };

        LoweredLua51Blocks {
            blocks: self
                .blocks
                .into_iter()
                .map(|block| block.expect("all allocated Lua 5.1 MIR blocks are lowered"))
                .collect(),
            normal_exit,
            unknown_exit,
        }
    }

    fn seed_leader_blocks(&mut self) {
        self.preallocate_block_for_pc(0);
        let instructions = &self.source.decoded.instructions;
        for (index, inst) in instructions.iter().enumerate() {
            match opcode(inst.raw) {
                2 if c(inst.raw) != 0 => {
                    self.preallocate_block_for_pc(index + 2);
                }
                22 => {
                    self.preallocate_block_for_pc(
                        checked_jump_target(index, sbx(inst.raw)).0 as usize,
                    );
                }
                23..=27 | 33
                    if instructions
                        .get(index + 1)
                        .is_some_and(|next| opcode(next.raw) == 22) =>
                {
                    let jump = &instructions[index + 1];
                    self.preallocate_block_for_pc(
                        checked_jump_target(index + 1, sbx(jump.raw)).0 as usize,
                    );
                    self.preallocate_block_for_pc(index + 2);
                }
                31 | 32 => {
                    self.preallocate_block_for_pc(
                        checked_jump_target(index, sbx(inst.raw)).0 as usize,
                    );
                    self.preallocate_block_for_pc(index + 1);
                }
                23..=27 | 33 => {}
                _ => {}
            }
        }
    }

    fn lower_real_block(
        &mut self,
        block_id: luna_mir::BlockId,
        start: usize,
    ) -> luna_mir::MirBlock {
        let mut instructions = Vec::new();
        let mut terminator = None;
        let mut index = start;

        while index < self.source.decoded.instructions.len() && terminator.is_none() {
            if index != start
                && let Some(target) = self.pc_to_block.get(&index).copied()
            {
                terminator = Some(luna_mir::MirTerminator::Goto(luna_mir::MirEdge {
                    target,
                    assignments: Vec::new(),
                    origin: self
                        .source
                        .decoded
                        .instructions
                        .get(index)
                        .map_or_else(Origin::unknown, |inst| inst.origin.clone()),
                }));
                break;
            }

            let inst = &self.source.decoded.instructions[index];
            if opcode(inst.raw) == 36 {
                let (op, consumed) = self.lowerer.lower_closure(
                    self.source.chunk,
                    self.source.proto,
                    self.source.decoded,
                    index,
                );
                self.lowerer
                    .push_inst(&mut instructions, inst.origin.clone(), op);
                index += consumed;
                continue;
            }

            if matches!(opcode(inst.raw), 23..=25)
                && self
                    .source
                    .decoded
                    .instructions
                    .get(index + 1)
                    .is_some_and(|next| opcode(next.raw) == 22)
            {
                let branch = self.lower_compare_branch(index);
                if instructions.is_empty() {
                    terminator = Some(branch);
                } else {
                    let branch_block =
                        self.push_lowered_synthetic_block(Vec::new(), branch, Some(inst.pc));
                    self.pc_to_block.insert(index, branch_block);
                    terminator = Some(luna_mir::MirTerminator::Goto(luna_mir::MirEdge {
                        target: branch_block,
                        assignments: Vec::new(),
                        origin: inst.origin.clone(),
                    }));
                }
                break;
            }

            if matches!(opcode(inst.raw), 26 | 27)
                && self
                    .source
                    .decoded
                    .instructions
                    .get(index + 1)
                    .is_some_and(|next| opcode(next.raw) == 22)
            {
                let branch = self.lower_test_or_testset_branch(index);
                if instructions.is_empty() {
                    terminator = Some(branch);
                } else {
                    let branch_block =
                        self.push_lowered_synthetic_block(Vec::new(), branch, Some(inst.pc));
                    self.pc_to_block.insert(index, branch_block);
                    terminator = Some(luna_mir::MirTerminator::Goto(luna_mir::MirEdge {
                        target: branch_block,
                        assignments: Vec::new(),
                        origin: inst.origin.clone(),
                    }));
                }
                break;
            }

            if opcode(inst.raw) == 2 && c(inst.raw) != 0 {
                if let LoweredLua51Mir::Instruction(op) = self.lowerer.lower_inst(inst) {
                    self.lowerer
                        .push_inst(&mut instructions, inst.origin.clone(), op);
                }
                let target = self.real_block_for_pc(index + 2);
                terminator = Some(luna_mir::MirTerminator::Goto(luna_mir::MirEdge {
                    target,
                    assignments: Vec::new(),
                    origin: inst.origin.clone(),
                }));
                break;
            }

            if opcode(inst.raw) == 33
                && self
                    .source
                    .decoded
                    .instructions
                    .get(index + 1)
                    .is_some_and(|next| opcode(next.raw) == 22)
            {
                let base = luna_mir::Slot(a(inst.raw) as u16);
                let vars = c(inst.raw) as u16;
                self.lowerer.push_inst(
                    &mut instructions,
                    inst.origin.clone(),
                    luna_mir::MirOp::GenericForStep { base, vars },
                );
                let jump = &self.source.decoded.instructions[index + 1];
                let body = self
                    .real_block_for_pc(checked_jump_target(index + 1, sbx(jump.raw)).0 as usize);
                let exit = self.real_block_for_pc(index + 2);
                terminator = Some(luna_mir::MirTerminator::Branch {
                    condition: luna_mir::MirValue::GenericForCondition { base, vars },
                    then_edge: luna_mir::MirEdge {
                        target: body,
                        assignments: Vec::new(),
                        origin: jump.origin.clone(),
                    },
                    else_edge: luna_mir::MirEdge {
                        target: exit,
                        assignments: Vec::new(),
                        origin: inst.origin.clone(),
                    },
                });
                break;
            }

            if opcode(inst.raw) == 22 {
                let target =
                    self.real_block_for_pc(checked_jump_target(index, sbx(inst.raw)).0 as usize);
                terminator = Some(luna_mir::MirTerminator::Goto(luna_mir::MirEdge {
                    target,
                    assignments: Vec::new(),
                    origin: inst.origin.clone(),
                }));
                break;
            }

            if opcode(inst.raw) == 32 {
                self.lowerer.push_inst(
                    &mut instructions,
                    inst.origin.clone(),
                    luna_mir::MirOp::NumericForPrepare {
                        base: luna_mir::Slot(a(inst.raw) as u16),
                    },
                );
                let target =
                    self.real_block_for_pc(checked_jump_target(index, sbx(inst.raw)).0 as usize);
                terminator = Some(luna_mir::MirTerminator::Goto(luna_mir::MirEdge {
                    target,
                    assignments: Vec::new(),
                    origin: inst.origin.clone(),
                }));
                break;
            }

            if opcode(inst.raw) == 31 {
                let base = luna_mir::Slot(a(inst.raw) as u16);
                self.lowerer.push_inst(
                    &mut instructions,
                    inst.origin.clone(),
                    luna_mir::MirOp::NumericForStep { base },
                );
                let body =
                    self.real_block_for_pc(checked_jump_target(index, sbx(inst.raw)).0 as usize);
                let exit = self.real_block_for_pc(index + 1);
                terminator = Some(luna_mir::MirTerminator::Branch {
                    condition: luna_mir::MirValue::NumericForCondition { base },
                    then_edge: luna_mir::MirEdge {
                        target: body,
                        assignments: Vec::new(),
                        origin: inst.origin.clone(),
                    },
                    else_edge: luna_mir::MirEdge {
                        target: exit,
                        assignments: Vec::new(),
                        origin: inst.origin.clone(),
                    },
                });
                break;
            }

            match self.lowerer.lower_inst(inst) {
                LoweredLua51Mir::Instruction(op) => {
                    self.lowerer
                        .push_inst(&mut instructions, inst.origin.clone(), op)
                }
                LoweredLua51Mir::InstructionAndTerminator(op, term) => {
                    self.lowerer
                        .push_inst(&mut instructions, inst.origin.clone(), op);
                    terminator = Some(term);
                }
                LoweredLua51Mir::Terminator(term) => terminator = Some(term),
            }
            index += 1;
        }

        self.lowerer.make_block(
            block_id,
            instructions,
            terminator.unwrap_or(luna_mir::MirTerminator::Return {
                values: luna_mir::PackUse::Explicit(Vec::new()),
            }),
            self.source.proto_id,
            self.source.proto,
            Some(Pc(start as u32)),
        )
    }

    fn lower_compare_branch(&mut self, compare_index: usize) -> luna_mir::MirTerminator {
        self.lowerer.clear_open_top();
        let compare = &self.source.decoded.instructions[compare_index];
        let jump = &self.source.decoded.instructions[compare_index + 1];
        let fallthrough_pc = compare_index + 2;
        let jump_pc = checked_jump_target(compare_index + 1, sbx(jump.raw)).0 as usize;
        let condition = luna_mir::MirValue::Compare {
            op: lua51_mir_compare_op(opcode(compare.raw)),
            left: Box::new(lua51_rk_value(b(compare.raw))),
            right: Box::new(lua51_rk_value(c(compare.raw))),
        };
        let (then_pc, else_pc) = if a(compare.raw) == 0 {
            (fallthrough_pc, jump_pc)
        } else {
            (jump_pc, fallthrough_pc)
        };

        luna_mir::MirTerminator::Branch {
            condition,
            then_edge: luna_mir::MirEdge {
                target: self.real_block_for_pc(then_pc),
                assignments: Vec::new(),
                origin: compare.origin.clone(),
            },
            else_edge: luna_mir::MirEdge {
                target: self.real_block_for_pc(else_pc),
                assignments: Vec::new(),
                origin: jump.origin.clone(),
            },
        }
    }

    fn lower_test_or_testset_branch(&mut self, test_index: usize) -> luna_mir::MirTerminator {
        self.lowerer.clear_open_top();
        let test = &self.source.decoded.instructions[test_index];
        let jump = &self.source.decoded.instructions[test_index + 1];
        let fallthrough_pc = test_index + 2;
        let jump_pc = checked_jump_target(test_index + 1, sbx(jump.raw)).0 as usize;

        if opcode(test.raw) == 27 {
            let copy_target_pc = jump_pc;
            let other_target_pc = fallthrough_pc;
            let copy_target = self.real_block_for_pc(copy_target_pc);
            let other_target = self.real_block_for_pc(other_target_pc);
            let copy_block = self.push_testset_copy_block(test, copy_target);
            let (then_target, else_target) = if c(test.raw) == 0 {
                (other_target, copy_block)
            } else {
                (copy_block, other_target)
            };
            return luna_mir::MirTerminator::Branch {
                condition: luna_mir::MirValue::Slot(luna_mir::Slot(b(test.raw) as u16)),
                then_edge: luna_mir::MirEdge {
                    target: then_target,
                    assignments: Vec::new(),
                    origin: test.origin.clone(),
                },
                else_edge: luna_mir::MirEdge {
                    target: else_target,
                    assignments: Vec::new(),
                    origin: jump.origin.clone(),
                },
            };
        }

        let (then_pc, else_pc) = if c(test.raw) == 0 {
            (fallthrough_pc, jump_pc)
        } else {
            (jump_pc, fallthrough_pc)
        };
        luna_mir::MirTerminator::Branch {
            condition: luna_mir::MirValue::Slot(luna_mir::Slot(a(test.raw) as u16)),
            then_edge: luna_mir::MirEdge {
                target: self.real_block_for_pc(then_pc),
                assignments: Vec::new(),
                origin: test.origin.clone(),
            },
            else_edge: luna_mir::MirEdge {
                target: self.real_block_for_pc(else_pc),
                assignments: Vec::new(),
                origin: jump.origin.clone(),
            },
        }
    }

    fn push_testset_copy_block(
        &mut self,
        test: &DecodedInst,
        target: luna_mir::BlockId,
    ) -> luna_mir::BlockId {
        let mut instructions = Vec::new();
        self.lowerer.push_inst(
            &mut instructions,
            test.origin.clone(),
            luna_mir::MirOp::Assign {
                dst: luna_mir::Slot(a(test.raw) as u16),
                value: luna_mir::MirValue::Slot(luna_mir::Slot(b(test.raw) as u16)),
            },
        );
        self.push_lowered_synthetic_block(
            instructions,
            luna_mir::MirTerminator::Goto(luna_mir::MirEdge {
                target,
                assignments: Vec::new(),
                origin: test.origin.clone(),
            }),
            Some(test.pc),
        )
    }

    fn push_lowered_synthetic_block(
        &mut self,
        instructions: Vec<luna_mir::MirInst>,
        terminator: luna_mir::MirTerminator,
        pc: Option<Pc>,
    ) -> luna_mir::BlockId {
        let id = self.push_synthetic_block(pc);
        self.blocks[id.0] = Some(self.lowerer.make_block(
            id,
            instructions,
            terminator,
            self.source.proto_id,
            self.source.proto,
            pc,
        ));
        id
    }

    fn real_block_for_pc(&mut self, pc: usize) -> luna_mir::BlockId {
        if let Some(id) = self.pc_to_block.get(&pc) {
            if self.blocks.get(id.0).is_some_and(Option::is_none) && !self.pending.contains(&pc) {
                self.pending.push_back(pc);
            }
            return *id;
        }
        self.preallocate_block_for_pc(pc);
        let id = self.pc_to_block[&pc];
        if !self.pending.contains(&pc) {
            self.pending.push_back(pc);
        }
        id
    }

    fn preallocate_block_for_pc(&mut self, pc: usize) -> luna_mir::BlockId {
        if let Some(id) = self.pc_to_block.get(&pc) {
            return *id;
        }
        let id = self.push_synthetic_block(Some(Pc(pc as u32)));
        self.pc_to_block.insert(pc, id);
        id
    }

    fn push_synthetic_block(&mut self, _pc: Option<Pc>) -> luna_mir::BlockId {
        let id = luna_mir::BlockId(self.blocks.len());
        self.blocks.push(None);
        id
    }
}

impl Lua51MirLowerer {
    fn lower_inst(&mut self, inst: &DecodedInst) -> LoweredLua51Mir {
        match opcode(inst.raw) {
            0 => {
                self.clear_open_top();
                LoweredLua51Mir::Instruction(luna_mir::MirOp::Assign {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    value: luna_mir::MirValue::Slot(luna_mir::Slot(b(inst.raw) as u16)),
                })
            }
            1 => {
                self.clear_open_top();
                LoweredLua51Mir::Instruction(luna_mir::MirOp::Assign {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    value: luna_mir::MirValue::Constant(bx(inst.raw)),
                })
            }
            2 => {
                self.clear_open_top();
                LoweredLua51Mir::Instruction(luna_mir::MirOp::Assign {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    value: luna_mir::MirValue::Primitive(luna_mir::Primitive::Bool(
                        b(inst.raw) != 0,
                    )),
                })
            }
            3 => {
                self.clear_open_top();
                LoweredLua51Mir::Instruction(luna_mir::MirOp::LoadRangeNil {
                    first: luna_mir::Slot(a(inst.raw) as u16),
                    last: luna_mir::Slot(b(inst.raw) as u16),
                })
            }
            4 => {
                self.clear_open_top();
                LoweredLua51Mir::Instruction(luna_mir::MirOp::GetUpvalue {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    upvalue: b(inst.raw) as u16,
                })
            }
            5 => {
                self.clear_open_top();
                LoweredLua51Mir::Instruction(luna_mir::MirOp::GetGlobal {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    name_constant: bx(inst.raw),
                    effect: self.effect_edge(),
                })
            }
            6 => {
                self.clear_open_top();
                LoweredLua51Mir::Instruction(luna_mir::MirOp::GetTable {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    table: luna_mir::MirValue::Slot(luna_mir::Slot(b(inst.raw) as u16)),
                    key: lua51_rk_value(c(inst.raw)),
                    effect: self.effect_edge(),
                })
            }
            7 => {
                self.clear_open_top();
                LoweredLua51Mir::Instruction(luna_mir::MirOp::SetGlobal {
                    src: luna_mir::MirValue::Slot(luna_mir::Slot(a(inst.raw) as u16)),
                    name_constant: bx(inst.raw),
                    effect: self.effect_edge(),
                })
            }
            8 => {
                self.clear_open_top();
                LoweredLua51Mir::Instruction(luna_mir::MirOp::SetUpvalue {
                    upvalue: b(inst.raw) as u16,
                    value: luna_mir::MirValue::Slot(luna_mir::Slot(a(inst.raw) as u16)),
                })
            }
            9 => {
                self.clear_open_top();
                LoweredLua51Mir::Instruction(luna_mir::MirOp::SetTable {
                    table: luna_mir::MirValue::Slot(luna_mir::Slot(a(inst.raw) as u16)),
                    key: lua51_rk_value(b(inst.raw)),
                    value: lua51_rk_value(c(inst.raw)),
                    effect: self.effect_edge(),
                })
            }
            10 => {
                self.clear_open_top();
                LoweredLua51Mir::Instruction(luna_mir::MirOp::NewTable {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    array_hint: b(inst.raw) as u16,
                    hash_hint: c(inst.raw) as u16,
                    effect: self.effect_edge(),
                })
            }
            11 => self.lower_self(inst),
            12..=17 => self.lower_binary(inst),
            18..=20 => self.lower_unary(inst),
            21 => {
                self.clear_open_top();
                LoweredLua51Mir::Instruction(luna_mir::MirOp::Concat {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    values: (b(inst.raw)..=c(inst.raw))
                        .map(|slot| luna_mir::MirValue::Slot(luna_mir::Slot(slot as u16)))
                        .collect(),
                    effect: self.effect_edge(),
                })
            }
            28 => self.lower_call(inst, false),
            29 => self.lower_call(inst, true),
            30 => LoweredLua51Mir::Terminator(luna_mir::MirTerminator::Return {
                values: self.return_pack_use(a(inst.raw) as u16, lua_return_arity(b(inst.raw))),
            }),
            22..=27 | 31..=33 => {
                self.clear_open_top();
                LoweredLua51Mir::Terminator(self.unknown_control())
            }
            34 => self.lower_setlist(inst),
            35 => {
                self.clear_open_top();
                LoweredLua51Mir::Instruction(luna_mir::MirOp::CloseUpvalues {
                    from: luna_mir::Slot(a(inst.raw) as u16),
                    effect: self.effect_edge(),
                })
            }
            37 => self.lower_vararg(inst),
            _ => {
                self.clear_open_top();
                LoweredLua51Mir::Instruction(luna_mir::MirOp::Unsupported {
                    opcode: inst.opcode.name.to_string(),
                    reason: "Lua 5.1 opcode is not directly lowered to canonical MIR yet"
                        .to_string(),
                })
            }
        }
    }

    fn lower_binary(&mut self, inst: &DecodedInst) -> LoweredLua51Mir {
        self.clear_open_top();
        let Some(op) = lua51_mir_binary_op(opcode(inst.raw)) else {
            return LoweredLua51Mir::Instruction(luna_mir::MirOp::Unsupported {
                opcode: inst.opcode.name.to_string(),
                reason: "Lua 5.1 binary opcode has no MIR mapping".to_string(),
            });
        };
        LoweredLua51Mir::Instruction(luna_mir::MirOp::Binary {
            op,
            dst: luna_mir::Slot(a(inst.raw) as u16),
            left: lua51_rk_value(b(inst.raw)),
            right: lua51_rk_value(c(inst.raw)),
            effect: Some(self.effect_edge()),
        })
    }

    fn lower_unary(&mut self, inst: &DecodedInst) -> LoweredLua51Mir {
        self.clear_open_top();
        let Some(op) = lua51_mir_unary_op(opcode(inst.raw)) else {
            return LoweredLua51Mir::Instruction(luna_mir::MirOp::Unsupported {
                opcode: inst.opcode.name.to_string(),
                reason: "Lua 5.1 unary opcode has no MIR mapping".to_string(),
            });
        };
        LoweredLua51Mir::Instruction(luna_mir::MirOp::Unary {
            op,
            dst: luna_mir::Slot(a(inst.raw) as u16),
            value: luna_mir::MirValue::Slot(luna_mir::Slot(b(inst.raw) as u16)),
            effect: Some(self.effect_edge()),
        })
    }

    fn lower_self(&mut self, inst: &DecodedInst) -> LoweredLua51Mir {
        self.clear_open_top();
        LoweredLua51Mir::Instruction(luna_mir::MirOp::SelfMethod {
            dst: luna_mir::Slot(a(inst.raw) as u16),
            receiver_dst: luna_mir::Slot(a(inst.raw) as u16 + 1),
            table: luna_mir::MirValue::Slot(luna_mir::Slot(b(inst.raw) as u16)),
            key: lua51_rk_value(c(inst.raw)),
            effect: self.effect_edge(),
        })
    }

    fn lower_closure(
        &mut self,
        chunk: &ValidatedChunk,
        proto: &RawProto,
        decoded: &DecodedProto,
        index: usize,
    ) -> (luna_mir::MirOp, usize) {
        let inst = &decoded.instructions[index];
        self.clear_open_top();
        let Some(child_proto) = proto.children.get(bx(inst.raw) as usize).copied() else {
            return (
                luna_mir::MirOp::Unsupported {
                    opcode: inst.opcode.name.to_string(),
                    reason: "Lua 5.1 CLOSURE child prototype is invalid".to_string(),
                },
                1,
            );
        };
        let capture_count = chunk
            .proto(child_proto)
            .map(|child| child.upvalues.len())
            .unwrap_or(0);
        let captures = decoded.instructions[index + 1..index + 1 + capture_count]
            .iter()
            .enumerate()
            .map(|(capture_index, descriptor)| {
                let source = match opcode(descriptor.raw) {
                    0 => luna_mir::CaptureSource::ParentSlot(luna_mir::Slot(
                        b(descriptor.raw) as u16
                    )),
                    4 => luna_mir::CaptureSource::ParentUpvalue(b(descriptor.raw) as u16),
                    _ => luna_mir::CaptureSource::Unknown(capture_index as u16),
                };
                luna_mir::CaptureBinding {
                    upvalue: capture_index as u16,
                    source,
                }
            })
            .collect();

        (
            luna_mir::MirOp::Closure {
                dst: luna_mir::Slot(a(inst.raw) as u16),
                proto: child_proto,
                captures,
                effect: self.effect_edge(),
            },
            1 + capture_count,
        )
    }

    fn lower_setlist(&mut self, inst: &DecodedInst) -> LoweredLua51Mir {
        let values = if b(inst.raw) == 0 {
            let base = luna_mir::Slot(a(inst.raw) as u16 + 1);
            if let Some((producer_base, pack)) = self.last_open_call_pack
                && producer_base == base
            {
                luna_mir::PackUse::Pack(pack)
            } else {
                luna_mir::PackUse::RegisterRange {
                    base,
                    values: luna_mir::PackArity::Open,
                }
            }
        } else {
            luna_mir::PackUse::RegisterRange {
                base: luna_mir::Slot(a(inst.raw) as u16 + 1),
                values: luna_mir::PackArity::Fixed(b(inst.raw) as u16),
            }
        };
        self.clear_open_top();
        LoweredLua51Mir::Instruction(luna_mir::MirOp::SetList {
            table: luna_mir::Slot(a(inst.raw) as u16),
            values,
            block: c(inst.raw),
            effect: self.effect_edge(),
        })
    }

    fn lower_vararg(&mut self, inst: &DecodedInst) -> LoweredLua51Mir {
        self.clear_open_top();
        let id = luna_mir::PackId(self.packs.len());
        let values = lua_return_arity(b(inst.raw));
        let (known_prefix, tail) = match values {
            PackArity::Fixed(count) => (
                (0..count)
                    .map(|offset| {
                        luna_mir::MirValue::Slot(luna_mir::Slot(a(inst.raw) as u16 + offset))
                    })
                    .collect(),
                luna_mir::PackTail::Closed,
            ),
            PackArity::Open => (Vec::new(), luna_mir::PackTail::Open),
        };
        self.packs.push(luna_mir::ValuePack {
            id,
            producer: luna_mir::PackProducer::Vararg(InstId(self.next_inst)),
            known_prefix,
            tail,
        });
        if matches!(values, PackArity::Open) {
            self.last_open_call_pack = Some((luna_mir::Slot(a(inst.raw) as u16), id));
        }
        LoweredLua51Mir::Instruction(luna_mir::MirOp::Vararg {
            dst: luna_mir::Slot(a(inst.raw) as u16),
            values: id,
        })
    }

    fn lower_call(&mut self, inst: &DecodedInst, tail: bool) -> LoweredLua51Mir {
        let call = luna_mir::CallId(self.next_call);
        self.next_call += 1;

        let base = a(inst.raw) as u16;
        let args = lua51_call_args(base, lua_call_arity(b(inst.raw)), self.last_open_call_pack);
        let returns = lua_call_arity(c(inst.raw));
        let result = self.push_call_pack(call, base, returns);
        if matches!(returns, PackArity::Open) {
            self.last_open_call_pack = Some((luna_mir::Slot(base), result));
        } else {
            self.clear_open_top();
        }

        let op = luna_mir::MirOp::Call {
            id: call,
            callee: luna_mir::MirValue::Slot(luna_mir::Slot(base)),
            args,
            result,
            tail,
            effect: self.effect_edge(),
        };
        if tail {
            LoweredLua51Mir::InstructionAndTerminator(
                op,
                luna_mir::MirTerminator::TailCall { call },
            )
        } else {
            LoweredLua51Mir::Instruction(op)
        }
    }

    fn push_call_pack(
        &mut self,
        call: luna_mir::CallId,
        base: u16,
        returns: PackArity,
    ) -> luna_mir::PackId {
        let id = luna_mir::PackId(self.packs.len());
        let (known_prefix, tail) = match returns {
            PackArity::Fixed(count) => (
                (0..count)
                    .map(|offset| luna_mir::MirValue::Slot(luna_mir::Slot(base + offset)))
                    .collect(),
                luna_mir::PackTail::Closed,
            ),
            PackArity::Open => (Vec::new(), luna_mir::PackTail::Open),
        };
        self.packs.push(luna_mir::ValuePack {
            id,
            producer: luna_mir::PackProducer::Call(call),
            known_prefix,
            tail,
        });
        id
    }

    fn return_pack_use(&self, base: u16, values: PackArity) -> luna_mir::PackUse {
        match values {
            PackArity::Fixed(0) => luna_mir::PackUse::Explicit(Vec::new()),
            PackArity::Fixed(count) => luna_mir::PackUse::RegisterRange {
                base: luna_mir::Slot(base),
                values: luna_mir::PackArity::Fixed(count),
            },
            PackArity::Open => {
                let base = luna_mir::Slot(base);
                if let Some((producer_base, pack)) = self.last_open_call_pack
                    && producer_base == base
                {
                    return luna_mir::PackUse::Pack(pack);
                }
                luna_mir::PackUse::RegisterRange {
                    base,
                    values: luna_mir::PackArity::Open,
                }
            }
        }
    }

    fn effect_edge(&mut self) -> luna_mir::EffectEdge {
        let output = luna_mir::EffectId(self.next_effect);
        self.next_effect += 1;
        let input = self.current_effect;
        self.current_effect = Some(output);
        luna_mir::EffectEdge { input, output }
    }

    fn clear_open_top(&mut self) {
        self.last_open_call_pack = None;
    }
}

fn lua51_call_args(
    base: u16,
    args: PackArity,
    open_top: Option<(luna_mir::Slot, luna_mir::PackId)>,
) -> luna_mir::PackUse {
    open_call_args(luna_mir::Slot(base + 1), args, open_top)
}

fn open_call_args(
    first_arg: luna_mir::Slot,
    args: PackArity,
    open_top: Option<(luna_mir::Slot, luna_mir::PackId)>,
) -> luna_mir::PackUse {
    match args {
        PackArity::Fixed(count) => luna_mir::PackUse::RegisterRange {
            base: first_arg,
            values: luna_mir::PackArity::Fixed(count),
        },
        PackArity::Open => {
            if let Some((pack_base, pack)) = open_top
                && pack_base.0 >= first_arg.0
            {
                let prefix = (first_arg.0..pack_base.0)
                    .map(|slot| luna_mir::MirValue::Slot(luna_mir::Slot(slot)))
                    .collect::<Vec<_>>();
                return if prefix.is_empty() {
                    luna_mir::PackUse::Pack(pack)
                } else {
                    luna_mir::PackUse::PrefixPack { prefix, pack }
                };
            }
            luna_mir::PackUse::RegisterRange {
                base: first_arg,
                values: luna_mir::PackArity::Open,
            }
        }
    }
}

fn lua51_rk_value(raw: u32) -> luna_mir::MirValue {
    if raw & BITRK != 0 {
        luna_mir::MirValue::RkConstant(raw & !BITRK)
    } else {
        luna_mir::MirValue::RkSlot(luna_mir::Slot(raw as u16))
    }
}

fn lua51_mir_binary_op(opcode: u8) -> Option<luna_mir::BinaryOp> {
    match opcode {
        12 => Some(luna_mir::BinaryOp::Add),
        13 => Some(luna_mir::BinaryOp::Sub),
        14 => Some(luna_mir::BinaryOp::Mul),
        15 => Some(luna_mir::BinaryOp::Div),
        16 => Some(luna_mir::BinaryOp::Mod),
        17 => Some(luna_mir::BinaryOp::Pow),
        _ => None,
    }
}

fn lua51_mir_compare_op(opcode: u8) -> luna_mir::CompareOp {
    match opcode {
        23 => luna_mir::CompareOp::Eq,
        24 => luna_mir::CompareOp::Lt,
        25 => luna_mir::CompareOp::Le,
        _ => unreachable!("Lua 5.1 compare lowering only receives compare opcodes"),
    }
}

fn lua51_mir_unary_op(opcode: u8) -> Option<luna_mir::UnaryOp> {
    match opcode {
        18 => Some(luna_mir::UnaryOp::Negate),
        19 => Some(luna_mir::UnaryOp::Not),
        20 => Some(luna_mir::UnaryOp::Len),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct OpInfo {
    name: &'static str,
    mode: LuaOpMode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LuaOpMode {
    Abc,
    ABx,
    AsBx,
}

fn opcode_info(opcode: u8) -> Option<OpInfo> {
    let info = match opcode {
        0 => OpInfo {
            name: "MOVE",
            mode: LuaOpMode::Abc,
        },
        1 => OpInfo {
            name: "LOADK",
            mode: LuaOpMode::ABx,
        },
        2 => OpInfo {
            name: "LOADBOOL",
            mode: LuaOpMode::Abc,
        },
        3 => OpInfo {
            name: "LOADNIL",
            mode: LuaOpMode::Abc,
        },
        4 => OpInfo {
            name: "GETUPVAL",
            mode: LuaOpMode::Abc,
        },
        5 => OpInfo {
            name: "GETGLOBAL",
            mode: LuaOpMode::ABx,
        },
        6 => OpInfo {
            name: "GETTABLE",
            mode: LuaOpMode::Abc,
        },
        7 => OpInfo {
            name: "SETGLOBAL",
            mode: LuaOpMode::ABx,
        },
        8 => OpInfo {
            name: "SETUPVAL",
            mode: LuaOpMode::Abc,
        },
        9 => OpInfo {
            name: "SETTABLE",
            mode: LuaOpMode::Abc,
        },
        10 => OpInfo {
            name: "NEWTABLE",
            mode: LuaOpMode::Abc,
        },
        11 => OpInfo {
            name: "SELF",
            mode: LuaOpMode::Abc,
        },
        12 => OpInfo {
            name: "ADD",
            mode: LuaOpMode::Abc,
        },
        13 => OpInfo {
            name: "SUB",
            mode: LuaOpMode::Abc,
        },
        14 => OpInfo {
            name: "MUL",
            mode: LuaOpMode::Abc,
        },
        15 => OpInfo {
            name: "DIV",
            mode: LuaOpMode::Abc,
        },
        16 => OpInfo {
            name: "MOD",
            mode: LuaOpMode::Abc,
        },
        17 => OpInfo {
            name: "POW",
            mode: LuaOpMode::Abc,
        },
        18 => OpInfo {
            name: "UNM",
            mode: LuaOpMode::Abc,
        },
        19 => OpInfo {
            name: "NOT",
            mode: LuaOpMode::Abc,
        },
        20 => OpInfo {
            name: "LEN",
            mode: LuaOpMode::Abc,
        },
        21 => OpInfo {
            name: "CONCAT",
            mode: LuaOpMode::Abc,
        },
        22 => OpInfo {
            name: "JMP",
            mode: LuaOpMode::AsBx,
        },
        23 => OpInfo {
            name: "EQ",
            mode: LuaOpMode::Abc,
        },
        24 => OpInfo {
            name: "LT",
            mode: LuaOpMode::Abc,
        },
        25 => OpInfo {
            name: "LE",
            mode: LuaOpMode::Abc,
        },
        26 => OpInfo {
            name: "TEST",
            mode: LuaOpMode::Abc,
        },
        27 => OpInfo {
            name: "TESTSET",
            mode: LuaOpMode::Abc,
        },
        28 => OpInfo {
            name: "CALL",
            mode: LuaOpMode::Abc,
        },
        29 => OpInfo {
            name: "TAILCALL",
            mode: LuaOpMode::Abc,
        },
        30 => OpInfo {
            name: "RETURN",
            mode: LuaOpMode::Abc,
        },
        31 => OpInfo {
            name: "FORLOOP",
            mode: LuaOpMode::AsBx,
        },
        32 => OpInfo {
            name: "FORPREP",
            mode: LuaOpMode::AsBx,
        },
        33 => OpInfo {
            name: "TFORLOOP",
            mode: LuaOpMode::Abc,
        },
        34 => OpInfo {
            name: "SETLIST",
            mode: LuaOpMode::Abc,
        },
        35 => OpInfo {
            name: "CLOSE",
            mode: LuaOpMode::Abc,
        },
        36 => OpInfo {
            name: "CLOSURE",
            mode: LuaOpMode::ABx,
        },
        37 => OpInfo {
            name: "VARARG",
            mode: LuaOpMode::Abc,
        },
        _ => return None,
    };
    Some(info)
}

fn decode_operands(word: u32, pc: Pc, info: OpInfo) -> Vec<Operand> {
    match info.mode {
        LuaOpMode::Abc => decode_abc_operands(word),
        LuaOpMode::ABx => vec![
            Operand::new("A", OperandValue::Register(a(word) as u16)),
            Operand::new("Bx", abx_operand(opcode(word), bx(word))),
        ],
        LuaOpMode::AsBx => vec![
            Operand::new("sBx", OperandValue::Signed(sbx(word))),
            Operand::new(
                "target",
                OperandValue::Pc(checked_jump_target(pc.0 as usize, sbx(word))),
            ),
        ],
    }
}

fn decode_abc_operands(word: u32) -> Vec<Operand> {
    let op = opcode(word);
    let a_value = match op {
        23..=25 => OperandValue::Bool(a(word) != 0),
        _ => OperandValue::Register(a(word) as u16),
    };
    let b_value = match op {
        4 | 8 => OperandValue::Upvalue(b(word) as u16),
        6 | 11..=17 | 23..=25 | 9 => rk_operand(b(word)),
        2 | 28..=30 | 34 | 37 => OperandValue::Unsigned(b(word)),
        _ => OperandValue::Register(b(word) as u16),
    };
    let c_value = match op {
        6 | 9 | 11..=17 | 23..=25 => rk_operand(c(word)),
        2 | 26 | 27 => OperandValue::Bool(c(word) != 0),
        28 | 29 | 33 | 34 => OperandValue::Unsigned(c(word)),
        _ => OperandValue::Register(c(word) as u16),
    };

    match op {
        3 | 4 | 8 | 18..=20 | 35 | 37 => {
            vec![Operand::new("A", a_value), Operand::new("B", b_value)]
        }
        33 => vec![Operand::new("A", a_value), Operand::new("C", c_value)],
        _ => vec![
            Operand::new("A", a_value),
            Operand::new("B", b_value),
            Operand::new("C", c_value),
        ],
    }
}

fn abx_operand(opcode: u8, value: u32) -> OperandValue {
    match opcode {
        1 | 5 | 7 => OperandValue::Constant(value),
        36 => OperandValue::Proto(value),
        _ => OperandValue::Unsigned(value),
    }
}

fn rk_operand(raw: u32) -> OperandValue {
    if raw & BITRK != 0 {
        OperandValue::RkConstant(raw & !BITRK)
    } else {
        OperandValue::RkRegister(raw as u16)
    }
}

fn lua_call_arity(encoded: u32) -> PackArity {
    if encoded == 0 {
        PackArity::Open
    } else {
        PackArity::Fixed((encoded - 1) as u16)
    }
}

fn lua_return_arity(encoded: u32) -> PackArity {
    if encoded == 0 {
        PackArity::Open
    } else {
        PackArity::Fixed((encoded - 1) as u16)
    }
}

fn origin(proto_id: ProtoId, pc: Pc, raw: &RawInstruction) -> Origin {
    Origin {
        proto: Some(proto_id),
        pc: Some(PcSpan::single(pc)),
        bytes: Some(raw.offset),
    }
}

fn checked_jump_target(index: usize, offset: i32) -> Pc {
    let target = index as i64 + 1 + i64::from(offset);
    if target < 0 {
        Pc(u32::MAX)
    } else {
        Pc(target as u32)
    }
}

fn opcode(word: u32) -> u8 {
    (word & ((1 << SIZE_OP) - 1)) as u8
}

fn a(word: u32) -> u32 {
    (word >> POS_A) & ((1 << SIZE_A) - 1)
}

fn b(word: u32) -> u32 {
    (word >> POS_B) & ((1 << SIZE_C) - 1)
}

fn c(word: u32) -> u32 {
    (word >> POS_C) & ((1 << SIZE_C) - 1)
}

fn bx(word: u32) -> u32 {
    (word >> POS_BX) & ((1 << (SIZE_C * 2)) - 1)
}

fn sbx(word: u32) -> i32 {
    bx(word) as i32 - MAXARG_SBX
}

#[cfg(test)]
mod tests {
    use super::Lua51InstructionSet;
    use luna_base::ids::{ByteSpan, ProtoId};
    use luna_bytecode::raw::{
        ChunkMetadata, Constant, DebugInfo, DialectId, ProtoArena, RawChunk, RawInstruction,
        RawProto, RawUpvalue,
    };
    use luna_dialect_api::traits::InstructionSet;

    const MAXARG_SBX: i32 = 131_071;

    fn abc(op: u32, a: u32, b: u32, c: u32) -> u32 {
        op | (a << 6) | (c << 14) | (b << 23)
    }

    fn abx(op: u32, a: u32, bx: u32) -> u32 {
        op | (a << 6) | (bx << 14)
    }

    fn asbx(op: u32, a: u32, sbx: i32) -> u32 {
        abx(op, a, (sbx + MAXARG_SBX) as u32)
    }

    fn raw_proto(words: &[u32]) -> RawProto {
        raw_proto_with_parts(words, Vec::new(), 0, Vec::new())
    }

    fn raw_proto_with_parts(
        words: &[u32],
        children: Vec<ProtoId>,
        upvalue_count: usize,
        constants: Vec<Constant>,
    ) -> RawProto {
        RawProto {
            parent: None,
            source_name: None,
            line_defined: Some(0),
            last_line_defined: Some(0),
            num_params: 0,
            is_vararg: false,
            vararg_flags: 0,
            max_stack: 8,
            raw_code: words
                .iter()
                .enumerate()
                .map(|(index, word)| RawInstruction {
                    word: *word,
                    offset: ByteSpan::new(index * 4, 4),
                })
                .collect(),
            constants,
            number_constant_start: None,
            upvalues: vec![RawUpvalue { raw: 0 }; upvalue_count],
            children,
            debug: DebugInfo::default(),
            origin: ByteSpan::new(0, words.len() * 4),
        }
    }

    fn chunk_for_closure(parent_words: &[u32], child_upvalues: usize) -> RawChunk {
        let mut protos = ProtoArena::new();
        let main = protos.push(raw_proto_with_parts(
            parent_words,
            vec![ProtoId(1)],
            0,
            Vec::new(),
        ));
        protos.push(raw_proto_with_parts(
            &[abc(30, 0, 1, 0)],
            Vec::new(),
            child_upvalues,
            Vec::new(),
        ));
        RawChunk {
            descriptor: DialectId::Lua51.into(),
            main,
            protos,
            metadata: ChunkMetadata {
                format_name: "Lua 5.1",
                stripped: false,
            },
        }
    }

    fn lower_proto_to_mir(proto: RawProto) -> luna_mir::MirFunction {
        let mut protos = ProtoArena::new();
        let main = protos.push(proto);
        let chunk = RawChunk {
            descriptor: DialectId::Lua51.into(),
            main,
            protos,
            metadata: ChunkMetadata {
                format_name: "Lua 5.1",
                stripped: false,
            },
        };
        lower_chunk_main_to_mir(chunk)
    }

    fn lower_chunk_main_to_mir(chunk: RawChunk) -> luna_mir::MirFunction {
        let main = chunk.main;
        let proto = chunk.protos.get(main).unwrap();
        let set = Lua51InstructionSet::for_chunk(&chunk);
        let decoded =
            luna_dialect_api::traits::InstructionSet::decode_proto(&set, main, proto).unwrap();
        let validation =
            luna_dialect_api::traits::InstructionSet::validate_proto(&set, main, proto, &decoded)
                .unwrap();
        let validated = luna_bytecode::validated::validate_chunk(&chunk, &[validation]).unwrap();

        luna_dialect_api::traits::InstructionSet::lower_proto(&set, &validated, main, &decoded)
            .into_artifact()
            .expect("Lua 5.1 MIR should be emitted")
    }

    #[test]
    fn decodes_all_lua51_opcode_names() {
        let words: Vec<u32> = (0..38).map(|opcode| abc(opcode, 0, 0, 0)).collect();
        let proto = raw_proto(&words);

        let decoded = Lua51InstructionSet::new()
            .decode_proto(ProtoId(0), &proto)
            .unwrap();

        let names: Vec<&str> = decoded
            .instructions
            .iter()
            .map(|inst| inst.opcode.name)
            .collect();
        assert_eq!(
            names,
            vec![
                "MOVE",
                "LOADK",
                "LOADBOOL",
                "LOADNIL",
                "GETUPVAL",
                "GETGLOBAL",
                "GETTABLE",
                "SETGLOBAL",
                "SETUPVAL",
                "SETTABLE",
                "NEWTABLE",
                "SELF",
                "ADD",
                "SUB",
                "MUL",
                "DIV",
                "MOD",
                "POW",
                "UNM",
                "NOT",
                "LEN",
                "CONCAT",
                "JMP",
                "EQ",
                "LT",
                "LE",
                "TEST",
                "TESTSET",
                "CALL",
                "TAILCALL",
                "RETURN",
                "FORLOOP",
                "FORPREP",
                "TFORLOOP",
                "SETLIST",
                "CLOSE",
                "CLOSURE",
                "VARARG",
            ]
        );
    }

    #[test]
    fn rejects_invalid_lua51_opcode() {
        let proto = raw_proto(&[abc(63, 0, 0, 0)]);

        let err = Lua51InstructionSet::new()
            .decode_proto(ProtoId(0), &proto)
            .unwrap_err();

        assert_eq!(
            err.code,
            luna_base::diagnostic::DiagnosticKind::InvalidOpcode
        );
    }

    #[test]
    fn decodes_rk_operands_and_jump_targets() {
        let proto = raw_proto(&[
            abc(12, 1, 0x100 | 3, 2), // ADD A=1 B=K3 C=R2
            asbx(22, 0, 2),           // JMP from pc1 to pc4
        ]);

        let decoded = Lua51InstructionSet::new()
            .decode_proto(ProtoId(0), &proto)
            .unwrap();

        assert_eq!(decoded.instructions[0].operands[1].to_string(), "B=K3");
        assert_eq!(decoded.instructions[0].operands[2].to_string(), "C=R2");
        assert_eq!(
            decoded.instructions[1].operands[1].to_string(),
            "target=pc4"
        );
    }

    #[test]
    fn opcode_kind_helpers_do_not_default_unknown_ops_to_legal_meanings() {
        let source = include_str!("instruction.rs");
        let binary_default = ["_ => ", "BinaryKind", "::", "Add"].concat();
        let unary_default = ["_ => ", "UnaryKind", "::", "Negate"].concat();
        let compare_default = ["_ => ", "CompareKind", "::", "Eq"].concat();

        assert!(!source.contains(&binary_default));
        assert!(!source.contains(&unary_default));
        assert!(!source.contains(&compare_default));
    }

    #[test]
    fn lua51_mir_validation_rejects_fixed_call_arguments_outside_max_stack() {
        let mut proto = raw_proto(&[abc(28, 1, 3, 1)]); // CALL R1 reads R1,R2,R3
        proto.max_stack = 3;
        let set = Lua51InstructionSet::new();
        let decoded = set.decode_proto(ProtoId(0), &proto).unwrap();

        let err = luna_dialect_api::traits::InstructionSet::validate_proto(
            &set,
            ProtoId(0),
            &proto,
            &decoded,
        )
        .unwrap_err();

        assert_eq!(
            err.code,
            luna_base::diagnostic::DiagnosticKind::InvalidCount
        );
    }

    #[test]
    fn lua51_mir_validation_rejects_jump_into_closure_descriptors() {
        let chunk = chunk_for_closure(
            &[
                abx(36, 0, 0), // CLOSURE R0 P0
                abc(0, 0, 0, 0),
                abc(4, 0, 0, 0),
                asbx(22, 0, -2), // target pc2, inside consumed closure descriptors
            ],
            2,
        );
        let proto = chunk.protos.get(chunk.main).unwrap();
        let set = Lua51InstructionSet::for_chunk(&chunk);
        let decoded = set.decode_proto(chunk.main, proto).unwrap();

        let err = luna_dialect_api::traits::InstructionSet::validate_proto(
            &set, chunk.main, proto, &decoded,
        )
        .unwrap_err();

        assert_eq!(
            err.code,
            luna_base::diagnostic::DiagnosticKind::MalformedControlTarget
        );
    }

    #[test]
    fn lua51_mir_validation_reports_numeric_loop_targets_to_chunk_validator() {
        let proto = raw_proto(&[asbx(31, 0, 99)]); // FORLOOP target outside proto
        let mut protos = ProtoArena::new();
        let main = protos.push(proto);
        let chunk = RawChunk {
            descriptor: DialectId::Lua51.into(),
            main,
            protos,
            metadata: ChunkMetadata {
                format_name: "Lua 5.1",
                stripped: false,
            },
        };
        let proto = chunk.protos.get(main).unwrap();
        let set = Lua51InstructionSet::for_chunk(&chunk);
        let decoded = set.decode_proto(main, proto).unwrap();
        let validation =
            luna_dialect_api::traits::InstructionSet::validate_proto(&set, main, proto, &decoded)
                .unwrap();

        let err = luna_bytecode::validated::validate_chunk(&chunk, &[validation]).unwrap_err();

        assert_eq!(
            err.code,
            luna_base::diagnostic::DiagnosticKind::MalformedControlTarget
        );
    }

    #[test]
    fn lowers_lua51_return_to_canonical_mir() {
        let proto = raw_proto(&[abc(30, 0, 1, 0)]); // RETURN R0 with zero values
        let mut protos = ProtoArena::new();
        let main = protos.push(proto);
        let chunk = RawChunk {
            descriptor: DialectId::Lua51.into(),
            main,
            protos,
            metadata: ChunkMetadata {
                format_name: "Lua 5.1",
                stripped: false,
            },
        };
        let proto = chunk.protos.get(main).unwrap();
        let set = Lua51InstructionSet::for_chunk(&chunk);
        let decoded =
            luna_dialect_api::traits::InstructionSet::decode_proto(&set, main, proto).unwrap();
        let validation =
            luna_dialect_api::traits::InstructionSet::validate_proto(&set, main, proto, &decoded)
                .unwrap();
        let validated = luna_bytecode::validated::validate_chunk(&chunk, &[validation]).unwrap();
        let lowered =
            luna_dialect_api::traits::InstructionSet::lower_proto(&set, &validated, main, &decoded)
                .into_artifact()
                .expect("Lua 5.1 MIR should be emitted");

        assert_eq!(lowered.proto, main);
        assert_eq!(lowered.entry, luna_mir::BlockId(0));
        assert!(matches!(
            lowered.blocks[lowered.entry.0].terminator,
            Some(luna_mir::MirTerminator::Return {
                values: luna_mir::PackUse::Explicit(ref values),
            }) if values.is_empty()
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn loadbool_with_skip_lowers_to_assign_then_goto() {
        let lowered = lower_proto_to_mir(raw_proto(&[
            abc(2, 1, 1, 1),  // LOADBOOL R1 true, skip next instruction
            abc(2, 2, 0, 0),  // skipped instruction
            abc(30, 0, 1, 0), // RETURN with no values
        ]));

        let entry = &lowered.blocks[lowered.entry.0];
        assert_eq!(entry.instructions.len(), 1);
        assert!(matches!(
            entry.instructions[0].op,
            luna_mir::MirOp::Assign {
                dst: luna_mir::Slot(1),
                value: luna_mir::MirValue::Primitive(luna_mir::Primitive::Bool(true)),
            }
        ));
        assert!(matches!(
            entry.terminator,
            Some(luna_mir::MirTerminator::Goto(ref edge))
                if edge.target == luna_mir::BlockId(1)
        ));
        assert!(matches!(
            lowered.blocks[1].terminator,
            Some(luna_mir::MirTerminator::Return {
                values: luna_mir::PackUse::Explicit(ref values),
            }) if values.is_empty()
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn test_jmp_pair_lowers_to_branch_with_return_arms() {
        let lowered = lower_proto_to_mir(raw_proto_with_parts(
            &[
                abc(37, 0, 2, 0), // VARARG R0 fixed one value
                abc(26, 0, 0, 0), // TEST R0 false skips next JMP
                asbx(22, 0, 3),   // JMP to else arm
                abx(1, 1, 0),     // then: LOADK R1 K0
                abc(30, 1, 2, 0), // return R1
                asbx(22, 0, 2),   // jump past else
                abx(1, 1, 1),     // else: LOADK R1 K1
                abc(30, 1, 2, 0), // return R1
                abc(30, 0, 1, 0), // synthetic trailing return
            ],
            Vec::new(),
            2,
            vec![Constant::Integer(1), Constant::Integer(2)],
        ));

        let (_, then_target, else_target) = branch_edges_on_slot(&lowered, luna_mir::Slot(0));
        assert!(matches!(
            lowered.blocks[then_target.0].terminator,
            Some(luna_mir::MirTerminator::Return { .. })
        ));
        assert!(matches!(
            lowered.blocks[else_target.0].terminator,
            Some(luna_mir::MirTerminator::Return { .. })
        ));
        assert!(lowered.normal_exit.0 < lowered.blocks.len());
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn test_jmp_pair_lowers_if_else_assignment_with_join_return() {
        let lowered = lower_proto_to_mir(raw_proto_with_parts(
            &[
                abc(37, 0, 3, 0),     // VARARG R0 fixed two values
                abc(26, 0, 0, 0),     // TEST R0 false skips next JMP
                asbx(22, 0, 2),       // JMP to else arm
                abc(12, 1, 1, 0x100), // then: R1 = R1 + K0
                asbx(22, 0, 1),       // JMP to join
                abc(13, 1, 1, 0x100), // else: R1 = R1 - K0
                abc(30, 1, 2, 0),     // join: return R1
                abc(30, 0, 1, 0),     // synthetic trailing return
            ],
            Vec::new(),
            2,
            vec![Constant::Integer(1)],
        ));

        let (_, then_target, else_target) = branch_edges_on_slot(&lowered, luna_mir::Slot(0));
        let then_join = goto_target(&lowered, then_target);
        let else_join = goto_target(&lowered, else_target);
        assert_eq!(then_join, else_join);
        assert!(matches!(
            lowered.blocks[then_target.0]
                .instructions
                .first()
                .map(|inst| &inst.op),
            Some(luna_mir::MirOp::Binary {
                op: luna_mir::BinaryOp::Add,
                dst: luna_mir::Slot(1),
                ..
            })
        ));
        assert!(matches!(
            lowered.blocks[else_target.0]
                .instructions
                .first()
                .map(|inst| &inst.op),
            Some(luna_mir::MirOp::Binary {
                op: luna_mir::BinaryOp::Sub,
                dst: luna_mir::Slot(1),
                ..
            })
        ));
        assert!(matches!(
            lowered.blocks[then_join.0].terminator,
            Some(luna_mir::MirTerminator::Return { .. })
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn compare_jmp_pair_lowers_to_typed_branch_condition() {
        let lowered = lower_proto_to_mir(raw_proto_with_parts(
            &[
                abc(24, 0, 0, 0x100), // LT R0 K0; true skips next JMP
                asbx(22, 0, 2),       // false arm
                abx(1, 1, 1),         // true: LOADK R1 K1
                abc(30, 1, 2, 0),     // return R1
                abx(1, 1, 2),         // false: LOADK R1 K2
                abc(30, 1, 2, 0),     // return R1
            ],
            Vec::new(),
            2,
            vec![
                Constant::Integer(3),
                Constant::Integer(1),
                Constant::Integer(2),
            ],
        ));

        let entry = &lowered.blocks[lowered.entry.0];
        let Some(luna_mir::MirTerminator::Branch {
            condition:
                luna_mir::MirValue::Compare {
                    op: luna_mir::CompareOp::Lt,
                    left,
                    right,
                },
            then_edge,
            else_edge,
        }) = &entry.terminator
        else {
            panic!(
                "entry should end in typed LT branch, got {:?}",
                entry.terminator
            );
        };
        assert_eq!(**left, luna_mir::MirValue::RkSlot(luna_mir::Slot(0)));
        assert_eq!(**right, luna_mir::MirValue::RkConstant(0));
        assert!(matches!(
            lowered.blocks[then_edge.target.0]
                .instructions
                .first()
                .map(|inst| &inst.op),
            Some(luna_mir::MirOp::Assign {
                dst: luna_mir::Slot(1),
                value: luna_mir::MirValue::Constant(1),
            })
        ));
        assert!(matches!(
            lowered.blocks[else_edge.target.0]
                .instructions
                .first()
                .map(|inst| &inst.op),
            Some(luna_mir::MirOp::Assign {
                dst: luna_mir::Slot(1),
                value: luna_mir::MirValue::Constant(2),
            })
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn self_lowers_to_method_and_receiver_slots() {
        let lowered = lower_proto_to_mir(raw_proto_with_parts(
            &[abc(11, 2, 4, 0x100 | 1)], // SELF R2 R4 K1
            Vec::new(),
            0,
            vec![
                Constant::Nil,
                Constant::String(luna_bytecode::raw::ByteString(b"method".to_vec())),
            ],
        ));

        let entry = &lowered.blocks[lowered.entry.0];
        assert!(matches!(
            entry.instructions[0].op,
            luna_mir::MirOp::SelfMethod {
                dst: luna_mir::Slot(2),
                receiver_dst: luna_mir::Slot(3),
                table: luna_mir::MirValue::Slot(luna_mir::Slot(4)),
                key: luna_mir::MirValue::RkConstant(1),
                ..
            }
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn call_fixed_args_use_following_registers_without_function_slot() {
        let lowered = lower_proto_to_mir(raw_proto(&[abc(28, 1, 3, 2)])); // CALL R1 B=3 C=2

        let entry = &lowered.blocks[lowered.entry.0];
        assert!(matches!(
            entry.instructions[0].op,
            luna_mir::MirOp::Call {
                id: luna_mir::CallId(0),
                callee: luna_mir::MirValue::Slot(luna_mir::Slot(1)),
                args: luna_mir::PackUse::RegisterRange {
                    base: luna_mir::Slot(2),
                    values: luna_mir::PackArity::Fixed(2),
                },
                result: luna_mir::PackId(0),
                tail: false,
                ..
            }
        ));
        assert_eq!(
            lowered.packs[0].producer,
            luna_mir::PackProducer::Call(luna_mir::CallId(0))
        );
        assert_eq!(lowered.packs[0].tail, luna_mir::PackTail::Closed);
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn return_open_uses_call_pack_when_top_producer_is_call() {
        let lowered = lower_proto_to_mir(raw_proto(&[
            abc(28, 0, 2, 0), // CALL R0 one arg, open returns
            abc(30, 0, 0, 0), // RETURN open top
        ]));

        let entry = &lowered.blocks[lowered.entry.0];
        assert!(matches!(
            entry.instructions[0].op,
            luna_mir::MirOp::Call {
                id: luna_mir::CallId(0),
                result: luna_mir::PackId(0),
                ..
            }
        ));
        assert_eq!(
            lowered.packs[0].producer,
            luna_mir::PackProducer::Call(luna_mir::CallId(0))
        );
        assert_eq!(lowered.packs[0].tail, luna_mir::PackTail::Open);
        assert!(matches!(
            entry.terminator,
            Some(luna_mir::MirTerminator::Return {
                values: luna_mir::PackUse::Pack(luna_mir::PackId(0)),
            })
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn open_call_args_keep_fixed_prefix_before_tail_pack() {
        let lowered = lower_proto_to_mir(raw_proto(&[
            abc(28, 3, 2, 0), // CALL R3 one arg, open returns
            abc(29, 1, 0, 0), // TAILCALL R1 with R2 plus previous open pack
        ]));

        let entry = &lowered.blocks[lowered.entry.0];
        assert!(matches!(
            entry.instructions[1].op,
            luna_mir::MirOp::Call {
                id: luna_mir::CallId(1),
                args: luna_mir::PackUse::PrefixPack {
                    ref prefix,
                    pack: luna_mir::PackId(0),
                },
                tail: true,
                ..
            } if prefix.as_slice() == [luna_mir::MirValue::Slot(luna_mir::Slot(2))]
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn tailcall_lowers_to_call_op_and_tailcall_terminator() {
        let lowered = lower_proto_to_mir(raw_proto(&[abc(29, 0, 2, 0)])); // TAILCALL R0

        let entry = &lowered.blocks[lowered.entry.0];
        assert!(matches!(
            entry.instructions[0].op,
            luna_mir::MirOp::Call {
                id: luna_mir::CallId(0),
                result: luna_mir::PackId(0),
                tail: true,
                ..
            }
        ));
        assert_eq!(lowered.packs[0].tail, luna_mir::PackTail::Open);
        assert!(matches!(
            entry.terminator,
            Some(luna_mir::MirTerminator::TailCall {
                call: luna_mir::CallId(0),
            })
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn table_global_and_upvalue_ops_lower_with_conservative_effects() {
        let lowered = lower_proto_to_mir(raw_proto_with_parts(
            &[
                abx(5, 0, 0),            // GETGLOBAL R0 K0
                abx(7, 0, 1),            // SETGLOBAL K1 R0
                abc(4, 1, 0, 0),         // GETUPVAL R1 U0
                abc(8, 0, 1, 0),         // SETUPVAL U1 R0
                abc(6, 2, 1, 0x100 | 2), // GETTABLE R2 R1 K2
                abc(9, 2, 3, 0x100 | 4), // SETTABLE R2 R3 K4
                abc(10, 3, 1, 2),        // NEWTABLE R3
                abc(30, 0, 1, 0),        // RETURN
            ],
            Vec::new(),
            2,
            vec![
                Constant::String(luna_bytecode::raw::ByteString(b"name".to_vec())),
                Constant::String(luna_bytecode::raw::ByteString(b"out".to_vec())),
                Constant::Integer(2),
                Constant::Integer(3),
                Constant::Integer(4),
            ],
        ));
        let ops: Vec<_> = lowered.blocks[lowered.entry.0]
            .instructions
            .iter()
            .map(|inst| &inst.op)
            .collect();

        assert!(matches!(
            ops[0],
            luna_mir::MirOp::GetGlobal {
                dst: luna_mir::Slot(0),
                name_constant: 0,
                effect: luna_mir::EffectEdge {
                    input: None,
                    output: luna_mir::EffectId(0),
                },
            }
        ));
        assert!(matches!(
            ops[1],
            luna_mir::MirOp::SetGlobal {
                src: luna_mir::MirValue::Slot(luna_mir::Slot(0)),
                name_constant: 1,
                effect: luna_mir::EffectEdge {
                    input: Some(luna_mir::EffectId(0)),
                    output: luna_mir::EffectId(1),
                },
            }
        ));
        assert!(matches!(
            ops[2],
            luna_mir::MirOp::GetUpvalue {
                dst: luna_mir::Slot(1),
                upvalue: 0,
            }
        ));
        assert!(matches!(
            ops[3],
            luna_mir::MirOp::SetUpvalue {
                upvalue: 1,
                value: luna_mir::MirValue::Slot(luna_mir::Slot(0)),
            }
        ));
        assert!(matches!(
            ops[4],
            luna_mir::MirOp::GetTable {
                dst: luna_mir::Slot(2),
                table: luna_mir::MirValue::Slot(luna_mir::Slot(1)),
                key: luna_mir::MirValue::RkConstant(2),
                effect: luna_mir::EffectEdge {
                    input: Some(luna_mir::EffectId(1)),
                    output: luna_mir::EffectId(2),
                },
            }
        ));
        assert!(matches!(
            ops[5],
            luna_mir::MirOp::SetTable {
                table: luna_mir::MirValue::Slot(luna_mir::Slot(2)),
                key: luna_mir::MirValue::RkSlot(luna_mir::Slot(3)),
                value: luna_mir::MirValue::RkConstant(4),
                effect: luna_mir::EffectEdge {
                    input: Some(luna_mir::EffectId(2)),
                    output: luna_mir::EffectId(3),
                },
            }
        ));
        assert!(matches!(
            ops[6],
            luna_mir::MirOp::NewTable {
                dst: luna_mir::Slot(3),
                array_hint: 1,
                hash_hint: 2,
                effect: luna_mir::EffectEdge {
                    input: Some(luna_mir::EffectId(3)),
                    output: luna_mir::EffectId(4),
                },
            }
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn binary_unary_and_concat_lower_to_direct_mir() {
        let lowered = lower_proto_to_mir(raw_proto_with_parts(
            &[
                abc(12, 4, 1, 0x100 | 2), // ADD R4 R1 K2
                abc(18, 5, 4, 0),         // UNM R5 R4
                abc(21, 6, 4, 5),         // CONCAT R6 R4..R5
                abc(30, 0, 1, 0),         // RETURN
            ],
            Vec::new(),
            0,
            vec![Constant::Nil, Constant::Nil, Constant::Integer(2)],
        ));
        let ops: Vec<_> = lowered.blocks[lowered.entry.0]
            .instructions
            .iter()
            .map(|inst| &inst.op)
            .collect();

        assert!(matches!(
            ops[0],
            luna_mir::MirOp::Binary {
                op: luna_mir::BinaryOp::Add,
                dst: luna_mir::Slot(4),
                left: luna_mir::MirValue::RkSlot(luna_mir::Slot(1)),
                right: luna_mir::MirValue::RkConstant(2),
                effect: Some(_),
            }
        ));
        assert!(matches!(
            ops[1],
            luna_mir::MirOp::Unary {
                op: luna_mir::UnaryOp::Negate,
                dst: luna_mir::Slot(5),
                value: luna_mir::MirValue::Slot(luna_mir::Slot(4)),
                effect: Some(_),
            }
        ));
        assert!(matches!(
            ops[2],
            luna_mir::MirOp::Concat {
                dst: luna_mir::Slot(6),
                values,
                effect: luna_mir::EffectEdge {
                    input: Some(_),
                    output: _,
                },
            } if values.as_slice() == [
                luna_mir::MirValue::Slot(luna_mir::Slot(4)),
                luna_mir::MirValue::Slot(luna_mir::Slot(5)),
            ]
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn setlist_fixed_values_lowers_to_pack_use() {
        let lowered = lower_proto_to_mir(raw_proto(&[
            abc(34, 0, 2, 3), // SETLIST R0 values R1,R2 block 3
            abc(30, 0, 1, 0), // RETURN
        ]));

        let op = &lowered.blocks[lowered.entry.0].instructions[0].op;
        assert!(matches!(
            op,
            luna_mir::MirOp::SetList {
                table: luna_mir::Slot(0),
                values: luna_mir::PackUse::RegisterRange {
                    base: luna_mir::Slot(1),
                    values: luna_mir::PackArity::Fixed(2),
                },
                block: 3,
                effect: luna_mir::EffectEdge {
                    input: None,
                    output: luna_mir::EffectId(0),
                },
            }
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn vararg_open_lowers_to_vararg_pack() {
        let lowered = lower_proto_to_mir(raw_proto(&[
            abc(37, 0, 0, 0), // VARARG R0 open
            abc(30, 0, 1, 0), // RETURN
        ]));

        let op = &lowered.blocks[lowered.entry.0].instructions[0].op;
        assert!(matches!(
            op,
            luna_mir::MirOp::Vararg {
                dst: luna_mir::Slot(0),
                values: luna_mir::PackId(0),
            }
        ));
        assert_eq!(
            lowered.packs[0].producer,
            luna_mir::PackProducer::Vararg(luna_base::ids::InstId(0))
        );
        assert_eq!(lowered.packs[0].tail, luna_mir::PackTail::Open);
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn open_vararg_call_keeps_fixed_argument_prefix() {
        let lowered = lower_proto_to_mir(raw_proto(&[
            abc(0, 4, 0, 0),  // MOVE R4 R0
            abc(37, 5, 0, 0), // VARARG R5 open
            abc(28, 3, 0, 1), // CALL R3 open args, no returns
        ]));
        let entry = &lowered.blocks[lowered.entry.0];

        assert!(matches!(
            entry.instructions[2].op,
            luna_mir::MirOp::Call {
                args: luna_mir::PackUse::PrefixPack {
                    ref prefix,
                    pack: luna_mir::PackId(0),
                },
                ..
            } if prefix == &vec![luna_mir::MirValue::Slot(luna_mir::Slot(4))]
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn close_lowers_to_closeupvalues_effect() {
        let lowered = lower_proto_to_mir(raw_proto(&[
            abc(35, 2, 0, 0), // CLOSE R2
            abc(30, 0, 1, 0), // RETURN
        ]));

        let op = &lowered.blocks[lowered.entry.0].instructions[0].op;
        assert!(matches!(
            op,
            luna_mir::MirOp::CloseUpvalues {
                from: luna_mir::Slot(2),
                effect: luna_mir::EffectEdge {
                    input: None,
                    output: luna_mir::EffectId(0),
                },
            }
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn closure_lowers_to_typed_capture_bindings() {
        let chunk = chunk_for_closure(
            &[
                abx(36, 0, 0),   // CLOSURE R0 P0
                abc(0, 0, 1, 0), // capture parent R1
                abc(0, 0, 2, 0), // capture parent R2
                abc(30, 0, 1, 0),
            ],
            2,
        );

        let lowered = lower_chunk_main_to_mir(chunk);
        let op = &lowered.blocks[lowered.entry.0].instructions[0].op;
        assert!(matches!(
            op,
            luna_mir::MirOp::Closure {
                dst: luna_mir::Slot(0),
                proto: ProtoId(1),
                captures,
                effect: luna_mir::EffectEdge {
                    input: None,
                    output: luna_mir::EffectId(0),
                },
            } if captures.as_slice() == [
                luna_mir::CaptureBinding {
                    upvalue: 0,
                    source: luna_mir::CaptureSource::ParentSlot(luna_mir::Slot(1)),
                },
                luna_mir::CaptureBinding {
                    upvalue: 1,
                    source: luna_mir::CaptureSource::ParentSlot(luna_mir::Slot(2)),
                },
            ]
        ));
        assert_eq!(lowered.blocks[lowered.entry.0].instructions.len(), 1);
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    fn branch_edges_on_slot(
        function: &luna_mir::MirFunction,
        slot: luna_mir::Slot,
    ) -> (luna_mir::BlockId, luna_mir::BlockId, luna_mir::BlockId) {
        function
            .blocks
            .iter()
            .find_map(|block| match &block.terminator {
                Some(luna_mir::MirTerminator::Branch {
                    condition: luna_mir::MirValue::Slot(condition_slot),
                    then_edge,
                    else_edge,
                }) if *condition_slot == slot => {
                    Some((block.id, then_edge.target, else_edge.target))
                }
                _ => None,
            })
            .expect("MIR should contain a branch on the requested slot")
    }

    fn goto_target(
        function: &luna_mir::MirFunction,
        block: luna_mir::BlockId,
    ) -> luna_mir::BlockId {
        match &function.blocks[block.0].terminator {
            Some(luna_mir::MirTerminator::Goto(edge)) => edge.target,
            other => panic!("expected block {} to end in goto, got {other:?}", block.0),
        }
    }
}
