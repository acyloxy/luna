use luna_base::artifact::PassOutcome;
use luna_base::diagnostic::{Diagnostic, DiagnosticKind};
use luna_base::ids::{InstId, Pc, PcSpan, ProtoId};
use luna_base::origin::Origin;
use luna_bytecode::decoded::{DecodedInst, DecodedProto, OpcodeId, Operand, OperandValue};
use luna_bytecode::raw::{Constant, DialectId, RawInstruction, RawProto};
use luna_bytecode::validated::{ProtoValidation, ValidatedChunk};
use luna_dialect_api::traits::InstructionSet;
use luna_mir::PackArity;
use std::collections::{BTreeMap, VecDeque};

const BCBIAS_J: i32 = 0x8000;
const OPCODE_NAMES: [&str; 97] = [
    "ISLT", "ISGE", "ISLE", "ISGT", "ISEQV", "ISNEV", "ISEQS", "ISNES", "ISEQN", "ISNEN", "ISEQP",
    "ISNEP", "ISTC", "ISFC", "IST", "ISF", "ISTYPE", "ISNUM", "MOV", "NOT", "UNM", "LEN", "ADDVN",
    "SUBVN", "MULVN", "DIVVN", "MODVN", "ADDNV", "SUBNV", "MULNV", "DIVNV", "MODNV", "ADDVV",
    "SUBVV", "MULVV", "DIVVV", "MODVV", "POW", "CAT", "KSTR", "KCDATA", "KSHORT", "KNUM", "KPRI",
    "KNIL", "UGET", "USETV", "USETS", "USETN", "USETP", "UCLO", "FNEW", "TNEW", "TDUP", "GGET",
    "GSET", "TGETV", "TGETS", "TGETB", "TGETR", "TSETV", "TSETS", "TSETB", "TSETM", "TSETR",
    "CALLM", "CALL", "CALLMT", "CALLT", "ITERC", "ITERN", "VARG", "ISNEXT", "RETM", "RET", "RET0",
    "RET1", "FORI", "JFORI", "FORL", "IFORL", "JFORL", "ITERL", "IITERL", "JITERL", "LOOP",
    "ILOOP", "JLOOP", "JMP", "FUNCF", "IFUNCF", "JFUNCF", "FUNCV", "IFUNCV", "JFUNCV", "FUNCC",
    "FUNCCW",
];

#[derive(Clone, Copy, Debug, Default)]
pub struct LuaJit21InstructionSet;

impl LuaJit21InstructionSet {
    pub const fn new() -> Self {
        Self
    }
}

impl InstructionSet for LuaJit21InstructionSet {
    fn descriptor(&self) -> luna_bytecode::raw::DialectDescriptor {
        DialectId::LuaJit21 {
            big_endian: false,
            ffi: false,
            fr2: false,
        }
        .into()
    }

    fn decode_proto(
        &self,
        proto_id: ProtoId,
        proto: &RawProto,
    ) -> Result<DecodedProto, Diagnostic> {
        let mut instructions = Vec::with_capacity(proto.raw_code.len());
        for (index, raw) in proto.raw_code.iter().enumerate() {
            let pc = Pc(index as u32);
            let op = opcode(raw.word);
            let name = OPCODE_NAMES.get(usize::from(op)).copied().ok_or_else(|| {
                Diagnostic::new(
                    DiagnosticKind::InvalidOpcode,
                    origin(proto_id, pc, raw),
                    format!("invalid LuaJIT 2.1 opcode {op}"),
                )
            })?;
            instructions.push(DecodedInst {
                pc,
                raw: raw.word,
                opcode: OpcodeId {
                    dialect: DialectId::LuaJit21 {
                        big_endian: false,
                        ffi: false,
                        fr2: false,
                    },
                    code: u16::from(op),
                    name,
                },
                operands: decode_operands(raw.word, pc),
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
        luajit21_proto_validation(proto_id, proto, decoded)
    }

    fn lower_proto(
        &self,
        chunk: &ValidatedChunk,
        proto_id: ProtoId,
        decoded: &DecodedProto,
    ) -> PassOutcome<luna_mir::MirFunction> {
        lower_luajit21_proto_to_mir(chunk, proto_id, decoded)
    }
}

fn luajit21_proto_validation(
    proto_id: ProtoId,
    proto: &RawProto,
    decoded: &DecodedProto,
) -> Result<ProtoValidation, Diagnostic> {
    let mut jump_targets = Vec::new();
    let mut constant_refs = Vec::new();
    let mut upvalue_refs = Vec::new();
    let mut child_refs = Vec::new();

    for (index, inst) in decoded.instructions.iter().enumerate() {
        match opcode(inst.raw) {
            0..=17 | 72 => {
                if let Some(next) = decoded.instructions.get(index + 1)
                    && opcode(next.raw) == 88
                {
                    jump_targets.push(checked_jump_target(index + 1, j(next.raw)));
                }
                jump_targets.push(Pc(index as u32 + 2));
            }
            39 | 40 | 54 | 55 | 63 => constant_refs.push(d(inst.raw)),
            42 => constant_refs.push(luajit_number_constant_index(proto, d(inst.raw))),
            47 | 48 => {
                constant_refs.push(d(inst.raw));
                upvalue_refs.push(a(inst.raw) as u16);
            }
            45 => upvalue_refs.push(d(inst.raw) as u16),
            46 | 49 => upvalue_refs.push(a(inst.raw) as u16),
            50 => jump_targets.push(checked_jump_target(index, j(inst.raw))),
            77..=88 => jump_targets.push(checked_jump_target(index, j(inst.raw))),
            51 => {
                let child_constant = d(inst.raw) as usize;
                let child = match proto.constants.get(child_constant) {
                    Some(Constant::ChildProto(child)) => *child,
                    Some(_) => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::InvalidConstant,
                            inst.origin.clone(),
                            format!(
                                "LuaJIT 2.1 FNEW constant {child_constant} is not a child prototype"
                            ),
                        ));
                    }
                    None => {
                        return Err(Diagnostic::new(
                            DiagnosticKind::InvalidConstant,
                            inst.origin.clone(),
                            format!(
                                "LuaJIT 2.1 FNEW child constant {child_constant} is out of range"
                            ),
                        ));
                    }
                };
                constant_refs.push(d(inst.raw));
                child_refs.push(child);
            }
            _ => {}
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

fn lower_luajit21_proto_to_mir(
    chunk: &ValidatedChunk,
    proto_id: ProtoId,
    decoded: &DecodedProto,
) -> PassOutcome<luna_mir::MirFunction> {
    let Some(proto) = chunk.proto(proto_id) else {
        return PassOutcome::failed(Diagnostic::new(
            DiagnosticKind::InvalidCount,
            Origin::unknown(),
            "validated chunk does not contain requested LuaJIT 2.1 prototype",
        ));
    };

    let mut lowerer = LuaJitMirLowerer::new();
    let lowered_blocks = lowerer.lower_blocks(proto_id, proto, decoded);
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
            format!("LuaJIT 2.1 MIR verifier failed: {error}"),
        )),
    }
}

enum LoweredLuaJitMir {
    Instruction(luna_mir::MirOp),
    InstructionAndTerminator(luna_mir::MirOp, luna_mir::MirTerminator),
    Terminator(luna_mir::MirTerminator),
}

struct LuaJitMirLowerer {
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
struct LuaJitBlockSource<'a> {
    proto_id: ProtoId,
    proto: &'a RawProto,
    decoded: &'a DecodedProto,
}

struct LoweredLuaJitBlocks {
    blocks: Vec<luna_mir::MirBlock>,
    normal_exit: luna_mir::BlockId,
    unknown_exit: Option<luna_mir::BlockId>,
}

struct LuaJitCfgBuilder<'a, 'b> {
    lowerer: &'b mut LuaJitMirLowerer,
    source: LuaJitBlockSource<'a>,
    pc_to_block: BTreeMap<usize, luna_mir::BlockId>,
    pending: VecDeque<usize>,
    blocks: Vec<Option<luna_mir::MirBlock>>,
}

impl LuaJitMirLowerer {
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
        proto_id: ProtoId,
        proto: &RawProto,
        decoded: &DecodedProto,
    ) -> LoweredLuaJitBlocks {
        LuaJitCfgBuilder::new(
            self,
            LuaJitBlockSource {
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

impl LuaJitCfgBuilder<'_, '_> {
    fn new<'a, 'b>(
        lowerer: &'b mut LuaJitMirLowerer,
        source: LuaJitBlockSource<'a>,
    ) -> LuaJitCfgBuilder<'a, 'b> {
        LuaJitCfgBuilder {
            lowerer,
            source,
            pc_to_block: BTreeMap::new(),
            pending: VecDeque::new(),
            blocks: Vec::new(),
        }
    }

    fn lower(mut self) -> LoweredLuaJitBlocks {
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

        let normal_exit = self.push_synthetic_block();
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
            let id = self.push_synthetic_block();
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

        LoweredLuaJitBlocks {
            blocks: self
                .blocks
                .into_iter()
                .map(|block| block.expect("all allocated LuaJIT MIR blocks are lowered"))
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
                0..=17 => {
                    if instructions
                        .get(index + 1)
                        .is_some_and(|next| opcode(next.raw) == 88)
                    {
                        let jump = &instructions[index + 1];
                        self.preallocate_block_for_pc(
                            checked_jump_target(index + 1, j(jump.raw)).0 as usize,
                        );
                        self.preallocate_block_for_pc(index + 2);
                    }
                }
                50 | 72 | 77..=88 => {
                    self.preallocate_block_for_pc(
                        checked_jump_target(index, j(inst.raw)).0 as usize,
                    );
                    self.preallocate_block_for_pc(index + 1);
                }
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
            if matches!(opcode(inst.raw), 85..=87) {
                index += 1;
                continue;
            }

            if is_luajit_test_opcode(opcode(inst.raw))
                && self
                    .source
                    .decoded
                    .instructions
                    .get(index + 1)
                    .is_some_and(|next| opcode(next.raw) == 88)
            {
                let branch = self.lower_test_branch(index);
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

            if opcode(inst.raw) == 50 {
                self.lowerer.clear_open_top();
                let effect = self.lowerer.effect_edge();
                self.lowerer.push_inst(
                    &mut instructions,
                    inst.origin.clone(),
                    luna_mir::MirOp::CloseUpvalues {
                        from: luna_mir::Slot(a(inst.raw) as u16),
                        effect,
                    },
                );
                let target =
                    self.real_block_for_pc(checked_jump_target(index, j(inst.raw)).0 as usize);
                terminator = Some(luna_mir::MirTerminator::Goto(luna_mir::MirEdge {
                    target,
                    assignments: Vec::new(),
                    origin: inst.origin.clone(),
                }));
                break;
            }

            if opcode(inst.raw) == 88 {
                let target =
                    self.real_block_for_pc(checked_jump_target(index, j(inst.raw)).0 as usize);
                terminator = Some(luna_mir::MirTerminator::Goto(luna_mir::MirEdge {
                    target,
                    assignments: Vec::new(),
                    origin: inst.origin.clone(),
                }));
                break;
            }

            if opcode(inst.raw) == 72 {
                let target = self.real_block_for_pc(index + 1);
                terminator = Some(luna_mir::MirTerminator::Goto(luna_mir::MirEdge {
                    target,
                    assignments: Vec::new(),
                    origin: inst.origin.clone(),
                }));
                break;
            }

            if opcode(inst.raw) == 70
                && self
                    .source
                    .decoded
                    .instructions
                    .get(index + 1)
                    .is_some_and(|next| matches!(opcode(next.raw), 82..=84))
            {
                let base = luna_mir::Slot(a(inst.raw).saturating_sub(3) as u16);
                let vars = b(inst.raw).saturating_sub(1) as u16;
                self.lowerer.push_inst(
                    &mut instructions,
                    inst.origin.clone(),
                    luna_mir::MirOp::GenericForStep { base, vars },
                );
                let jump = &self.source.decoded.instructions[index + 1];
                let body =
                    self.real_block_for_pc(checked_jump_target(index + 1, j(jump.raw)).0 as usize);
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

            if matches!(opcode(inst.raw), 77 | 78) {
                self.lowerer.push_inst(
                    &mut instructions,
                    inst.origin.clone(),
                    luna_mir::MirOp::NumericForPrepare {
                        base: luna_mir::Slot(a(inst.raw) as u16),
                    },
                );
                let target = self.real_block_for_pc(index + 1);
                terminator = Some(luna_mir::MirTerminator::Goto(luna_mir::MirEdge {
                    target,
                    assignments: Vec::new(),
                    origin: inst.origin.clone(),
                }));
                break;
            }

            if matches!(opcode(inst.raw), 79..=81) {
                let base = luna_mir::Slot(a(inst.raw) as u16);
                self.lowerer.push_inst(
                    &mut instructions,
                    inst.origin.clone(),
                    luna_mir::MirOp::NumericForStep { base },
                );
                let body =
                    self.real_block_for_pc(checked_jump_target(index, j(inst.raw)).0 as usize);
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

            match self.lowerer.lower_inst(self.source.proto, inst) {
                LoweredLuaJitMir::Instruction(op) => {
                    self.lowerer
                        .push_inst(&mut instructions, inst.origin.clone(), op)
                }
                LoweredLuaJitMir::InstructionAndTerminator(op, term) => {
                    self.lowerer
                        .push_inst(&mut instructions, inst.origin.clone(), op);
                    terminator = Some(term);
                }
                LoweredLuaJitMir::Terminator(term) => terminator = Some(term),
            }
            index += 1;
        }

        let terminator = terminator.unwrap_or_else(|| self.lowerer.unknown_control());
        self.lowerer.make_block(
            block_id,
            instructions,
            terminator,
            self.source.proto_id,
            self.source.proto,
            Some(Pc(start as u32)),
        )
    }

    fn lower_test_branch(&mut self, test_index: usize) -> luna_mir::MirTerminator {
        self.lowerer.clear_open_top();
        let test = &self.source.decoded.instructions[test_index];
        let jump = &self.source.decoded.instructions[test_index + 1];
        let fallthrough_pc = test_index + 2;
        let jump_pc = checked_jump_target(test_index + 1, j(jump.raw)).0 as usize;

        match opcode(test.raw) {
            0..=11 => {
                let condition = luajit_compare_condition(self.source.proto, test);
                self.branch_to(condition, jump_pc, fallthrough_pc, test, jump)
            }
            12 | 13 => self.lower_copy_test_branch(test, jump, fallthrough_pc, jump_pc),
            14 => self.branch_to(
                luna_mir::MirValue::Slot(luna_mir::Slot(d(test.raw) as u16)),
                jump_pc,
                fallthrough_pc,
                test,
                jump,
            ),
            15 => self.branch_to(
                luna_mir::MirValue::Slot(luna_mir::Slot(d(test.raw) as u16)),
                fallthrough_pc,
                jump_pc,
                test,
                jump,
            ),
            _ => unreachable!("LuaJIT test branch lowering only receives test opcodes"),
        }
    }

    fn lower_copy_test_branch(
        &mut self,
        test: &DecodedInst,
        jump: &DecodedInst,
        fallthrough_pc: usize,
        jump_pc: usize,
    ) -> luna_mir::MirTerminator {
        let copy_target = self.real_block_for_pc(jump_pc);
        let other_target = self.real_block_for_pc(fallthrough_pc);
        let copy_block = self.push_copy_block(test, copy_target);
        let (then_target, else_target) = if opcode(test.raw) == 12 {
            (copy_block, other_target)
        } else {
            (other_target, copy_block)
        };

        luna_mir::MirTerminator::Branch {
            condition: luna_mir::MirValue::Slot(luna_mir::Slot(d(test.raw) as u16)),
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
        }
    }

    fn branch_to(
        &mut self,
        condition: luna_mir::MirValue,
        then_pc: usize,
        else_pc: usize,
        test: &DecodedInst,
        jump: &DecodedInst,
    ) -> luna_mir::MirTerminator {
        luna_mir::MirTerminator::Branch {
            condition,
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

    fn push_copy_block(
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
                value: luna_mir::MirValue::Slot(luna_mir::Slot(d(test.raw) as u16)),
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
        let id = self.push_synthetic_block();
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
        let id = self.push_synthetic_block();
        self.pc_to_block.insert(pc, id);
        id
    }

    fn push_synthetic_block(&mut self) -> luna_mir::BlockId {
        let id = luna_mir::BlockId(self.blocks.len());
        self.blocks.push(None);
        id
    }
}

impl LuaJitMirLowerer {
    fn lower_inst(&mut self, proto: &RawProto, inst: &DecodedInst) -> LoweredLuaJitMir {
        match opcode(inst.raw) {
            18 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::Assign {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    value: luna_mir::MirValue::Slot(luna_mir::Slot(d(inst.raw) as u16)),
                })
            }
            19..=21 => self.lower_unary(inst),
            22..=37 => self.lower_binary(proto, inst),
            38 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::Concat {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    values: (b(inst.raw)..=c(inst.raw))
                        .map(|slot| luna_mir::MirValue::Slot(luna_mir::Slot(slot as u16)))
                        .collect(),
                    effect: self.effect_edge(),
                })
            }
            39 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::Assign {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    value: luna_mir::MirValue::Constant(d(inst.raw)),
                })
            }
            40 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::Assign {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    value: luna_mir::MirValue::Constant(d(inst.raw)),
                })
            }
            41 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::Assign {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    value: luna_mir::MirValue::Integer(d(inst.raw) as i16 as i32),
                })
            }
            42 => {
                self.clear_open_top();
                let constant = luajit_number_constant_index(proto, d(inst.raw));
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::Assign {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    value: luajit_number_mir_value(proto, constant),
                })
            }
            43 => self.lower_kpri(inst),
            44 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::LoadRangeNil {
                    first: luna_mir::Slot(a(inst.raw) as u16),
                    last: luna_mir::Slot(d(inst.raw) as u16),
                })
            }
            45 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::GetUpvalue {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    upvalue: d(inst.raw) as u16,
                })
            }
            46 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::SetUpvalue {
                    upvalue: a(inst.raw) as u16,
                    value: luna_mir::MirValue::Slot(luna_mir::Slot(d(inst.raw) as u16)),
                })
            }
            47 | 48 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::SetUpvalue {
                    upvalue: a(inst.raw) as u16,
                    value: luna_mir::MirValue::Constant(d(inst.raw)),
                })
            }
            49 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::SetUpvalue {
                    upvalue: a(inst.raw) as u16,
                    value: luajit_kpri_value(d(inst.raw))
                        .unwrap_or_else(|| luna_mir::MirValue::Constant(d(inst.raw))),
                })
            }
            51 => self.lower_closure(proto, inst),
            52 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::NewTable {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    array_hint: 0,
                    hash_hint: d(inst.raw) as u16,
                    effect: self.effect_edge(),
                })
            }
            54 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::GetGlobal {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    name_constant: d(inst.raw),
                    effect: self.effect_edge(),
                })
            }
            55 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::SetGlobal {
                    src: luna_mir::MirValue::Slot(luna_mir::Slot(a(inst.raw) as u16)),
                    name_constant: d(inst.raw),
                    effect: self.effect_edge(),
                })
            }
            56..=59 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::GetTable {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    table: luna_mir::MirValue::Slot(luna_mir::Slot(b(inst.raw) as u16)),
                    key: luajit_table_key_value(opcode(inst.raw), c(inst.raw)),
                    effect: self.effect_edge(),
                })
            }
            60..=62 | 64 => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::SetTable {
                    table: luna_mir::MirValue::Slot(luna_mir::Slot(b(inst.raw) as u16)),
                    key: luajit_table_key_value(opcode(inst.raw), c(inst.raw)),
                    value: luna_mir::MirValue::Slot(luna_mir::Slot(a(inst.raw) as u16)),
                    effect: self.effect_edge(),
                })
            }
            65 | 66 => self.lower_call(inst, false),
            67 | 68 => self.lower_call(inst, true),
            71 => self.lower_vararg(inst),
            73..=76 => LoweredLuaJitMir::Terminator(luna_mir::MirTerminator::Return {
                values: self.return_pack_use(
                    a(inst.raw) as u16,
                    return_arity(opcode(inst.raw), d(inst.raw)),
                ),
            }),
            0..=17 | 50 | 72 | 77..=96 => {
                self.clear_open_top();
                LoweredLuaJitMir::Terminator(self.unknown_control())
            }
            _ => {
                self.clear_open_top();
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::Unsupported {
                    opcode: inst.opcode.name.to_string(),
                    reason: "LuaJIT 2.1 opcode is not directly lowered to canonical MIR yet"
                        .to_string(),
                })
            }
        }
    }

    fn lower_kpri(&mut self, inst: &DecodedInst) -> LoweredLuaJitMir {
        self.clear_open_top();
        let value = match d(inst.raw) {
            0 => luna_mir::MirValue::Primitive(luna_mir::Primitive::Nil),
            1 => luna_mir::MirValue::Primitive(luna_mir::Primitive::Bool(false)),
            2 => luna_mir::MirValue::Primitive(luna_mir::Primitive::Bool(true)),
            primitive => {
                return LoweredLuaJitMir::Instruction(luna_mir::MirOp::Unsupported {
                    opcode: inst.opcode.name.to_string(),
                    reason: format!("LuaJIT 2.1 KPRI primitive {primitive} is unsupported"),
                });
            }
        };
        LoweredLuaJitMir::Instruction(luna_mir::MirOp::Assign {
            dst: luna_mir::Slot(a(inst.raw) as u16),
            value,
        })
    }

    fn lower_unary(&mut self, inst: &DecodedInst) -> LoweredLuaJitMir {
        self.clear_open_top();
        let Some(op) = luajit_mir_unary_op(opcode(inst.raw)) else {
            return LoweredLuaJitMir::Instruction(luna_mir::MirOp::Unsupported {
                opcode: inst.opcode.name.to_string(),
                reason: "LuaJIT 2.1 unary opcode has no MIR mapping".to_string(),
            });
        };
        LoweredLuaJitMir::Instruction(luna_mir::MirOp::Unary {
            op,
            dst: luna_mir::Slot(a(inst.raw) as u16),
            value: luna_mir::MirValue::Slot(luna_mir::Slot(d(inst.raw) as u16)),
            effect: Some(self.effect_edge()),
        })
    }

    fn lower_binary(&mut self, proto: &RawProto, inst: &DecodedInst) -> LoweredLuaJitMir {
        self.clear_open_top();
        let Some(op) = luajit_mir_binary_op(opcode(inst.raw)) else {
            return LoweredLuaJitMir::Instruction(luna_mir::MirOp::Unsupported {
                opcode: inst.opcode.name.to_string(),
                reason: "LuaJIT 2.1 binary opcode has no MIR mapping".to_string(),
            });
        };
        LoweredLuaJitMir::Instruction(luna_mir::MirOp::Binary {
            op,
            dst: luna_mir::Slot(a(inst.raw) as u16),
            left: luajit_binary_left_mir(proto, opcode(inst.raw), b(inst.raw)),
            right: luajit_binary_right_mir(proto, opcode(inst.raw), c(inst.raw)),
            effect: Some(self.effect_edge()),
        })
    }

    fn lower_closure(&mut self, proto: &RawProto, inst: &DecodedInst) -> LoweredLuaJitMir {
        self.clear_open_top();
        match proto.constants.get(d(inst.raw) as usize) {
            Some(Constant::ChildProto(child)) => {
                LoweredLuaJitMir::Instruction(luna_mir::MirOp::Closure {
                    dst: luna_mir::Slot(a(inst.raw) as u16),
                    proto: *child,
                    captures: Vec::new(),
                    effect: self.effect_edge(),
                })
            }
            Some(_) | None => LoweredLuaJitMir::Instruction(luna_mir::MirOp::Unsupported {
                opcode: inst.opcode.name.to_string(),
                reason: "LuaJIT 2.1 FNEW child constant is invalid".to_string(),
            }),
        }
    }

    fn lower_call(&mut self, inst: &DecodedInst, tail: bool) -> LoweredLuaJitMir {
        let call = luna_mir::CallId(self.next_call);
        self.next_call += 1;

        let base = a(inst.raw) as u16;
        let args = luajit_call_args(base, call_arity(c(inst.raw)), self.last_open_call_pack);
        let returns = call_arity(b(inst.raw));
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
            LoweredLuaJitMir::InstructionAndTerminator(
                op,
                luna_mir::MirTerminator::TailCall { call },
            )
        } else {
            LoweredLuaJitMir::Instruction(op)
        }
    }

    fn lower_vararg(&mut self, inst: &DecodedInst) -> LoweredLuaJitMir {
        self.clear_open_top();
        let id = luna_mir::PackId(self.packs.len());
        let values = call_arity(b(inst.raw));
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
        LoweredLuaJitMir::Instruction(luna_mir::MirOp::Vararg {
            dst: luna_mir::Slot(a(inst.raw) as u16),
            values: id,
        })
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

fn luajit_call_args(
    base: u16,
    args: PackArity,
    open_top: Option<(luna_mir::Slot, luna_mir::PackId)>,
) -> luna_mir::PackUse {
    match args {
        PackArity::Fixed(count) => luna_mir::PackUse::RegisterRange {
            base: luna_mir::Slot(base + 2),
            values: luna_mir::PackArity::Fixed(count),
        },
        PackArity::Open => {
            let first_arg = luna_mir::Slot(base + 2);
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

fn is_luajit_test_opcode(opcode: u8) -> bool {
    matches!(opcode, 0..=15)
}

fn luajit_compare_condition(proto: &RawProto, inst: &DecodedInst) -> luna_mir::MirValue {
    luna_mir::MirValue::Compare {
        op: luajit_mir_compare_op(opcode(inst.raw)),
        left: Box::new(luna_mir::MirValue::Slot(luna_mir::Slot(a(inst.raw) as u16))),
        right: Box::new(luajit_compare_right_mir(
            proto,
            opcode(inst.raw),
            d(inst.raw),
        )),
    }
}

fn luajit_compare_right_mir(proto: &RawProto, op: u8, raw: u32) -> luna_mir::MirValue {
    match op {
        0..=5 => luna_mir::MirValue::Slot(luna_mir::Slot(raw as u16)),
        6 | 7 => luna_mir::MirValue::Constant(raw),
        8 | 9 => luajit_number_mir_value(proto, luajit_number_constant_index(proto, raw)),
        10 | 11 => luajit_kpri_value(raw).unwrap_or(luna_mir::MirValue::Constant(raw)),
        _ => unreachable!("LuaJIT compare value only receives compare opcodes"),
    }
}

fn luajit_mir_compare_op(opcode: u8) -> luna_mir::CompareOp {
    match opcode {
        0 => luna_mir::CompareOp::Lt,
        1 => luna_mir::CompareOp::Ge,
        2 => luna_mir::CompareOp::Le,
        3 => luna_mir::CompareOp::Gt,
        4 | 6 | 8 | 10 => luna_mir::CompareOp::Eq,
        5 | 7 | 9 | 11 => luna_mir::CompareOp::NotEq,
        _ => unreachable!("LuaJIT compare lowering only receives compare opcodes"),
    }
}

fn luajit_number_mir_value(proto: &RawProto, constant: u32) -> luna_mir::MirValue {
    match proto.constants.get(constant as usize) {
        Some(Constant::Number(bits)) => luna_mir::MirValue::FloatBits(bits.0),
        Some(Constant::Integer(value)) => i32::try_from(*value).map_or(
            luna_mir::MirValue::Constant(constant),
            luna_mir::MirValue::Integer,
        ),
        _ => luna_mir::MirValue::Constant(constant),
    }
}

fn luajit_binary_left_mir(proto: &RawProto, op: u8, raw: u32) -> luna_mir::MirValue {
    match op {
        27..=31 => luajit_number_mir_value(proto, luajit_number_constant_index(proto, raw)),
        _ => luna_mir::MirValue::Slot(luna_mir::Slot(raw as u16)),
    }
}

fn luajit_binary_right_mir(proto: &RawProto, op: u8, raw: u32) -> luna_mir::MirValue {
    match op {
        22..=26 => luajit_number_mir_value(proto, luajit_number_constant_index(proto, raw)),
        _ => luna_mir::MirValue::Slot(luna_mir::Slot(raw as u16)),
    }
}

fn luajit_table_key_value(op: u8, raw: u32) -> luna_mir::MirValue {
    match op {
        57 | 61 => luna_mir::MirValue::Constant(raw),
        58 | 62 => luna_mir::MirValue::Integer(raw as i32),
        _ => luna_mir::MirValue::Slot(luna_mir::Slot(raw as u16)),
    }
}

fn luajit_kpri_value(raw: u32) -> Option<luna_mir::MirValue> {
    match raw {
        0 => Some(luna_mir::MirValue::Primitive(luna_mir::Primitive::Nil)),
        1 => Some(luna_mir::MirValue::Primitive(luna_mir::Primitive::Bool(
            false,
        ))),
        2 => Some(luna_mir::MirValue::Primitive(luna_mir::Primitive::Bool(
            true,
        ))),
        _ => None,
    }
}

fn luajit_number_constant_index(proto: &RawProto, raw: u32) -> u32 {
    match proto.number_constant_start {
        Some(start) => u32::try_from(start).unwrap_or(u32::MAX).saturating_add(raw),
        None => raw,
    }
}

fn luajit_mir_binary_op(opcode: u8) -> Option<luna_mir::BinaryOp> {
    match opcode {
        22 | 27 | 32 => Some(luna_mir::BinaryOp::Add),
        23 | 28 | 33 => Some(luna_mir::BinaryOp::Sub),
        24 | 29 | 34 => Some(luna_mir::BinaryOp::Mul),
        25 | 30 | 35 => Some(luna_mir::BinaryOp::Div),
        26 | 31 | 36 => Some(luna_mir::BinaryOp::Mod),
        37 => Some(luna_mir::BinaryOp::Pow),
        _ => None,
    }
}

fn luajit_mir_unary_op(opcode: u8) -> Option<luna_mir::UnaryOp> {
    match opcode {
        19 => Some(luna_mir::UnaryOp::Not),
        20 => Some(luna_mir::UnaryOp::Negate),
        21 => Some(luna_mir::UnaryOp::Len),
        _ => None,
    }
}

fn decode_operands(word: u32, pc: Pc) -> Vec<Operand> {
    let op = opcode(word);
    let a_operand = Operand::new("A", OperandValue::Register(a(word) as u16));
    if op == 88 || (77..=87).contains(&op) || op == 50 || op == 72 {
        vec![
            a_operand,
            Operand::new(
                "target",
                OperandValue::Pc(checked_jump_target(pc.0 as usize, j(word))),
            ),
        ]
    } else if op == 41 {
        vec![
            a_operand,
            Operand::new("D", OperandValue::Signed(d(word) as i16 as i32)),
        ]
    } else if has_d_operand(op) {
        vec![a_operand, Operand::new("D", d_operand(op, d(word)))]
    } else {
        vec![
            a_operand,
            Operand::new("B", OperandValue::Unsigned(b(word))),
            Operand::new("C", OperandValue::Unsigned(c(word))),
        ]
    }
}

fn has_d_operand(op: u8) -> bool {
    matches!(
        op,
        0..=17
            | 39..=55
            | 63
            | 71..=76
            | 89..=96
    )
}

fn d_operand(op: u8, value: u32) -> OperandValue {
    match op {
        39 | 42 | 47 | 48 | 54 | 55 | 63 => OperandValue::Constant(value),
        45 | 46 => OperandValue::Upvalue(value as u16),
        51 => OperandValue::Proto(value),
        _ => OperandValue::Unsigned(value),
    }
}

fn call_arity(encoded: u32) -> PackArity {
    if encoded == 0 {
        PackArity::Open
    } else {
        PackArity::Fixed((encoded - 1) as u16)
    }
}

fn return_arity(op: u8, d_value: u32) -> PackArity {
    match op {
        75 => PackArity::Fixed(0),
        76 => PackArity::Fixed(1),
        _ if d_value == 0 => PackArity::Open,
        _ => PackArity::Fixed((d_value - 1) as u16),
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
    (word & 0xff) as u8
}

fn a(word: u32) -> u32 {
    (word >> 8) & 0xff
}

fn b(word: u32) -> u32 {
    (word >> 24) & 0xff
}

fn c(word: u32) -> u32 {
    (word >> 16) & 0xff
}

fn d(word: u32) -> u32 {
    (word >> 16) & 0xffff
}

fn j(word: u32) -> i32 {
    d(word) as i32 - BCBIAS_J
}

#[cfg(test)]
mod tests {
    use super::LuaJit21InstructionSet;
    use luna_base::ids::{ByteSpan, ProtoId};
    use luna_bytecode::raw::{
        ChunkMetadata, Constant, DebugInfo, DialectId, ProtoArena, RawChunk, RawInstruction,
        RawProto, RawUpvalue,
    };
    use luna_dialect_api::traits::InstructionSet;

    const BCBIAS_J: i32 = 0x8000;

    fn abc(op: u32, a: u32, b: u32, c: u32) -> u32 {
        op | (a << 8) | (c << 16) | (b << 24)
    }

    fn ad(op: u32, a: u32, d: u32) -> u32 {
        op | (a << 8) | (d << 16)
    }

    fn aj(op: u32, a: u32, j: i32) -> u32 {
        ad(op, a, (j + BCBIAS_J) as u32)
    }

    fn raw_proto(words: &[u32]) -> RawProto {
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
            constants: vec![Constant::Integer(7)],
            number_constant_start: None,
            upvalues: Vec::new(),
            children: Vec::new(),
            debug: DebugInfo::default(),
            origin: ByteSpan::new(0, words.len() * 4),
        }
    }

    fn lower_proto_to_mir(proto: RawProto) -> luna_mir::MirFunction {
        let mut protos = ProtoArena::new();
        let main = protos.push(proto);
        let chunk = RawChunk {
            descriptor: DialectId::LuaJit21 {
                big_endian: false,
                ffi: false,
                fr2: false,
            }
            .into(),
            main,
            protos,
            metadata: ChunkMetadata {
                format_name: "LuaJIT 2.1",
                stripped: false,
            },
        };
        lower_chunk_main_to_mir(chunk)
    }

    fn lower_chunk_main_to_mir(chunk: RawChunk) -> luna_mir::MirFunction {
        let main = chunk.main;
        let proto = chunk.protos.get(main).unwrap();
        let set = LuaJit21InstructionSet::new();
        let decoded =
            luna_dialect_api::traits::InstructionSet::decode_proto(&set, main, proto).unwrap();
        let validation =
            luna_dialect_api::traits::InstructionSet::validate_proto(&set, main, proto, &decoded)
                .unwrap();
        let validated = luna_bytecode::validated::validate_chunk(&chunk, &[validation]).unwrap();

        luna_dialect_api::traits::InstructionSet::lower_proto(&set, &validated, main, &decoded)
            .into_artifact()
            .expect("LuaJIT 2.1 MIR should be emitted")
    }

    #[test]
    fn decodes_all_luajit21_opcode_names() {
        let words: Vec<u32> = (0..97).map(|opcode| ad(opcode, 0, 0)).collect();
        let proto = raw_proto(&words);

        let decoded = LuaJit21InstructionSet::new()
            .decode_proto(ProtoId(0), &proto)
            .unwrap();

        let names: Vec<&str> = decoded
            .instructions
            .iter()
            .map(|inst| inst.opcode.name)
            .collect();
        assert_eq!(names[0], "ISLT");
        assert_eq!(names[39], "KSTR");
        assert_eq!(names[65], "CALLM");
        assert_eq!(names[88], "JMP");
        assert_eq!(names[96], "FUNCCW");
        assert_eq!(names.len(), 97);
    }

    #[test]
    fn rejects_invalid_luajit21_opcode() {
        let proto = raw_proto(&[ad(250, 0, 0)]);

        let err = LuaJit21InstructionSet::new()
            .decode_proto(ProtoId(0), &proto)
            .unwrap_err();

        assert_eq!(
            err.code,
            luna_base::diagnostic::DiagnosticKind::InvalidOpcode
        );
    }

    #[test]
    fn decodes_ad_abc_and_jump_operands() {
        let proto = raw_proto(&[
            ad(41, 2, 0xfffe), // KSHORT A=2 D=-2
            abc(66, 1, 3, 2),  // CALL A=1 B=3 C=2
            aj(88, 0, 2),      // JMP from pc2 to pc5
        ]);

        let decoded = LuaJit21InstructionSet::new()
            .decode_proto(ProtoId(0), &proto)
            .unwrap();

        assert_eq!(decoded.instructions[0].operands[0].to_string(), "A=R2");
        assert_eq!(decoded.instructions[0].operands[1].to_string(), "D=-2");
        assert_eq!(decoded.instructions[1].operands[1].to_string(), "B=3");
        assert_eq!(decoded.instructions[1].operands[2].to_string(), "C=2");
        assert_eq!(
            decoded.instructions[2].operands[1].to_string(),
            "target=pc5"
        );
    }

    #[test]
    fn opcode_kind_helpers_do_not_default_unknown_ops_to_legal_meanings() {
        let source = include_str!("instruction.rs");
        let binary_default = ["_ => ", "BinaryKind", "::", "Add"].concat();
        let unary_default = ["_ => ", "UnaryKind", "::", "Not"].concat();
        let compare_default = ["_ => ", "CompareKind", "::", "Eq"].concat();

        assert!(!source.contains(&binary_default));
        assert!(!source.contains(&unary_default));
        assert!(!source.contains(&compare_default));
    }

    #[test]
    fn kpri_nil_false_true_are_distinct_primitives() {
        let lowered = lower_proto_to_mir(raw_proto(&[
            ad(43, 0, 0), // KPRI R0 nil
            ad(43, 1, 1), // KPRI R1 false
            ad(43, 2, 2), // KPRI R2 true
        ]));
        let ops: Vec<_> = lowered.blocks[lowered.entry.0]
            .instructions
            .iter()
            .map(|inst| &inst.op)
            .collect();

        assert!(matches!(
            ops[0],
            luna_mir::MirOp::Assign {
                dst: luna_mir::Slot(0),
                value: luna_mir::MirValue::Primitive(luna_mir::Primitive::Nil),
            }
        ));
        assert!(matches!(
            ops[1],
            luna_mir::MirOp::Assign {
                dst: luna_mir::Slot(1),
                value: luna_mir::MirValue::Primitive(luna_mir::Primitive::Bool(false)),
            }
        ));
        assert!(matches!(
            ops[2],
            luna_mir::MirOp::Assign {
                dst: luna_mir::Slot(2),
                value: luna_mir::MirValue::Primitive(luna_mir::Primitive::Bool(true)),
            }
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn cat_lowers_to_concat_not_binary_add() {
        let lowered = lower_proto_to_mir(raw_proto(&[abc(38, 4, 2, 3)])); // CAT R4 R2..R3
        let op = &lowered.blocks[lowered.entry.0].instructions[0].op;

        assert!(matches!(
            op,
            luna_mir::MirOp::Concat {
                dst: luna_mir::Slot(4),
                values,
                effect: luna_mir::EffectEdge {
                    input: None,
                    output: luna_mir::EffectId(0),
                },
            } if values.as_slice() == [
                luna_mir::MirValue::Slot(luna_mir::Slot(2)),
                luna_mir::MirValue::Slot(luna_mir::Slot(3)),
            ]
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn unknown_luajit_control_lowers_to_unknown_control() {
        let lowered = lower_proto_to_mir(raw_proto(&[ad(89, 0, 0)])); // FUNCF
        let entry = &lowered.blocks[lowered.entry.0];

        assert!(entry.instructions.is_empty());
        assert!(matches!(
            entry.terminator,
            Some(luna_mir::MirTerminator::UnknownControl {
                ref successors,
                may_exit: true,
            }) if successors.is_empty()
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn callm_and_retm_preserve_pack_producer_identity() {
        let lowered = lower_proto_to_mir(raw_proto(&[
            abc(65, 0, 0, 2), // CALLM R0 one fixed arg, open returns
            ad(73, 0, 0),     // RETM R0 open
        ]));
        let entry = &lowered.blocks[lowered.entry.0];

        assert!(matches!(
            entry.instructions[0].op,
            luna_mir::MirOp::Call {
                id: luna_mir::CallId(0),
                result: luna_mir::PackId(0),
                tail: false,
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
    fn call_fixed_args_skip_luajit_auxiliary_slot() {
        let lowered = lower_proto_to_mir(raw_proto(&[
            abc(66, 2, 4, 2), // CALL R2 with one fixed arg in R4
            ad(76, 2, 2),
        ]));
        let entry = &lowered.blocks[lowered.entry.0];

        assert!(matches!(
            &entry.instructions[0].op,
            luna_mir::MirOp::Call {
                callee: luna_mir::MirValue::Slot(luna_mir::Slot(2)),
                args: luna_mir::PackUse::RegisterRange {
                    base: luna_mir::Slot(4),
                    values: luna_mir::PackArity::Fixed(1),
                },
                ..
            }
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn knum_lowers_to_bit_exact_float_value() {
        let mut proto = raw_proto(&[ad(42, 3, 0)]); // KNUM R3 KN0
        proto.constants = vec![Constant::Number(luna_bytecode::raw::FloatBits(
            0x4008_0000_0000_0000,
        ))];
        proto.number_constant_start = Some(0);

        let lowered = lower_proto_to_mir(proto);
        let op = &lowered.blocks[lowered.entry.0].instructions[0].op;

        assert!(matches!(
            op,
            luna_mir::MirOp::Assign {
                dst: luna_mir::Slot(3),
                value: luna_mir::MirValue::FloatBits(0x4008_0000_0000_0000),
            }
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn global_upvalue_and_table_ops_lower_with_effect_chain() {
        let mut proto = raw_proto(&[
            ad(45, 0, 1),     // UGET R0 U1
            ad(46, 1, 0),     // USETV U1 R0
            ad(54, 2, 0),     // GGET R2 K0
            ad(55, 2, 0),     // GSET K0 R2
            abc(56, 3, 2, 1), // TGETV R3 R2 R1
            abc(60, 3, 2, 1), // TSETV R2[R1] = R3
        ]);
        proto.upvalues = vec![RawUpvalue { raw: 0 }, RawUpvalue { raw: 1 }];
        let lowered = lower_proto_to_mir(proto);
        let ops: Vec<_> = lowered.blocks[lowered.entry.0]
            .instructions
            .iter()
            .map(|inst| &inst.op)
            .collect();

        assert!(matches!(
            ops[0],
            luna_mir::MirOp::GetUpvalue {
                dst: luna_mir::Slot(0),
                upvalue: 1,
            }
        ));
        assert!(matches!(
            ops[1],
            luna_mir::MirOp::SetUpvalue {
                upvalue: 1,
                value: luna_mir::MirValue::Slot(luna_mir::Slot(0)),
            }
        ));
        assert!(matches!(
            ops[2],
            luna_mir::MirOp::GetGlobal {
                dst: luna_mir::Slot(2),
                name_constant: 0,
                effect: luna_mir::EffectEdge {
                    input: None,
                    output: luna_mir::EffectId(0),
                },
            }
        ));
        assert!(matches!(
            ops[3],
            luna_mir::MirOp::SetGlobal {
                src: luna_mir::MirValue::Slot(luna_mir::Slot(2)),
                name_constant: 0,
                effect: luna_mir::EffectEdge {
                    input: Some(luna_mir::EffectId(0)),
                    output: luna_mir::EffectId(1),
                },
            }
        ));
        assert!(matches!(
            ops[4],
            luna_mir::MirOp::GetTable {
                dst: luna_mir::Slot(3),
                table: luna_mir::MirValue::Slot(luna_mir::Slot(2)),
                key: luna_mir::MirValue::Slot(luna_mir::Slot(1)),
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
                key: luna_mir::MirValue::Slot(luna_mir::Slot(1)),
                value: luna_mir::MirValue::Slot(luna_mir::Slot(3)),
                effect: luna_mir::EffectEdge {
                    input: Some(luna_mir::EffectId(2)),
                    output: luna_mir::EffectId(3),
                },
            }
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn arithmetic_and_unary_ops_lower_to_direct_mir() {
        let lowered = lower_proto_to_mir(raw_proto(&[
            abc(32, 4, 3, 2), // ADDVV R4 R3 R2
            ad(19, 5, 4),     // NOT R5 R4
        ]));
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
                left: luna_mir::MirValue::Slot(luna_mir::Slot(3)),
                right: luna_mir::MirValue::Slot(luna_mir::Slot(2)),
                effect: Some(_),
            }
        ));
        assert!(matches!(
            ops[1],
            luna_mir::MirOp::Unary {
                op: luna_mir::UnaryOp::Not,
                dst: luna_mir::Slot(5),
                value: luna_mir::MirValue::Slot(luna_mir::Slot(4)),
                effect: Some(_),
            }
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }

    #[test]
    fn fnew_lowers_to_closure_mir() {
        let mut protos = ProtoArena::new();
        let mut main_proto = raw_proto(&[ad(51, 2, 0)]); // FNEW R2 KGC0
        main_proto.constants = vec![Constant::ChildProto(ProtoId(1))];
        main_proto.children = vec![ProtoId(1)];
        let main = protos.push(main_proto);
        protos.push(raw_proto(&[ad(75, 0, 0)]));
        let chunk = RawChunk {
            descriptor: DialectId::LuaJit21 {
                big_endian: false,
                ffi: false,
                fr2: false,
            }
            .into(),
            main,
            protos,
            metadata: ChunkMetadata {
                format_name: "LuaJIT 2.1",
                stripped: false,
            },
        };

        let lowered = lower_chunk_main_to_mir(chunk);
        let op = &lowered.blocks[lowered.entry.0].instructions[0].op;

        assert!(matches!(
            op,
            luna_mir::MirOp::Closure {
                dst: luna_mir::Slot(2),
                proto: ProtoId(1),
                captures,
                effect: luna_mir::EffectEdge {
                    input: None,
                    output: luna_mir::EffectId(0),
                },
            } if captures.is_empty()
        ));
        assert!(luna_mir::verify_mir(&lowered).is_ok());
    }
}
