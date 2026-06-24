use luna_base::ids::{InstId, ProtoId};
use luna_base::origin::Origin;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BlockId(pub usize);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Slot(pub u16);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PackId(pub usize);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CallId(pub usize);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EffectId(pub usize);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MirProgram {
    pub functions: Vec<MirFunction>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MirFunction {
    pub proto: ProtoId,
    pub register_count: u16,
    pub entry: BlockId,
    pub normal_exit: BlockId,
    pub unknown_exit: Option<BlockId>,
    pub params: Vec<Slot>,
    pub captures: Vec<UpvalueDesc>,
    pub blocks: Vec<MirBlock>,
    pub packs: Vec<ValuePack>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MirBlock {
    pub id: BlockId,
    pub params: Vec<BlockParam>,
    pub instructions: Vec<MirInst>,
    pub terminator: Option<MirTerminator>,
    pub origin: Origin,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockParam {
    pub slot: Slot,
    pub origin: Origin,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MirInst {
    pub id: InstId,
    pub origin: Origin,
    pub op: MirOp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MirOp {
    Assign {
        dst: Slot,
        value: MirValue,
    },
    LoadRangeNil {
        first: Slot,
        last: Slot,
    },
    GetGlobal {
        dst: Slot,
        name_constant: u32,
        effect: EffectEdge,
    },
    SetGlobal {
        src: MirValue,
        name_constant: u32,
        effect: EffectEdge,
    },
    GetUpvalue {
        dst: Slot,
        upvalue: u16,
    },
    SetUpvalue {
        upvalue: u16,
        value: MirValue,
    },
    GetTable {
        dst: Slot,
        table: MirValue,
        key: MirValue,
        effect: EffectEdge,
    },
    SelfMethod {
        dst: Slot,
        receiver_dst: Slot,
        table: MirValue,
        key: MirValue,
        effect: EffectEdge,
    },
    SetTable {
        table: MirValue,
        key: MirValue,
        value: MirValue,
        effect: EffectEdge,
    },
    NewTable {
        dst: Slot,
        array_hint: u16,
        hash_hint: u16,
        effect: EffectEdge,
    },
    Binary {
        op: BinaryOp,
        dst: Slot,
        left: MirValue,
        right: MirValue,
        effect: Option<EffectEdge>,
    },
    Unary {
        op: UnaryOp,
        dst: Slot,
        value: MirValue,
        effect: Option<EffectEdge>,
    },
    Concat {
        dst: Slot,
        values: Vec<MirValue>,
        effect: EffectEdge,
    },
    Call {
        id: CallId,
        callee: MirValue,
        args: PackUse,
        result: PackId,
        tail: bool,
        effect: EffectEdge,
    },
    Closure {
        dst: Slot,
        proto: ProtoId,
        captures: Vec<CaptureBinding>,
        effect: EffectEdge,
    },
    SetList {
        table: Slot,
        values: PackUse,
        block: u32,
        effect: EffectEdge,
    },
    NumericForPrepare {
        base: Slot,
    },
    NumericForStep {
        base: Slot,
    },
    GenericForStep {
        base: Slot,
        vars: u16,
    },
    CloseUpvalues {
        from: Slot,
        effect: EffectEdge,
    },
    Vararg {
        dst: Slot,
        values: PackId,
    },
    Unsupported {
        opcode: String,
        reason: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MirTerminator {
    Goto(MirEdge),
    Branch {
        condition: MirValue,
        then_edge: MirEdge,
        else_edge: MirEdge,
    },
    Return {
        values: PackUse,
    },
    TailCall {
        call: CallId,
    },
    UnknownControl {
        successors: Vec<MirEdge>,
        may_exit: bool,
    },
}

impl MirTerminator {
    pub fn is_fallthrough(&self) -> bool {
        matches!(self, Self::Goto(_))
    }

    pub fn may_exit(&self) -> bool {
        matches!(
            self,
            Self::Return { .. }
                | Self::TailCall { .. }
                | Self::UnknownControl { may_exit: true, .. }
        )
    }

    fn pack_uses(&self) -> Vec<&PackUse> {
        match self {
            Self::Return { values } => vec![values],
            Self::Goto(_)
            | Self::Branch { .. }
            | Self::TailCall { .. }
            | Self::UnknownControl { .. } => Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MirEdge {
    pub target: BlockId,
    pub assignments: Vec<EdgeAssignment>,
    pub origin: Origin,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EdgeAssignment {
    pub dst: Slot,
    pub value: MirValue,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectEdge {
    pub input: Option<EffectId>,
    pub output: EffectId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MirValue {
    Slot(Slot),
    Constant(u32),
    Upvalue(u16),
    Primitive(Primitive),
    Integer(i32),
    FloatBits(u64),
    Compare {
        op: CompareOp,
        left: Box<MirValue>,
        right: Box<MirValue>,
    },
    NumericForCondition {
        base: Slot,
    },
    GenericForCondition {
        base: Slot,
        vars: u16,
    },
    RkSlot(Slot),
    RkConstant(u32),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Primitive {
    Nil,
    Bool(bool),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PackUse {
    Explicit(Vec<MirValue>),
    Pack(PackId),
    PrefixPack { prefix: Vec<MirValue>, pack: PackId },
    RegisterRange { base: Slot, values: PackArity },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackArity {
    Fixed(u16),
    Open,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValuePack {
    pub id: PackId,
    pub producer: PackProducer,
    pub known_prefix: Vec<MirValue>,
    pub tail: PackTail,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackProducer {
    Call(CallId),
    Vararg(InstId),
    MultiReturn(InstId),
    Synthetic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackTail {
    Closed,
    Open,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpvalueDesc {
    pub source: CaptureSource,
    pub name: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureSource {
    ParentSlot(Slot),
    ParentUpvalue(u16),
    Unknown(u16),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureBinding {
    pub upvalue: u16,
    pub source: CaptureSource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompareOp {
    Eq,
    NotEq,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnaryOp {
    Negate,
    Not,
    Len,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MirVerifyError {
    pub message: String,
}

impl MirVerifyError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for MirVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for MirVerifyError {}

pub fn verify_mir(function: &MirFunction) -> Result<(), MirVerifyError> {
    verify_block_id(function.entry, function, "entry block")?;
    verify_block_id(function.normal_exit, function, "normal exit block")?;
    if let Some(unknown_exit) = function.unknown_exit {
        verify_block_id(unknown_exit, function, "unknown exit block")?;
    }

    for (index, block) in function.blocks.iter().enumerate() {
        if block.id != BlockId(index) {
            return Err(MirVerifyError::new(format!(
                "block at index {index} has id {}",
                block.id.0
            )));
        }

        let Some(terminator) = &block.terminator else {
            return Err(MirVerifyError::new(format!(
                "block {} has no terminator",
                block.id.0
            )));
        };

        verify_exit_has_no_ordinary_successor(function, block.id, terminator)?;
        verify_edges(terminator, function)?;
        verify_terminator_packs(terminator, function)?;

        for inst in &block.instructions {
            verify_op_packs(&inst.op, function)?;
        }
    }

    for (index, pack) in function.packs.iter().enumerate() {
        if pack.id != PackId(index) {
            return Err(MirVerifyError::new(format!(
                "pack at index {index} has id {}",
                pack.id.0
            )));
        }
    }

    Ok(())
}

fn verify_block_id(id: BlockId, function: &MirFunction, label: &str) -> Result<(), MirVerifyError> {
    if id.0 >= function.blocks.len() {
        return Err(MirVerifyError::new(format!("{label} is out of range")));
    }
    Ok(())
}

fn verify_exit_has_no_ordinary_successor(
    function: &MirFunction,
    block: BlockId,
    terminator: &MirTerminator,
) -> Result<(), MirVerifyError> {
    let is_exit = block == function.normal_exit || Some(block) == function.unknown_exit;
    if is_exit && !terminator_edges(terminator).is_empty() {
        return Err(MirVerifyError::new(format!(
            "exit block {} has ordinary successors",
            block.0
        )));
    }
    Ok(())
}

fn verify_edges(terminator: &MirTerminator, function: &MirFunction) -> Result<(), MirVerifyError> {
    for edge in terminator_edges(terminator) {
        verify_block_id(edge.target, function, "edge target")?;
    }
    Ok(())
}

fn verify_terminator_packs(
    terminator: &MirTerminator,
    function: &MirFunction,
) -> Result<(), MirVerifyError> {
    for pack in terminator.pack_uses() {
        verify_pack_use(pack, function)?;
    }
    Ok(())
}

fn verify_op_packs(op: &MirOp, function: &MirFunction) -> Result<(), MirVerifyError> {
    match op {
        MirOp::Call { args, result, .. } => {
            verify_pack_use(args, function)?;
            verify_pack_id(*result, function)?;
        }
        MirOp::SetList { values, .. } => verify_pack_use(values, function)?,
        MirOp::Vararg { values, .. } => verify_pack_id(*values, function)?,
        MirOp::Assign { .. }
        | MirOp::LoadRangeNil { .. }
        | MirOp::GetGlobal { .. }
        | MirOp::SetGlobal { .. }
        | MirOp::GetUpvalue { .. }
        | MirOp::SetUpvalue { .. }
        | MirOp::GetTable { .. }
        | MirOp::SelfMethod { .. }
        | MirOp::SetTable { .. }
        | MirOp::NewTable { .. }
        | MirOp::Binary { .. }
        | MirOp::Unary { .. }
        | MirOp::Concat { .. }
        | MirOp::Closure { .. }
        | MirOp::CloseUpvalues { .. }
        | MirOp::NumericForPrepare { .. }
        | MirOp::NumericForStep { .. }
        | MirOp::GenericForStep { .. }
        | MirOp::Unsupported { .. } => {}
    }
    Ok(())
}

fn verify_pack_use(pack: &PackUse, function: &MirFunction) -> Result<(), MirVerifyError> {
    match pack {
        PackUse::Explicit(_) | PackUse::RegisterRange { .. } => {}
        PackUse::Pack(pack) => verify_pack_id(*pack, function)?,
        PackUse::PrefixPack { pack, .. } => verify_pack_id(*pack, function)?,
    }
    Ok(())
}

fn verify_pack_id(id: PackId, function: &MirFunction) -> Result<(), MirVerifyError> {
    if id.0 >= function.packs.len() {
        return Err(MirVerifyError::new(format!(
            "pack {} is out of range",
            id.0
        )));
    }
    Ok(())
}

fn terminator_edges(terminator: &MirTerminator) -> Vec<&MirEdge> {
    match terminator {
        MirTerminator::Goto(edge) => vec![edge],
        MirTerminator::Branch {
            then_edge,
            else_edge,
            ..
        } => vec![then_edge, else_edge],
        MirTerminator::UnknownControl { successors, .. } => successors.iter().collect(),
        MirTerminator::Return { .. } | MirTerminator::TailCall { .. } => Vec::new(),
    }
}

#[derive(Clone, Debug)]
pub struct MirFunctionBuilder {
    function: MirFunction,
}

impl MirFunctionBuilder {
    pub fn new(proto: ProtoId, register_count: u16) -> Self {
        let entry = BlockId(0);
        let normal_exit = BlockId(1);
        Self {
            function: MirFunction {
                proto,
                register_count,
                entry,
                normal_exit,
                unknown_exit: None,
                params: Vec::new(),
                captures: Vec::new(),
                blocks: vec![
                    MirBlock {
                        id: entry,
                        params: Vec::new(),
                        instructions: Vec::new(),
                        terminator: None,
                        origin: Origin::unknown(),
                    },
                    MirBlock {
                        id: normal_exit,
                        params: Vec::new(),
                        instructions: Vec::new(),
                        terminator: Some(MirTerminator::Return {
                            values: PackUse::Explicit(Vec::new()),
                        }),
                        origin: Origin::unknown(),
                    },
                ],
                packs: Vec::new(),
            },
        }
    }

    pub fn entry(&self) -> BlockId {
        self.function.entry
    }

    pub fn normal_exit(&self) -> BlockId {
        self.function.normal_exit
    }

    pub fn push_block(&mut self) -> BlockId {
        let id = BlockId(self.function.blocks.len());
        self.function.blocks.push(MirBlock {
            id,
            params: Vec::new(),
            instructions: Vec::new(),
            terminator: None,
            origin: Origin::unknown(),
        });
        id
    }

    pub fn block_mut(&mut self, id: BlockId) -> &mut MirBlock {
        self.function
            .blocks
            .get_mut(id.0)
            .expect("MIR builder block id must exist")
    }

    pub fn push_pack(&mut self, mut pack: ValuePack) -> PackId {
        let id = PackId(self.function.packs.len());
        pack.id = id;
        self.function.packs.push(pack);
        id
    }

    pub fn finish(self) -> Result<MirFunction, MirVerifyError> {
        verify_mir(&self.function)?;
        Ok(self.function)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luna_base::ids::{InstId, Pc, PcSpan, ProtoId};
    use luna_base::origin::Origin;

    #[test]
    fn mir_function_requires_explicit_terminators() {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 2);
        let entry = builder.entry();
        let exit = builder.normal_exit();
        builder.block_mut(entry).terminator = Some(MirTerminator::Return {
            values: PackUse::Explicit(Vec::new()),
        });
        let function = builder.finish().expect("valid MIR");

        assert_eq!(function.entry, entry);
        assert_eq!(function.normal_exit, exit);
        assert!(verify_mir(&function).is_ok());
    }

    #[test]
    fn unknown_control_does_not_become_fallthrough() {
        let edge = MirEdge {
            target: BlockId(1),
            assignments: Vec::new(),
            origin: Origin {
                proto: Some(ProtoId(0)),
                pc: Some(PcSpan::single(Pc(3))),
                bytes: None,
            },
        };
        let term = MirTerminator::UnknownControl {
            successors: vec![edge],
            may_exit: true,
        };

        assert!(!term.is_fallthrough());
        assert!(term.may_exit());
    }

    #[test]
    fn value_pack_preserves_producer_identity() {
        let call_pack = ValuePack {
            id: PackId(0),
            producer: PackProducer::Call(CallId(0)),
            known_prefix: vec![MirValue::Primitive(Primitive::Nil)],
            tail: PackTail::Open,
        };
        let vararg_pack = ValuePack {
            id: PackId(1),
            producer: PackProducer::Vararg(InstId(7)),
            known_prefix: Vec::new(),
            tail: PackTail::Open,
        };

        assert_ne!(call_pack.producer, vararg_pack.producer);
    }

    #[test]
    fn float_value_preserves_raw_bits() {
        assert_eq!(
            MirValue::FloatBits(0x7ff8_0000_0000_0001),
            MirValue::FloatBits(0x7ff8_0000_0000_0001)
        );
        assert_ne!(
            MirValue::FloatBits(0x8000_0000_0000_0000),
            MirValue::FloatBits(0)
        );
    }
}
