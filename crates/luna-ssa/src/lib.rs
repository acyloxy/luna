use luna_base::artifact::PassOutcome;
use luna_base::ids::{InstId, ProtoId};
use luna_base::origin::Origin;
use luna_graph::{GraphFunction, GraphNode};
use luna_mir::{
    BlockId, CallId, CaptureBinding, EffectEdge, EffectId, MirFunction, MirInst, MirOp,
    MirTerminator, MirValue, PackId, PackProducer, PackUse, Slot,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SsaValueId(pub usize);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SsaPackId(pub usize);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SsaEffectId(pub usize);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SsaFunction {
    pub proto: ProtoId,
    pub register_count: u16,
    pub blocks: Vec<SsaBlock>,
    pub values: Vec<SsaValue>,
    pub packs: Vec<SsaPack>,
    pub effects: Vec<SsaEffect>,
}

impl SsaFunction {
    pub fn block(&self, id: BlockId) -> Option<&SsaBlock> {
        self.blocks.get(id.0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SsaBlock {
    pub id: BlockId,
    pub params: Vec<SsaBlockParam>,
    pub instructions: Vec<SsaInst>,
    pub terminator: SsaTerminator,
    pub top: TopValue,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SsaBlockParam {
    pub slot: Slot,
    pub value: SsaValueId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SsaValue {
    pub id: SsaValueId,
    pub kind: SsaValueKind,
    pub origin: Origin,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SsaValueKind {
    EntryParam(Slot),
    BlockParam { block: BlockId, slot: Slot },
    SlotWrite { inst: InstId, slot: Slot },
    EdgeAssignment { block: BlockId, slot: Slot },
    UndefinedSlot(Slot),
    Literal(MirValue),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SsaInst {
    pub inst: InstId,
    pub reads: Vec<SsaValueId>,
    pub writes: Vec<SsaValueId>,
    pub pack_writes: Vec<SsaPackId>,
    pub effect: Option<SsaEffectId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SsaTerminator {
    Goto(SsaEdge),
    Branch {
        condition: SsaValueId,
        then_edge: SsaEdge,
        else_edge: SsaEdge,
    },
    Return {
        values: SsaPackUse,
    },
    TailCall {
        call: CallId,
    },
    UnknownControl {
        successors: Vec<SsaEdge>,
        may_exit: bool,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SsaEdge {
    pub target: BlockId,
    pub args: Vec<SsaValueId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SsaPackUse {
    Explicit(Vec<SsaValueId>),
    Pack(SsaPackId),
    PrefixPack {
        prefix: Vec<SsaValueId>,
        pack: SsaPackId,
    },
    RegisterRange {
        base: Slot,
        values: PackArity,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackArity {
    Fixed(u16),
    Open,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SsaPack {
    pub id: SsaPackId,
    pub source: PackSource,
    pub producer: SsaPackProducer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackSource {
    MirPack(PackId),
    BlockParam { block: BlockId },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SsaPackProducer {
    Call(CallId),
    Vararg(InstId),
    MultiReturn(InstId),
    Synthetic,
    Param(BlockId),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SsaEffect {
    pub id: SsaEffectId,
    pub input: Option<SsaEffectId>,
    pub output: EffectId,
    pub inst: InstId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopValue {
    Fixed(u16),
    Pack(SsaPackId),
    Conflict,
    Unreachable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SsaVerifyError {
    pub message: String,
}

impl SsaVerifyError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for SsaVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SsaVerifyError {}

pub fn build_ssa(function: &MirFunction, graph: &GraphFunction) -> PassOutcome<SsaFunction> {
    let mut builder = SsaBuilder::new(function, graph);
    PassOutcome::complete(builder.build())
}

pub fn verify_ssa(function: &SsaFunction, graph: &GraphFunction) -> Result<(), SsaVerifyError> {
    for (index, block) in function.blocks.iter().enumerate() {
        if block.id != BlockId(index) {
            return Err(SsaVerifyError::new(format!(
                "SSA block at index {index} has id {}",
                block.id.0
            )));
        }

        for param in &block.params {
            verify_value(param.value, function)?;
        }

        for inst in &block.instructions {
            for value in inst.reads.iter().chain(inst.writes.iter()) {
                verify_value(*value, function)?;
            }
            for pack in &inst.pack_writes {
                verify_pack(*pack, function)?;
            }
            if let Some(effect) = inst.effect {
                verify_effect(effect, function)?;
            }
        }

        verify_terminator(&block.terminator, function, graph)?;
    }

    for (index, value) in function.values.iter().enumerate() {
        if value.id != SsaValueId(index) {
            return Err(SsaVerifyError::new(format!(
                "SSA value at index {index} has id {}",
                value.id.0
            )));
        }
    }

    for (index, pack) in function.packs.iter().enumerate() {
        if pack.id != SsaPackId(index) {
            return Err(SsaVerifyError::new(format!(
                "SSA pack at index {index} has id {}",
                pack.id.0
            )));
        }
    }

    for (index, effect) in function.effects.iter().enumerate() {
        if effect.id != SsaEffectId(index) {
            return Err(SsaVerifyError::new(format!(
                "SSA effect at index {index} has id {}",
                effect.id.0
            )));
        }
        if let Some(input) = effect.input
            && input.0 >= effect.id.0
        {
            return Err(SsaVerifyError::new(format!(
                "effect {} depends on non-earlier effect {}",
                effect.id.0, input.0
            )));
        }
    }

    Ok(())
}

fn verify_terminator(
    terminator: &SsaTerminator,
    function: &SsaFunction,
    graph: &GraphFunction,
) -> Result<(), SsaVerifyError> {
    match terminator {
        SsaTerminator::Goto(edge) => verify_edge(edge, function, graph),
        SsaTerminator::Branch {
            condition,
            then_edge,
            else_edge,
        } => {
            verify_value(*condition, function)?;
            verify_edge(then_edge, function, graph)?;
            verify_edge(else_edge, function, graph)
        }
        SsaTerminator::Return { values } => verify_pack_use(values, function),
        SsaTerminator::TailCall { .. } => Ok(()),
        SsaTerminator::UnknownControl { successors, .. } => {
            for edge in successors {
                verify_edge(edge, function, graph)?;
            }
            Ok(())
        }
    }
}

fn verify_edge(
    edge: &SsaEdge,
    function: &SsaFunction,
    graph: &GraphFunction,
) -> Result<(), SsaVerifyError> {
    let target = function
        .block(edge.target)
        .ok_or_else(|| SsaVerifyError::new("SSA edge target is out of range"))?;
    if graph.node(edge.target).is_none() {
        return Err(SsaVerifyError::new(
            "SSA edge target is not present in graph",
        ));
    }
    if edge.args.len() != target.params.len() {
        return Err(SsaVerifyError::new(format!(
            "edge to block {} has {} args for {} params",
            edge.target.0,
            edge.args.len(),
            target.params.len()
        )));
    }
    for value in &edge.args {
        verify_value(*value, function)?;
    }
    Ok(())
}

fn verify_pack_use(use_: &SsaPackUse, function: &SsaFunction) -> Result<(), SsaVerifyError> {
    match use_ {
        SsaPackUse::Explicit(values) => {
            for value in values {
                verify_value(*value, function)?;
            }
        }
        SsaPackUse::Pack(pack) => verify_pack(*pack, function)?,
        SsaPackUse::PrefixPack { prefix, pack } => {
            for value in prefix {
                verify_value(*value, function)?;
            }
            verify_pack(*pack, function)?;
        }
        SsaPackUse::RegisterRange { .. } => {}
    }
    Ok(())
}

fn verify_value(id: SsaValueId, function: &SsaFunction) -> Result<(), SsaVerifyError> {
    if id.0 >= function.values.len() {
        return Err(SsaVerifyError::new(format!(
            "SSA value {} is out of range",
            id.0
        )));
    }
    Ok(())
}

fn verify_pack(id: SsaPackId, function: &SsaFunction) -> Result<(), SsaVerifyError> {
    if id.0 >= function.packs.len() {
        return Err(SsaVerifyError::new(format!(
            "SSA pack {} is out of range",
            id.0
        )));
    }
    Ok(())
}

fn verify_effect(id: SsaEffectId, function: &SsaFunction) -> Result<(), SsaVerifyError> {
    if id.0 >= function.effects.len() {
        return Err(SsaVerifyError::new(format!(
            "SSA effect {} is out of range",
            id.0
        )));
    }
    Ok(())
}

struct SsaBuilder<'a> {
    function: &'a MirFunction,
    graph: &'a GraphFunction,
    values: Vec<SsaValue>,
    packs: Vec<SsaPack>,
    effects: Vec<SsaEffect>,
    block_params: Vec<Vec<SsaBlockParam>>,
    out_slots: Vec<Vec<Option<SsaValueId>>>,
    out_top: Vec<TopValue>,
    undefined_slots: BTreeMap<Slot, SsaValueId>,
    mir_pack_to_ssa: BTreeMap<PackId, SsaPackId>,
    effect_to_ssa: BTreeMap<EffectId, SsaEffectId>,
}

impl<'a> SsaBuilder<'a> {
    fn new(function: &'a MirFunction, graph: &'a GraphFunction) -> Self {
        let block_count = function.blocks.len();
        Self {
            function,
            graph,
            values: Vec::new(),
            packs: Vec::new(),
            effects: Vec::new(),
            block_params: vec![Vec::new(); block_count],
            out_slots: vec![vec![None; usize::from(function.register_count)]; block_count],
            out_top: vec![TopValue::Unreachable; block_count],
            undefined_slots: BTreeMap::new(),
            mir_pack_to_ssa: BTreeMap::new(),
            effect_to_ssa: BTreeMap::new(),
        }
    }

    fn build(&mut self) -> SsaFunction {
        self.create_block_params();

        let mut blocks = Vec::with_capacity(self.function.blocks.len());
        let order = if self.graph.rpo.is_empty() {
            (0..self.function.blocks.len()).map(BlockId).collect()
        } else {
            self.graph.rpo.clone()
        };
        let mut visited = vec![false; self.function.blocks.len()];

        for block_id in order {
            if block_id.0 >= self.function.blocks.len() {
                continue;
            }
            visited[block_id.0] = true;
            blocks.push(self.lower_block(block_id));
        }

        for block in &self.function.blocks {
            if !visited[block.id.0] {
                blocks.push(self.lower_block(block.id));
            }
        }

        blocks.sort_by_key(|block| block.id);
        SsaFunction {
            proto: self.function.proto,
            register_count: self.function.register_count,
            blocks,
            values: std::mem::take(&mut self.values),
            packs: std::mem::take(&mut self.packs),
            effects: std::mem::take(&mut self.effects),
        }
    }

    fn create_block_params(&mut self) {
        let written = self.written_slots();
        for slot in &self.function.params {
            let value = self.push_value(
                SsaValueKind::EntryParam(*slot),
                self.function
                    .blocks
                    .get(self.function.entry.0)
                    .map_or_else(Origin::unknown, |block| block.origin.clone()),
            );
            self.block_params[self.function.entry.0].push(SsaBlockParam { slot: *slot, value });
        }

        for node in &self.graph.nodes {
            if node.id == self.function.entry || node.predecessors.len() < 2 {
                continue;
            }

            for slot in &written {
                let value = self.push_value(
                    SsaValueKind::BlockParam {
                        block: node.id,
                        slot: *slot,
                    },
                    self.function
                        .blocks
                        .get(node.id.0)
                        .map_or_else(Origin::unknown, |block| block.origin.clone()),
                );
                self.block_params[node.id.0].push(SsaBlockParam { slot: *slot, value });
            }
        }
    }

    fn written_slots(&self) -> BTreeSet<Slot> {
        let mut slots = BTreeSet::new();
        for block in &self.function.blocks {
            for inst in &block.instructions {
                collect_written_slots(&inst.op, &mut slots);
            }
            if let Some(terminator) = &block.terminator {
                for edge in terminator_edges(terminator) {
                    for assignment in &edge.assignments {
                        slots.insert(assignment.dst);
                    }
                }
            }
        }
        slots
    }

    fn lower_block(&mut self, block_id: BlockId) -> SsaBlock {
        let mir_block = &self.function.blocks[block_id.0];
        let mut slots = self.incoming_slots(block_id);
        for param in &self.block_params[block_id.0] {
            slots[usize::from(param.slot.0)] = Some(param.value);
        }

        let mut top = self.incoming_top(block_id);
        let mut instructions = Vec::with_capacity(mir_block.instructions.len());
        for inst in &mir_block.instructions {
            let ssa_inst = self.lower_inst(inst, &mut slots, &mut top);
            instructions.push(ssa_inst);
        }

        self.out_slots[block_id.0] = slots.clone();
        self.out_top[block_id.0] = top;
        let terminator = self.lower_terminator(
            mir_block.terminator.as_ref().expect("MIR already verified"),
            &slots,
        );

        SsaBlock {
            id: block_id,
            params: self.block_params[block_id.0].clone(),
            instructions,
            terminator,
            top,
        }
    }

    fn incoming_slots(&mut self, block_id: BlockId) -> Vec<Option<SsaValueId>> {
        if block_id == self.function.entry {
            return vec![None; usize::from(self.function.register_count)];
        }

        let Some(node) = self.graph.node(block_id) else {
            return vec![None; usize::from(self.function.register_count)];
        };
        if node.predecessors.len() == 1 {
            let pred = self.graph.edge(node.predecessors[0]).from;
            self.out_slots[pred.0].clone()
        } else {
            vec![None; usize::from(self.function.register_count)]
        }
    }

    fn incoming_top(&mut self, block_id: BlockId) -> TopValue {
        if block_id == self.function.entry {
            return TopValue::Fixed(self.function.register_count);
        }

        let Some(node) = self.graph.node(block_id) else {
            return TopValue::Unreachable;
        };
        merge_top(node, &self.out_top)
    }

    fn lower_inst(
        &mut self,
        inst: &MirInst,
        slots: &mut [Option<SsaValueId>],
        top: &mut TopValue,
    ) -> SsaInst {
        let mut reads = Vec::new();
        for value in read_values(&inst.op) {
            reads.push(self.value_for_mir_value(value, slots));
        }

        let mut writes = Vec::new();
        for slot in written_slots_for_op(&inst.op) {
            let value = self.push_value(
                SsaValueKind::SlotWrite {
                    inst: inst.id,
                    slot,
                },
                inst.origin.clone(),
            );
            slots[usize::from(slot.0)] = Some(value);
            writes.push(value);
        }

        let mut pack_writes = Vec::new();
        if let Some(pack) = pack_written_by_op(&inst.op) {
            let ssa_pack = self.ssa_pack_for_mir_pack(pack);
            pack_writes.push(ssa_pack);
            *top = TopValue::Pack(ssa_pack);
        }

        let effect = effect_for_op(&inst.op).map(|edge| self.push_effect(inst.id, edge));

        SsaInst {
            inst: inst.id,
            reads,
            writes,
            pack_writes,
            effect,
        }
    }

    fn lower_terminator(
        &mut self,
        terminator: &MirTerminator,
        slots: &[Option<SsaValueId>],
    ) -> SsaTerminator {
        match terminator {
            MirTerminator::Goto(edge) => SsaTerminator::Goto(self.ssa_edge(edge.target, slots)),
            MirTerminator::Branch {
                condition,
                then_edge,
                else_edge,
            } => SsaTerminator::Branch {
                condition: self.value_for_mir_value(condition, slots),
                then_edge: self.ssa_edge(then_edge.target, slots),
                else_edge: self.ssa_edge(else_edge.target, slots),
            },
            MirTerminator::Return { values } => SsaTerminator::Return {
                values: self.ssa_pack_use(values, slots),
            },
            MirTerminator::TailCall { call } => SsaTerminator::TailCall { call: *call },
            MirTerminator::UnknownControl {
                successors,
                may_exit,
            } => SsaTerminator::UnknownControl {
                successors: successors
                    .iter()
                    .map(|edge| self.ssa_edge(edge.target, slots))
                    .collect(),
                may_exit: *may_exit,
            },
        }
    }

    fn ssa_edge(&mut self, target: BlockId, slots: &[Option<SsaValueId>]) -> SsaEdge {
        let params = self.block_params.get(target.0).cloned().unwrap_or_default();
        let args = params
            .iter()
            .map(|param| {
                slots[usize::from(param.slot.0)].unwrap_or_else(|| self.undefined_slot(param.slot))
            })
            .collect();
        SsaEdge { target, args }
    }

    fn ssa_pack_use(&mut self, use_: &PackUse, slots: &[Option<SsaValueId>]) -> SsaPackUse {
        match use_ {
            PackUse::Explicit(values) => SsaPackUse::Explicit(
                values
                    .iter()
                    .map(|value| self.value_for_mir_value(value, slots))
                    .collect(),
            ),
            PackUse::Pack(pack) => SsaPackUse::Pack(self.ssa_pack_for_mir_pack(*pack)),
            PackUse::PrefixPack { prefix, pack } => SsaPackUse::PrefixPack {
                prefix: prefix
                    .iter()
                    .map(|value| self.value_for_mir_value(value, slots))
                    .collect(),
                pack: self.ssa_pack_for_mir_pack(*pack),
            },
            PackUse::RegisterRange { base, values } => SsaPackUse::RegisterRange {
                base: *base,
                values: match values {
                    luna_mir::PackArity::Fixed(count) => PackArity::Fixed(*count),
                    luna_mir::PackArity::Open => PackArity::Open,
                },
            },
        }
    }

    fn value_for_mir_value(
        &mut self,
        value: &MirValue,
        slots: &[Option<SsaValueId>],
    ) -> SsaValueId {
        match value {
            MirValue::Slot(slot) | MirValue::RkSlot(slot) => {
                slots[usize::from(slot.0)].unwrap_or_else(|| self.undefined_slot(*slot))
            }
            MirValue::Constant(_)
            | MirValue::Upvalue(_)
            | MirValue::Primitive(_)
            | MirValue::Integer(_)
            | MirValue::FloatBits(_)
            | MirValue::Compare { .. }
            | MirValue::NumericForCondition { .. }
            | MirValue::GenericForCondition { .. }
            | MirValue::RkConstant(_) => {
                self.push_value(SsaValueKind::Literal(value.clone()), Origin::unknown())
            }
        }
    }

    fn undefined_slot(&mut self, slot: Slot) -> SsaValueId {
        if let Some(value) = self.undefined_slots.get(&slot) {
            return *value;
        }
        let value = self.push_value(SsaValueKind::UndefinedSlot(slot), Origin::unknown());
        self.undefined_slots.insert(slot, value);
        value
    }

    fn ssa_pack_for_mir_pack(&mut self, pack: PackId) -> SsaPackId {
        if let Some(existing) = self.mir_pack_to_ssa.get(&pack) {
            return *existing;
        }

        let producer = self
            .function
            .packs
            .get(pack.0)
            .map(|pack| match pack.producer {
                PackProducer::Call(call) => SsaPackProducer::Call(call),
                PackProducer::Vararg(inst) => SsaPackProducer::Vararg(inst),
                PackProducer::MultiReturn(inst) => SsaPackProducer::MultiReturn(inst),
                PackProducer::Synthetic => SsaPackProducer::Synthetic,
            })
            .unwrap_or(SsaPackProducer::Synthetic);
        let id = SsaPackId(self.packs.len());
        self.packs.push(SsaPack {
            id,
            source: PackSource::MirPack(pack),
            producer,
        });
        self.mir_pack_to_ssa.insert(pack, id);
        id
    }

    fn push_effect(&mut self, inst: InstId, edge: EffectEdge) -> SsaEffectId {
        let input = edge
            .input
            .and_then(|effect| self.effect_to_ssa.get(&effect).copied());
        let id = SsaEffectId(self.effects.len());
        self.effects.push(SsaEffect {
            id,
            input,
            output: edge.output,
            inst,
        });
        self.effect_to_ssa.insert(edge.output, id);
        id
    }

    fn push_value(&mut self, kind: SsaValueKind, origin: Origin) -> SsaValueId {
        let id = SsaValueId(self.values.len());
        self.values.push(SsaValue { id, kind, origin });
        id
    }
}

fn merge_top(node: &GraphNode, out_top: &[TopValue]) -> TopValue {
    let mut merged = None;
    for edge in &node.predecessors {
        let value = out_top
            .get(edge.0)
            .copied()
            .unwrap_or(TopValue::Unreachable);
        if value == TopValue::Unreachable {
            continue;
        }
        match merged {
            None => merged = Some(value),
            Some(existing) if existing == value => {}
            Some(_) => return TopValue::Conflict,
        }
    }
    merged.unwrap_or(TopValue::Unreachable)
}

fn read_values(op: &MirOp) -> Vec<&MirValue> {
    let mut values = Vec::new();
    match op {
        MirOp::Assign { value, .. } => values.push(value),
        MirOp::SetGlobal { src, .. } => values.push(src),
        MirOp::SetUpvalue { value, .. } => values.push(value),
        MirOp::GetTable { table, key, .. } => {
            values.push(table);
            values.push(key);
        }
        MirOp::SelfMethod { table, key, .. } => {
            values.push(table);
            values.push(key);
        }
        MirOp::SetTable {
            table, key, value, ..
        } => {
            values.push(table);
            values.push(key);
            values.push(value);
        }
        MirOp::Binary { left, right, .. } => {
            values.push(left);
            values.push(right);
        }
        MirOp::Unary { value, .. } => values.push(value),
        MirOp::Concat { values: items, .. } => values.extend(items),
        MirOp::Call { callee, args, .. } => {
            values.push(callee);
            collect_pack_use_values(args, &mut values);
        }
        MirOp::Closure { captures, .. } => collect_capture_values(captures, &mut values),
        MirOp::SetList { .. }
        | MirOp::LoadRangeNil { .. }
        | MirOp::GetGlobal { .. }
        | MirOp::GetUpvalue { .. }
        | MirOp::NewTable { .. }
        | MirOp::NumericForPrepare { .. }
        | MirOp::NumericForStep { .. }
        | MirOp::GenericForStep { .. }
        | MirOp::CloseUpvalues { .. }
        | MirOp::Vararg { .. }
        | MirOp::Unsupported { .. } => {}
    }
    values
}

fn collect_pack_use_values<'a>(use_: &'a PackUse, values: &mut Vec<&'a MirValue>) {
    match use_ {
        PackUse::Explicit(items) | PackUse::PrefixPack { prefix: items, .. } => {
            values.extend(items);
        }
        PackUse::Pack(_) | PackUse::RegisterRange { .. } => {}
    }
}

fn collect_capture_values<'a>(_captures: &'a [CaptureBinding], _values: &mut Vec<&'a MirValue>) {}

fn collect_written_slots(op: &MirOp, slots: &mut BTreeSet<Slot>) {
    for slot in written_slots_for_op(op) {
        slots.insert(slot);
    }
}

fn written_slots_for_op(op: &MirOp) -> Vec<Slot> {
    match op {
        MirOp::Assign { dst, .. }
        | MirOp::GetGlobal { dst, .. }
        | MirOp::GetUpvalue { dst, .. }
        | MirOp::GetTable { dst, .. }
        | MirOp::NewTable { dst, .. }
        | MirOp::Binary { dst, .. }
        | MirOp::Unary { dst, .. }
        | MirOp::Concat { dst, .. }
        | MirOp::Closure { dst, .. }
        | MirOp::Vararg { dst, .. } => vec![*dst],
        MirOp::SelfMethod {
            dst, receiver_dst, ..
        } => vec![*dst, *receiver_dst],
        MirOp::LoadRangeNil { first, last } => (first.0..=last.0).map(Slot).collect(),
        MirOp::NumericForPrepare { base } => vec![*base],
        MirOp::NumericForStep { base } => vec![*base, Slot(base.0 + 3)],
        MirOp::GenericForStep { base, vars } => {
            let mut slots = vec![Slot(base.0 + 2)];
            slots.extend((0..*vars).map(|offset| Slot(base.0 + 3 + offset)));
            slots
        }
        MirOp::SetGlobal { .. }
        | MirOp::SetUpvalue { .. }
        | MirOp::SetTable { .. }
        | MirOp::Call { .. }
        | MirOp::SetList { .. }
        | MirOp::CloseUpvalues { .. }
        | MirOp::Unsupported { .. } => Vec::new(),
    }
}

fn pack_written_by_op(op: &MirOp) -> Option<PackId> {
    match op {
        MirOp::Call { result, .. } | MirOp::Vararg { values: result, .. } => Some(*result),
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
        | MirOp::SetList { .. }
        | MirOp::NumericForPrepare { .. }
        | MirOp::NumericForStep { .. }
        | MirOp::GenericForStep { .. }
        | MirOp::CloseUpvalues { .. }
        | MirOp::Unsupported { .. } => None,
    }
}

fn effect_for_op(op: &MirOp) -> Option<EffectEdge> {
    match op {
        MirOp::GetGlobal { effect, .. }
        | MirOp::SetGlobal { effect, .. }
        | MirOp::GetTable { effect, .. }
        | MirOp::SelfMethod { effect, .. }
        | MirOp::SetTable { effect, .. }
        | MirOp::NewTable { effect, .. }
        | MirOp::Concat { effect, .. }
        | MirOp::Call { effect, .. }
        | MirOp::Closure { effect, .. }
        | MirOp::SetList { effect, .. }
        | MirOp::CloseUpvalues { effect, .. } => Some(*effect),
        MirOp::Binary { effect, .. } | MirOp::Unary { effect, .. } => *effect,
        MirOp::Assign { .. }
        | MirOp::LoadRangeNil { .. }
        | MirOp::GetUpvalue { .. }
        | MirOp::SetUpvalue { .. }
        | MirOp::NumericForPrepare { .. }
        | MirOp::NumericForStep { .. }
        | MirOp::GenericForStep { .. }
        | MirOp::Vararg { .. }
        | MirOp::Unsupported { .. } => None,
    }
}

fn terminator_edges(terminator: &MirTerminator) -> Vec<&luna_mir::MirEdge> {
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

#[cfg(test)]
mod tests {
    use super::{PackSource, SsaPackProducer, SsaTerminator, TopValue, build_ssa, verify_ssa};
    use luna_base::ids::{InstId, ProtoId};
    use luna_base::origin::Origin;
    use luna_graph::build_graph;
    use luna_mir::{
        BinaryOp, BlockId, CallId, EffectEdge, EffectId, MirEdge, MirFunction, MirFunctionBuilder,
        MirInst, MirOp, MirTerminator, MirValue, PackId, PackProducer, PackTail, PackUse,
        Primitive, Slot, ValuePack,
    };

    #[test]
    fn ssa_model_is_owned_by_luna_ssa_crate() {
        let core_lib = include_str!("../../luna-bytecode/src/lib.rs");
        let core_module = ["pub mod ", "ssa"].concat();

        assert!(!core_lib.contains(&core_module));
    }

    #[test]
    fn entry_params_define_function_arguments() {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 2);
        let entry = builder.entry();
        builder.block_mut(entry).terminator = Some(MirTerminator::Return {
            values: PackUse::Explicit(vec![MirValue::Slot(Slot(0))]),
        });
        let mut function = builder.finish().expect("MIR should verify");
        function.params = vec![Slot(0)];
        let graph = build_graph(&function).expect("graph should build");

        let ssa = build_ssa(&function, &graph)
            .into_artifact()
            .expect("SSA should contain an artifact");

        let entry_block = ssa.block(entry).expect("entry block should exist");
        assert_eq!(entry_block.params.len(), 1);
        assert_eq!(entry_block.params[0].slot, Slot(0));
        assert!(verify_ssa(&ssa, &graph).is_ok());
    }

    #[test]
    fn diamond_assignment_creates_join_block_param() {
        let (function, _, then_block, else_block, join) = diamond_assignment_function();
        let graph = build_graph(&function).expect("graph should build");

        let ssa = build_ssa(&function, &graph)
            .into_artifact()
            .expect("SSA should contain an artifact");

        let join_block = ssa.block(join).expect("join block should exist");
        assert_eq!(join_block.params.len(), 1);
        assert_eq!(join_block.params[0].slot, Slot(0));
        let then_args = edge_args(&ssa, then_block);
        let else_args = edge_args(&ssa, else_block);
        assert_eq!(then_args.len(), 1);
        assert_eq!(else_args.len(), 1);
        assert_ne!(then_args[0], else_args[0]);
        assert_ne!(then_args[0], join_block.params[0].value);
        assert_ne!(else_args[0], join_block.params[0].value);
        assert!(verify_ssa(&ssa, &graph).is_ok());
    }

    #[test]
    fn loop_carried_slot_is_header_param() {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 1);
        let entry = builder.entry();
        let header = builder.push_block();
        let body = builder.push_block();
        let normal_exit = builder.normal_exit();
        builder
            .block_mut(entry)
            .instructions
            .push(assign_inst(0, Slot(0), 0));
        builder.block_mut(entry).terminator = Some(MirTerminator::Goto(edge(header)));
        builder.block_mut(header).terminator = Some(MirTerminator::Branch {
            condition: MirValue::Slot(Slot(0)),
            then_edge: edge(body),
            else_edge: edge(normal_exit),
        });
        builder.block_mut(body).instructions.push(MirInst {
            id: InstId(1),
            origin: Origin::unknown(),
            op: MirOp::Binary {
                op: BinaryOp::Add,
                dst: Slot(0),
                left: MirValue::Slot(Slot(0)),
                right: MirValue::Integer(1),
                effect: None,
            },
        });
        builder.block_mut(body).terminator = Some(MirTerminator::Goto(edge(header)));
        let function = builder.finish().expect("loop MIR should verify");
        let graph = build_graph(&function).expect("graph should build");

        let ssa = build_ssa(&function, &graph)
            .into_artifact()
            .expect("SSA should contain an artifact");

        let header_block = ssa.block(header).expect("header block should exist");
        assert_eq!(header_block.params.len(), 1);
        assert_eq!(header_block.params[0].slot, Slot(0));
        assert!(verify_ssa(&ssa, &graph).is_ok());
    }

    #[test]
    fn pack_merge_preserves_distinct_call_producers() {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 1);
        let entry = builder.entry();
        let then_block = builder.push_block();
        let else_block = builder.push_block();
        let join = builder.push_block();
        let first_pack = builder.push_pack(ValuePack {
            id: PackId(usize::MAX),
            producer: PackProducer::Call(CallId(0)),
            known_prefix: Vec::new(),
            tail: PackTail::Open,
        });
        let second_pack = builder.push_pack(ValuePack {
            id: PackId(usize::MAX),
            producer: PackProducer::Call(CallId(1)),
            known_prefix: Vec::new(),
            tail: PackTail::Open,
        });
        builder.block_mut(entry).terminator = Some(MirTerminator::Branch {
            condition: MirValue::Primitive(Primitive::Bool(true)),
            then_edge: edge(then_block),
            else_edge: edge(else_block),
        });
        builder.block_mut(then_block).instructions.push(call_inst(
            0,
            CallId(0),
            first_pack,
            EffectId(0),
        ));
        builder.block_mut(then_block).terminator = Some(MirTerminator::Goto(edge(join)));
        builder.block_mut(else_block).instructions.push(call_inst(
            1,
            CallId(1),
            second_pack,
            EffectId(1),
        ));
        builder.block_mut(else_block).terminator = Some(MirTerminator::Goto(edge(join)));
        builder.block_mut(join).terminator = Some(MirTerminator::Return {
            values: PackUse::Explicit(Vec::new()),
        });
        let function = builder.finish().expect("call MIR should verify");
        let graph = build_graph(&function).expect("graph should build");

        let ssa = build_ssa(&function, &graph)
            .into_artifact()
            .expect("SSA should contain an artifact");

        assert!(ssa.packs.iter().any(|pack| {
            pack.source == PackSource::MirPack(first_pack)
                && pack.producer == SsaPackProducer::Call(CallId(0))
        }));
        assert!(ssa.packs.iter().any(|pack| {
            pack.source == PackSource::MirPack(second_pack)
                && pack.producer == SsaPackProducer::Call(CallId(1))
        }));
        assert_eq!(ssa.block(join).unwrap().top, TopValue::Conflict);
    }

    #[test]
    fn effectful_ops_form_ordered_chain() {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 2);
        let entry = builder.entry();
        builder.block_mut(entry).instructions.push(MirInst {
            id: InstId(0),
            origin: Origin::unknown(),
            op: MirOp::GetTable {
                dst: Slot(1),
                table: MirValue::Slot(Slot(0)),
                key: MirValue::Integer(1),
                effect: EffectEdge {
                    input: None,
                    output: EffectId(0),
                },
            },
        });
        let pack = builder.push_pack(ValuePack {
            id: PackId(usize::MAX),
            producer: PackProducer::Call(CallId(0)),
            known_prefix: Vec::new(),
            tail: PackTail::Closed,
        });
        builder
            .block_mut(entry)
            .instructions
            .push(call_inst(1, CallId(0), pack, EffectId(1)));
        builder.block_mut(entry).terminator = Some(MirTerminator::Return {
            values: PackUse::Explicit(Vec::new()),
        });
        let function = builder.finish().expect("effect MIR should verify");
        let graph = build_graph(&function).expect("graph should build");

        let ssa = build_ssa(&function, &graph)
            .into_artifact()
            .expect("SSA should contain an artifact");

        assert_eq!(ssa.effects[0].input, None);
        assert_eq!(ssa.effects[0].output, EffectId(0));
        assert_eq!(ssa.effects[1].input, Some(ssa.effects[0].id));
        assert_eq!(ssa.effects[1].output, EffectId(1));
        assert!(verify_ssa(&ssa, &graph).is_ok());
    }

    fn diamond_assignment_function() -> (MirFunction, BlockId, BlockId, BlockId, BlockId) {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 1);
        let entry = builder.entry();
        let then_block = builder.push_block();
        let else_block = builder.push_block();
        let join = builder.push_block();
        builder.block_mut(entry).terminator = Some(MirTerminator::Branch {
            condition: MirValue::Primitive(Primitive::Bool(true)),
            then_edge: edge(then_block),
            else_edge: edge(else_block),
        });
        builder
            .block_mut(then_block)
            .instructions
            .push(assign_inst(0, Slot(0), 1));
        builder.block_mut(then_block).terminator = Some(MirTerminator::Goto(edge(join)));
        builder
            .block_mut(else_block)
            .instructions
            .push(assign_inst(1, Slot(0), 2));
        builder.block_mut(else_block).terminator = Some(MirTerminator::Goto(edge(join)));
        builder.block_mut(join).terminator = Some(MirTerminator::Return {
            values: PackUse::Explicit(vec![MirValue::Slot(Slot(0))]),
        });
        (
            builder.finish().expect("diamond MIR should verify"),
            entry,
            then_block,
            else_block,
            join,
        )
    }

    fn edge(target: BlockId) -> MirEdge {
        MirEdge {
            target,
            assignments: Vec::new(),
            origin: Origin::unknown(),
        }
    }

    fn assign_inst(id: usize, dst: Slot, value: i32) -> MirInst {
        MirInst {
            id: InstId(id),
            origin: Origin::unknown(),
            op: MirOp::Assign {
                dst,
                value: MirValue::Integer(value),
            },
        }
    }

    fn call_inst(id: usize, call: CallId, result: PackId, effect: EffectId) -> MirInst {
        MirInst {
            id: InstId(id),
            origin: Origin::unknown(),
            op: MirOp::Call {
                id: call,
                callee: MirValue::Slot(Slot(0)),
                args: PackUse::Explicit(Vec::new()),
                result,
                tail: false,
                effect: EffectEdge {
                    input: effect.0.checked_sub(1).map(EffectId),
                    output: effect,
                },
            },
        }
    }

    fn edge_args(ssa: &super::SsaFunction, block: BlockId) -> Vec<super::SsaValueId> {
        match &ssa.block(block).expect("block should exist").terminator {
            SsaTerminator::Goto(edge) => edge.args.clone(),
            other => panic!("expected goto terminator, got {other:?}"),
        }
    }
}
