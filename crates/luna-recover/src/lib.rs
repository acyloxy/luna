use luna_base::artifact::PassOutcome;
use luna_base::ids::ProtoId;
use luna_graph::{GraphEdgeKind, GraphFunction, LoopInfo};
use luna_mir::{BlockId, MirFunction, MirOp, MirTerminator, Slot};
use luna_ssa::{SsaFunction, SsaTerminator, SsaValueId};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RegionId(pub usize);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegionTree {
    pub proto: ProtoId,
    pub root: RegionId,
    pub regions: Vec<RegionNode>,
}

impl RegionTree {
    pub fn root_region(&self) -> &Region {
        self.region(self.root)
    }

    pub fn region(&self, id: RegionId) -> &Region {
        &self.regions[id.0].kind
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegionNode {
    pub id: RegionId,
    pub kind: Region,
    pub proof: RegionProof,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Region {
    Sequence(Vec<RegionId>),
    Basic(BlockId),
    If {
        condition_block: BlockId,
        condition: SsaValueId,
        condition_true_enters_then: bool,
        then_region: RegionId,
        else_region: Option<RegionId>,
        join: BlockId,
        join_params: Vec<SsaValueId>,
    },
    Loop {
        kind: LoopRegionKind,
        header: BlockId,
        body: RegionId,
        exits: Vec<LoopExit>,
    },
    RepeatUntil {
        condition: SsaValueId,
        condition_true_exits: bool,
        header: BlockId,
        condition_block: BlockId,
        body: RegionId,
        exit: BlockId,
    },
    NumericFor {
        base: Slot,
        header: BlockId,
        body: RegionId,
        exits: Vec<LoopExit>,
    },
    GenericFor {
        base: Slot,
        vars: u16,
        header: BlockId,
        body: RegionId,
        exits: Vec<LoopExit>,
    },
    BreakIf {
        condition: SsaValueId,
        break_when_true: bool,
        from: BlockId,
        to: BlockId,
    },
    BreakWith {
        condition: SsaValueId,
        break_when_true: bool,
        body: RegionId,
        from: BlockId,
        to: BlockId,
    },
    Fallback {
        blocks: Vec<BlockId>,
        reason: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoopRegionKind {
    Natural,
    Irreducible,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoopExit {
    pub from: BlockId,
    pub to: BlockId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegionProof {
    pub kind: RegionProofKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegionProofKind {
    Graph,
    SsaJoin,
    LoopForest,
    LocalFallback,
    Synthetic,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegionVerifyError {
    pub message: String,
}

impl RegionVerifyError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for RegionVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RegionVerifyError {}

pub fn recover_regions(
    function: &MirFunction,
    graph: &GraphFunction,
    ssa: &SsaFunction,
) -> PassOutcome<RegionTree> {
    let (loop_by_header, loop_by_block) = loop_maps(&graph.loops.loops);
    let mut builder = RegionBuilder {
        function,
        graph,
        ssa,
        regions: Vec::new(),
        top_level_seen: BTreeSet::new(),
        loop_by_header,
        loop_by_block,
    };
    PassOutcome::complete(builder.recover())
}

fn loop_maps(loops: &[LoopInfo]) -> (BTreeMap<BlockId, usize>, BTreeMap<BlockId, usize>) {
    let mut loop_by_header = BTreeMap::new();
    let mut loop_by_block = BTreeMap::new();
    for (index, loop_info) in loops.iter().enumerate() {
        if let Some(header) = loop_info.header {
            loop_by_header.insert(header, index);
        }
        for block in &loop_info.blocks {
            loop_by_block.entry(*block).or_insert(index);
        }
    }
    (loop_by_header, loop_by_block)
}

pub fn verify_region_tree(
    tree: &RegionTree,
    graph: &GraphFunction,
    ssa: &SsaFunction,
) -> Result<(), RegionVerifyError> {
    if tree.root.0 >= tree.regions.len() {
        return Err(RegionVerifyError::new("region root is out of range"));
    }

    for (index, node) in tree.regions.iter().enumerate() {
        if node.id != RegionId(index) {
            return Err(RegionVerifyError::new(format!(
                "region at index {index} has id {}",
                node.id.0
            )));
        }
        verify_region(&node.kind, tree, graph, ssa)?;
    }

    Ok(())
}

fn verify_region(
    region: &Region,
    tree: &RegionTree,
    graph: &GraphFunction,
    ssa: &SsaFunction,
) -> Result<(), RegionVerifyError> {
    match region {
        Region::Sequence(items) => {
            for item in items {
                verify_region_id(*item, tree)?;
            }
        }
        Region::Basic(block) => {
            verify_block(*block, graph)?;
        }
        Region::If {
            condition_block,
            condition,
            then_region,
            else_region,
            join,
            join_params,
            ..
        } => {
            verify_block(*condition_block, graph)?;
            verify_value(*condition, ssa)?;
            verify_region_id(*then_region, tree)?;
            if let Some(else_region) = else_region {
                verify_region_id(*else_region, tree)?;
            }
            verify_block(*join, graph)?;
            for param in join_params {
                verify_value(*param, ssa)?;
            }
        }
        Region::Loop {
            header,
            body,
            exits,
            ..
        } => {
            verify_block(*header, graph)?;
            verify_region_id(*body, tree)?;
            for exit in exits {
                verify_block(exit.from, graph)?;
                verify_block(exit.to, graph)?;
            }
        }
        Region::RepeatUntil {
            condition,
            header,
            condition_block,
            body,
            exit,
            ..
        } => {
            verify_value(*condition, ssa)?;
            verify_block(*header, graph)?;
            verify_block(*condition_block, graph)?;
            verify_region_id(*body, tree)?;
            verify_block(*exit, graph)?;
        }
        Region::NumericFor {
            header,
            body,
            exits,
            ..
        } => {
            verify_block(*header, graph)?;
            verify_region_id(*body, tree)?;
            for exit in exits {
                verify_block(exit.from, graph)?;
                verify_block(exit.to, graph)?;
            }
        }
        Region::GenericFor {
            header,
            body,
            exits,
            ..
        } => {
            verify_block(*header, graph)?;
            verify_region_id(*body, tree)?;
            for exit in exits {
                verify_block(exit.from, graph)?;
                verify_block(exit.to, graph)?;
            }
        }
        Region::BreakIf {
            condition,
            from,
            to,
            ..
        } => {
            verify_value(*condition, ssa)?;
            verify_block(*from, graph)?;
            verify_block(*to, graph)?;
        }
        Region::BreakWith {
            condition,
            body,
            from,
            to,
            ..
        } => {
            verify_value(*condition, ssa)?;
            verify_region_id(*body, tree)?;
            verify_block(*from, graph)?;
            verify_block(*to, graph)?;
        }
        Region::Fallback { blocks, .. } => {
            if blocks.is_empty() {
                return Err(RegionVerifyError::new("fallback region has no blocks"));
            }
            for block in blocks {
                verify_block(*block, graph)?;
            }
        }
    }
    Ok(())
}

fn verify_region_id(id: RegionId, tree: &RegionTree) -> Result<(), RegionVerifyError> {
    if id.0 >= tree.regions.len() {
        return Err(RegionVerifyError::new(format!(
            "region {} is out of range",
            id.0
        )));
    }
    Ok(())
}

fn verify_block(block: BlockId, graph: &GraphFunction) -> Result<(), RegionVerifyError> {
    if graph.node(block).is_none() {
        return Err(RegionVerifyError::new(format!(
            "block {} is not in graph",
            block.0
        )));
    }
    Ok(())
}

fn verify_value(value: SsaValueId, ssa: &SsaFunction) -> Result<(), RegionVerifyError> {
    if value.0 >= ssa.values.len() {
        return Err(RegionVerifyError::new(format!(
            "SSA value {} is out of range",
            value.0
        )));
    }
    Ok(())
}

struct RegionBuilder<'a> {
    function: &'a MirFunction,
    graph: &'a GraphFunction,
    ssa: &'a SsaFunction,
    regions: Vec<RegionNode>,
    top_level_seen: BTreeSet<BlockId>,
    loop_by_header: BTreeMap<BlockId, usize>,
    loop_by_block: BTreeMap<BlockId, usize>,
}

impl RegionBuilder<'_> {
    fn recover(&mut self) -> RegionTree {
        let mut items = Vec::new();
        let loops = self.graph.loops.loops.clone();
        let mut emitted_loops = BTreeSet::new();

        for block_id in self.graph.rpo.clone() {
            if self.top_level_seen.contains(&block_id) || self.is_synthetic_exit(block_id) {
                continue;
            }

            if let Some(loop_index) = self.loop_by_header.get(&block_id).copied() {
                if emitted_loops.insert(loop_index) {
                    let region = self.loop_region(&loops[loop_index]);
                    items.push(region);
                    self.mark_top_level_loop_region(&loops[loop_index], region);
                }
            } else if let Some(loop_index) = self.loop_by_block.get(&block_id).copied()
                && loops[loop_index].header.is_some()
            {
                continue;
            } else if let Some(loop_index) = self.loop_by_block.get(&block_id).copied() {
                if emitted_loops.insert(loop_index) {
                    let region = self.loop_region(&loops[loop_index]);
                    items.push(region);
                    self.mark_top_level_loop_region(&loops[loop_index], region);
                }
            } else if let Some(region) = self.if_region(block_id) {
                items.push(region);
                self.top_level_seen
                    .extend(self.region_covered_blocks(region));
                self.top_level_seen.insert(block_id);
            } else if self.is_unknown_control(block_id) {
                items.push(self.push_region(
                    Region::Fallback {
                        blocks: vec![block_id],
                        reason: "unknown control".to_string(),
                    },
                    RegionProofKind::LocalFallback,
                ));
                self.top_level_seen.insert(block_id);
            } else if self.has_payload(block_id) {
                items.push(self.push_region(Region::Basic(block_id), RegionProofKind::Graph));
                self.top_level_seen.insert(block_id);
            }
        }

        for (index, loop_info) in loops.iter().enumerate() {
            if loop_info
                .header
                .is_some_and(|header| self.top_level_seen.contains(&header))
            {
                emitted_loops.insert(index);
                continue;
            }
            if loop_info
                .blocks
                .iter()
                .all(|block| self.top_level_seen.contains(block))
            {
                emitted_loops.insert(index);
                continue;
            }
            if emitted_loops.insert(index) {
                let region = self.loop_region(loop_info);
                items.push(region);
                self.mark_top_level_loop_region(loop_info, region);
            }
        }

        let root = self.push_region(Region::Sequence(items), RegionProofKind::Synthetic);
        RegionTree {
            proto: self.function.proto,
            root,
            regions: std::mem::take(&mut self.regions),
        }
    }

    fn loop_region(&mut self, loop_info: &LoopInfo) -> RegionId {
        if loop_info.irreducible {
            self.push_region(
                Region::Fallback {
                    blocks: loop_info.blocks.clone(),
                    reason: "irreducible loop".to_string(),
                },
                RegionProofKind::LocalFallback,
            )
        } else if let Some(header) = loop_info.header {
            if let Some((generic_header, base, vars)) = self.generic_for_header(loop_info) {
                let body = if loop_info.blocks.len() == 1 && loop_info.blocks[0] == generic_header {
                    self.push_region(Region::Basic(generic_header), RegionProofKind::Graph)
                } else {
                    self.loop_body_region(&loop_info.blocks, generic_header)
                };
                let exits = self.loop_exits(&loop_info.blocks);
                self.push_region(
                    Region::GenericFor {
                        base,
                        vars,
                        header: generic_header,
                        body,
                        exits,
                    },
                    RegionProofKind::LoopForest,
                )
            } else if let Some((numeric_header, base)) = self.numeric_for_header(loop_info) {
                let body = if loop_info.blocks.len() == 1 && loop_info.blocks[0] == numeric_header {
                    self.push_region(Region::Basic(numeric_header), RegionProofKind::Graph)
                } else {
                    self.loop_body_region(&loop_info.blocks, numeric_header)
                };
                let exits = self.loop_exits(&loop_info.blocks);
                self.push_region(
                    Region::NumericFor {
                        base,
                        header: numeric_header,
                        body,
                        exits,
                    },
                    RegionProofKind::LoopForest,
                )
            } else if let Some((condition_block, condition, condition_true_exits, exit)) =
                self.repeat_until_latch(&loop_info.blocks, header)
            {
                let body = self.repeat_body_region(&loop_info.blocks, condition_block);
                self.push_region(
                    Region::RepeatUntil {
                        condition,
                        condition_true_exits,
                        header,
                        condition_block,
                        body,
                        exit,
                    },
                    RegionProofKind::LoopForest,
                )
            } else {
                let body = self.loop_body_region(&loop_info.blocks, header);
                let exits = self.loop_exits(&loop_info.blocks);
                self.push_region(
                    Region::Loop {
                        kind: LoopRegionKind::Natural,
                        header,
                        body,
                        exits,
                    },
                    RegionProofKind::LoopForest,
                )
            }
        } else {
            self.push_region(
                Region::Fallback {
                    blocks: loop_info.blocks.clone(),
                    reason: "loop without unique header".to_string(),
                },
                RegionProofKind::LocalFallback,
            )
        }
    }

    fn loop_body_region(&mut self, blocks: &[BlockId], header: BlockId) -> RegionId {
        let loop_blocks: BTreeSet<_> = blocks.iter().copied().collect();
        let mut items = Vec::new();
        let mut seen = BTreeSet::new();
        for block in self.loop_body_order(blocks, header, &loop_blocks) {
            if block == header || seen.contains(&block) {
                continue;
            }
            if let Some(region) = self.region_sequence_until(block, header, &loop_blocks, &mut seen)
            {
                items.push(region);
            }
        }
        self.sequence_region(items, RegionProofKind::Synthetic)
    }

    fn loop_body_order(
        &self,
        blocks: &[BlockId],
        header: BlockId,
        loop_blocks: &BTreeSet<BlockId>,
    ) -> Vec<BlockId> {
        let mut ordered = Vec::new();
        if let Some(node) = self.graph.node(header) {
            for edge_id in &node.successors {
                let target = self.graph.edge(*edge_id).to;
                if target != header && loop_blocks.contains(&target) && !ordered.contains(&target) {
                    ordered.push(target);
                }
            }
        }
        for block in blocks {
            if !ordered.contains(block) {
                ordered.push(*block);
            }
        }
        ordered
    }

    fn numeric_for_header(&self, loop_info: &LoopInfo) -> Option<(BlockId, Slot)> {
        let mut candidate = None;
        for block_id in self.top_level_loop_blocks(loop_info) {
            let Some(block) = self.function.blocks.get(block_id.0) else {
                continue;
            };
            for inst in &block.instructions {
                if let MirOp::NumericForStep { base } = inst.op
                    && candidate.replace((block_id, base)).is_some()
                {
                    return None;
                }
            }
        }
        candidate
    }

    fn generic_for_header(&self, loop_info: &LoopInfo) -> Option<(BlockId, Slot, u16)> {
        let mut candidate = None;
        for block_id in self.top_level_loop_blocks(loop_info) {
            let Some(block) = self.function.blocks.get(block_id.0) else {
                continue;
            };
            for inst in &block.instructions {
                if let MirOp::GenericForStep { base, vars } = inst.op
                    && candidate.replace((block_id, base, vars)).is_some()
                {
                    return None;
                }
            }
        }
        candidate
    }

    fn top_level_loop_blocks(&self, loop_info: &LoopInfo) -> BTreeSet<BlockId> {
        let mut blocks = loop_info.blocks.iter().copied().collect::<BTreeSet<_>>();
        for child in &self.graph.loops.loops {
            if child.blocks.len() >= loop_info.blocks.len() {
                continue;
            }
            if child.blocks.iter().all(|block| blocks.contains(block)) {
                for block in &child.blocks {
                    blocks.remove(block);
                }
            }
        }
        blocks
    }

    fn repeat_until_latch(
        &self,
        blocks: &[BlockId],
        header: BlockId,
    ) -> Option<(BlockId, SsaValueId, bool, BlockId)> {
        let loop_blocks: BTreeSet<_> = blocks.iter().copied().collect();
        for block_id in blocks {
            if *block_id == header {
                continue;
            }
            let block = self.ssa.block(*block_id)?;
            let SsaTerminator::Branch {
                condition,
                then_edge,
                else_edge,
            } = &block.terminator
            else {
                continue;
            };

            let then_back = then_edge.target == header;
            let else_back = else_edge.target == header;
            let then_exits = !loop_blocks.contains(&then_edge.target);
            let else_exits = !loop_blocks.contains(&else_edge.target);

            if then_exits && else_back {
                return Some((*block_id, *condition, true, then_edge.target));
            }
            if else_exits && then_back {
                return Some((*block_id, *condition, false, else_edge.target));
            }
        }
        None
    }

    fn repeat_body_region(&mut self, blocks: &[BlockId], condition_block: BlockId) -> RegionId {
        let loop_blocks: BTreeSet<_> = blocks.iter().copied().collect();
        let mut items = Vec::new();
        let mut seen = BTreeSet::new();
        for block in blocks {
            if *block == condition_block || seen.contains(block) {
                continue;
            }
            if let Some(region) =
                self.region_sequence_until(*block, condition_block, &loop_blocks, &mut seen)
            {
                items.push(region);
            }
        }
        self.sequence_region(items, RegionProofKind::Synthetic)
    }

    fn region_sequence_until(
        &mut self,
        start: BlockId,
        stop: BlockId,
        allowed: &BTreeSet<BlockId>,
        seen: &mut BTreeSet<BlockId>,
    ) -> Option<RegionId> {
        if start == stop || !allowed.contains(&start) || seen.contains(&start) {
            return None;
        }

        let mut items = Vec::new();
        let mut current = start;
        let mut guard = 0usize;
        while current != stop && allowed.contains(&current) && !seen.contains(&current) {
            guard += 1;
            if guard > allowed.len().saturating_add(1) {
                break;
            }

            let Some((region, next)) = self.region_at_block_until(current, stop, allowed, seen)
            else {
                break;
            };
            items.push(region);
            let Some(next) = next else {
                break;
            };
            if next == current {
                break;
            }
            current = next;
        }

        match items.as_slice() {
            [] => None,
            [single] => Some(*single),
            _ => Some(self.push_region(Region::Sequence(items), RegionProofKind::Synthetic)),
        }
    }

    fn region_at_block_until(
        &mut self,
        block_id: BlockId,
        stop: BlockId,
        allowed: &BTreeSet<BlockId>,
        seen: &mut BTreeSet<BlockId>,
    ) -> Option<(RegionId, Option<BlockId>)> {
        if block_id == stop || !allowed.contains(&block_id) || seen.contains(&block_id) {
            return None;
        }

        if let Some((region, next)) = self.loop_region_with_next(block_id, stop, allowed) {
            let loop_index = self.loop_by_header.get(&block_id).copied()?;
            seen.extend(self.graph.loops.loops[loop_index].blocks.iter().copied());
            seen.extend(self.region_covered_blocks(region));
            return Some((region, next));
        }

        if let Some((region, next)) = self.break_if_region_with_next(block_id, allowed, seen) {
            seen.insert(block_id);
            return Some((region, next));
        }

        if let Some((region, join)) = self.if_region_until(block_id, Some(stop), allowed, seen) {
            seen.insert(block_id);
            let next = (join != stop && allowed.contains(&join)).then_some(join);
            return Some((region, next));
        }

        if self.is_unknown_control(block_id) {
            seen.insert(block_id);
            let region = self.push_region(
                Region::Fallback {
                    blocks: vec![block_id],
                    reason: "unknown control in loop".to_string(),
                },
                RegionProofKind::LocalFallback,
            );
            return Some((region, self.single_successor_in_allowed(block_id, allowed)));
        }

        if self.has_payload(block_id) {
            seen.insert(block_id);
            let region = self.push_region(Region::Basic(block_id), RegionProofKind::Graph);
            return Some((region, self.single_successor_in_allowed(block_id, allowed)));
        }

        seen.insert(block_id);
        self.single_successor_in_allowed(block_id, allowed)
            .and_then(|next| self.region_at_block_until(next, stop, allowed, seen))
    }

    fn loop_region_with_next(
        &mut self,
        block_id: BlockId,
        stop: BlockId,
        allowed: &BTreeSet<BlockId>,
    ) -> Option<(RegionId, Option<BlockId>)> {
        let loop_index = self.loop_by_header.get(&block_id).copied()?;
        let loop_info = self.graph.loops.loops.get(loop_index)?.clone();
        if !loop_info.blocks.iter().all(|block| allowed.contains(block)) {
            return None;
        }
        if loop_info.blocks.len() == allowed.len() {
            return None;
        }

        let mut nexts = BTreeSet::new();
        for exit in self.loop_exits(&loop_info.blocks) {
            let target = self.transparent_exit_target(exit.to, stop, allowed);
            if target != stop && allowed.contains(&target) {
                nexts.insert(target);
            }
        }
        let next = match nexts.len() {
            0 => None,
            1 => nexts.iter().next().copied(),
            _ => return None,
        };

        Some((self.loop_region(&loop_info), next))
    }

    fn transparent_exit_target(
        &self,
        target: BlockId,
        stop: BlockId,
        allowed: &BTreeSet<BlockId>,
    ) -> BlockId {
        let mut current = target;
        let mut visited = BTreeSet::new();
        while current != stop && allowed.contains(&current) && visited.insert(current) {
            let Some(block) = self.function.blocks.get(current.0) else {
                break;
            };
            if !block.instructions.is_empty() {
                break;
            }
            let Some(MirTerminator::Goto(edge)) = &block.terminator else {
                break;
            };
            current = edge.target;
        }
        current
    }

    fn break_if_region_with_next(
        &mut self,
        block_id: BlockId,
        loop_blocks: &BTreeSet<BlockId>,
        seen: &mut BTreeSet<BlockId>,
    ) -> Option<(RegionId, Option<BlockId>)> {
        let block = self.ssa.block(block_id)?;
        let SsaTerminator::Branch {
            condition,
            then_edge,
            else_edge,
        } = &block.terminator
        else {
            return None;
        };

        let then_exits_loop = !loop_blocks.contains(&then_edge.target);
        let else_exits_loop = !loop_blocks.contains(&else_edge.target);
        if then_exits_loop == else_exits_loop {
            return None;
        }

        let (to, next) = if then_exits_loop {
            (then_edge.target, Some(else_edge.target))
        } else {
            (else_edge.target, Some(then_edge.target))
        };
        let region = if let Some(body) = self.break_payload_region(block_id, to, loop_blocks, seen)
        {
            self.push_region(
                Region::BreakWith {
                    condition: *condition,
                    break_when_true: then_exits_loop,
                    body,
                    from: block_id,
                    to,
                },
                RegionProofKind::LoopForest,
            )
        } else {
            self.push_region(
                Region::BreakIf {
                    condition: *condition,
                    break_when_true: then_exits_loop,
                    from: block_id,
                    to,
                },
                RegionProofKind::LoopForest,
            )
        };
        Some((region, next.filter(|target| loop_blocks.contains(target))))
    }

    fn break_payload_region(
        &mut self,
        from: BlockId,
        target: BlockId,
        loop_blocks: &BTreeSet<BlockId>,
        seen: &mut BTreeSet<BlockId>,
    ) -> Option<RegionId> {
        if !self.single_entry_from(target, from) {
            return None;
        }

        let join = self.break_payload_join(target, loop_blocks)?;
        let allowed = self.break_payload_allowed_blocks(target, join, loop_blocks);
        self.region_sequence_until(target, join, &allowed, seen)
    }

    fn break_payload_join(
        &self,
        target: BlockId,
        loop_blocks: &BTreeSet<BlockId>,
    ) -> Option<BlockId> {
        let exit_targets = self.loop_exit_targets(loop_blocks);
        self.graph
            .postdominators
            .immediate_dominator(target)
            .filter(|join| self.is_break_payload_join(target, *join, loop_blocks, &exit_targets))
            .or_else(|| {
                let next = self.single_successor_outside_loop(target, loop_blocks)?;
                self.is_break_payload_join(target, next, loop_blocks, &exit_targets)
                    .then_some(next)
            })
    }

    fn is_break_payload_join(
        &self,
        target: BlockId,
        join: BlockId,
        loop_blocks: &BTreeSet<BlockId>,
        exit_targets: &BTreeSet<BlockId>,
    ) -> bool {
        !loop_blocks.contains(&join)
            && (exit_targets.contains(&join) || self.has_predecessor_not_dominated_by(target, join))
    }

    fn has_predecessor_not_dominated_by(&self, dominator: BlockId, block_id: BlockId) -> bool {
        self.graph.node(block_id).is_some_and(|node| {
            node.predecessors.iter().any(|edge_id| {
                let predecessor = self.graph.edge(*edge_id).from;
                predecessor != dominator && !self.graph.dominators.dominates(dominator, predecessor)
            })
        })
    }

    fn break_payload_allowed_blocks(
        &self,
        target: BlockId,
        join: BlockId,
        loop_blocks: &BTreeSet<BlockId>,
    ) -> BTreeSet<BlockId> {
        self.graph
            .nodes
            .iter()
            .map(|node| node.id)
            .filter(|block| {
                *block == join
                    || (!loop_blocks.contains(block)
                        && self.graph.dominators.dominates(target, *block)
                        && self.graph.postdominators.dominates(join, *block))
            })
            .collect()
    }

    fn single_entry_from(&self, block_id: BlockId, predecessor: BlockId) -> bool {
        self.graph.node(block_id).is_some_and(|node| {
            !node.predecessors.is_empty()
                && node
                    .predecessors
                    .iter()
                    .all(|edge_id| self.graph.edge(*edge_id).from == predecessor)
        })
    }

    fn loop_exit_targets(&self, loop_blocks: &BTreeSet<BlockId>) -> BTreeSet<BlockId> {
        let mut targets = BTreeSet::new();
        for block in loop_blocks {
            if let Some(node) = self.graph.node(*block) {
                for edge_id in &node.successors {
                    let target = self.graph.edge(*edge_id).to;
                    if !loop_blocks.contains(&target) {
                        targets.insert(target);
                    }
                }
            }
        }
        targets
    }

    fn single_successor_outside_loop(
        &self,
        block_id: BlockId,
        loop_blocks: &BTreeSet<BlockId>,
    ) -> Option<BlockId> {
        let node = self.graph.node(block_id)?;
        let mut successors = node
            .successors
            .iter()
            .map(|edge_id| self.graph.edge(*edge_id).to)
            .filter(|target| !loop_blocks.contains(target));
        let first = successors.next()?;
        successors.next().is_none().then_some(first)
    }

    fn if_region_until(
        &mut self,
        block_id: BlockId,
        stop: Option<BlockId>,
        allowed: &BTreeSet<BlockId>,
        seen: &mut BTreeSet<BlockId>,
    ) -> Option<(RegionId, BlockId)> {
        let block = self.ssa.block(block_id)?;
        let SsaTerminator::Branch {
            condition,
            then_edge,
            else_edge,
        } = &block.terminator
        else {
            return None;
        };
        let join = self
            .local_diamond_join(block_id, allowed)
            .filter(|join| {
                self.if_join_stays_before_stop(
                    then_edge.target,
                    else_edge.target,
                    *join,
                    stop,
                    allowed,
                )
            })
            .or_else(|| {
                self.graph
                    .postdominators
                    .immediate_dominator(block_id)
                    .filter(|join| allowed.contains(join))
                    .filter(|join| {
                        self.if_join_stays_before_stop(
                            then_edge.target,
                            else_edge.target,
                            *join,
                            stop,
                            allowed,
                        )
                    })
            })
            .or_else(|| {
                let stop = stop?;
                (allowed.contains(&stop)
                    && stop != block_id
                    && (self.can_reach_within_allowed(then_edge.target, stop, allowed)
                        || self.can_reach_within_allowed(else_edge.target, stop, allowed)))
                .then_some(stop)
            })?;
        if then_edge.target == join && else_edge.target == join {
            return None;
        }

        let mut then_seen = seen.clone();
        let mut else_seen = seen.clone();
        let (condition_true_enters_then, then_region, else_region) = if then_edge.target == join {
            (
                false,
                self.region_sequence_or_empty_until(
                    else_edge.target,
                    join,
                    allowed,
                    &mut else_seen,
                ),
                None,
            )
        } else if else_edge.target == join {
            (
                true,
                self.region_sequence_or_empty_until(
                    then_edge.target,
                    join,
                    allowed,
                    &mut then_seen,
                ),
                None,
            )
        } else {
            (
                true,
                self.region_sequence_or_empty_until(
                    then_edge.target,
                    join,
                    allowed,
                    &mut then_seen,
                ),
                Some(self.region_sequence_or_empty_until(
                    else_edge.target,
                    join,
                    allowed,
                    &mut else_seen,
                )),
            )
        };
        seen.extend(then_seen);
        seen.extend(else_seen);
        let join_params = self
            .ssa
            .block(join)
            .map(|block| block.params.iter().map(|param| param.value).collect())
            .unwrap_or_default();
        let region = self.push_region(
            Region::If {
                condition_block: block_id,
                condition: *condition,
                condition_true_enters_then,
                then_region,
                else_region,
                join,
                join_params,
            },
            RegionProofKind::SsaJoin,
        );
        Some((region, join))
    }

    fn region_sequence_or_empty_until(
        &mut self,
        start: BlockId,
        stop: BlockId,
        allowed: &BTreeSet<BlockId>,
        seen: &mut BTreeSet<BlockId>,
    ) -> RegionId {
        self.region_sequence_until(start, stop, allowed, seen)
            .unwrap_or_else(|| {
                self.push_region(Region::Sequence(Vec::new()), RegionProofKind::Synthetic)
            })
    }

    fn local_diamond_join(
        &self,
        block_id: BlockId,
        allowed: &BTreeSet<BlockId>,
    ) -> Option<BlockId> {
        let block = self.ssa.block(block_id)?;
        let SsaTerminator::Branch {
            then_edge,
            else_edge,
            ..
        } = &block.terminator
        else {
            return None;
        };
        let then_next = self.single_successor_in_allowed(then_edge.target, allowed)?;
        let else_next = self.single_successor_in_allowed(else_edge.target, allowed)?;
        (then_next == else_next).then_some(then_next)
    }

    fn single_successor_in_allowed(
        &self,
        block_id: BlockId,
        allowed: &BTreeSet<BlockId>,
    ) -> Option<BlockId> {
        let node = self.graph.node(block_id)?;
        let mut successors = node
            .successors
            .iter()
            .map(|edge_id| self.graph.edge(*edge_id).to)
            .filter(|target| allowed.contains(target));
        let first = successors.next()?;
        successors.next().is_none().then_some(first)
    }

    fn loop_exits(&self, blocks: &[BlockId]) -> Vec<LoopExit> {
        let loop_blocks: BTreeSet<_> = blocks.iter().copied().collect();
        let mut exits = Vec::new();
        for block in blocks {
            if let Some(node) = self.graph.node(*block) {
                for edge_id in &node.successors {
                    let edge = self.graph.edge(*edge_id);
                    if !loop_blocks.contains(&edge.to) {
                        exits.push(LoopExit {
                            from: edge.from,
                            to: edge.to,
                        });
                    }
                }
            }
        }
        exits
    }

    fn if_region(&mut self, block_id: BlockId) -> Option<RegionId> {
        let allowed = self
            .graph
            .nodes
            .iter()
            .map(|node| node.id)
            .collect::<BTreeSet<_>>();
        let mut seen = BTreeSet::new();
        self.if_region_until(block_id, None, &allowed, &mut seen)
            .map(|(region, _join)| region)
    }

    fn if_join_stays_before_stop(
        &self,
        then_target: BlockId,
        else_target: BlockId,
        join: BlockId,
        stop: Option<BlockId>,
        allowed: &BTreeSet<BlockId>,
    ) -> bool {
        let Some(stop) = stop else {
            return true;
        };
        if join == stop {
            return true;
        }
        !self.can_reach_target_before_block(then_target, stop, join, allowed)
            && !self.can_reach_target_before_block(else_target, stop, join, allowed)
    }

    fn can_reach_target_before_block(
        &self,
        start: BlockId,
        target: BlockId,
        barrier: BlockId,
        allowed: &BTreeSet<BlockId>,
    ) -> bool {
        let mut stack = vec![start];
        let mut visited = BTreeSet::new();
        while let Some(block) = stack.pop() {
            if block == barrier {
                continue;
            }
            if block == target {
                return true;
            }
            if !allowed.contains(&block) || !visited.insert(block) {
                continue;
            }
            if let Some(node) = self.graph.node(block) {
                stack.extend(
                    node.successors
                        .iter()
                        .map(|edge_id| self.graph.edge(*edge_id).to),
                );
            }
        }
        false
    }

    fn can_reach_within_allowed(
        &self,
        start: BlockId,
        target: BlockId,
        allowed: &BTreeSet<BlockId>,
    ) -> bool {
        let mut stack = vec![start];
        let mut visited = BTreeSet::new();
        while let Some(block) = stack.pop() {
            if block == target {
                return true;
            }
            if !allowed.contains(&block) || !visited.insert(block) {
                continue;
            }
            if let Some(node) = self.graph.node(block) {
                stack.extend(
                    node.successors
                        .iter()
                        .map(|edge_id| self.graph.edge(*edge_id).to),
                );
            }
        }
        false
    }

    fn region_covered_blocks(&self, region: RegionId) -> BTreeSet<BlockId> {
        let Some(node) = self.regions.get(region.0) else {
            return BTreeSet::new();
        };
        match &node.kind {
            Region::Sequence(items) => items
                .iter()
                .flat_map(|item| self.region_covered_blocks(*item))
                .collect(),
            Region::Basic(block) => BTreeSet::from([*block]),
            Region::If {
                condition_block,
                then_region,
                else_region,
                ..
            } => {
                let mut blocks = BTreeSet::from([*condition_block]);
                blocks.extend(self.region_covered_blocks(*then_region));
                if let Some(else_region) = else_region {
                    blocks.extend(self.region_covered_blocks(*else_region));
                }
                blocks
            }
            Region::Loop { header, body, .. } => {
                let mut blocks = BTreeSet::from([*header]);
                blocks.extend(self.region_covered_blocks(*body));
                blocks
            }
            Region::RepeatUntil {
                header,
                condition_block,
                body,
                ..
            } => {
                let mut blocks = BTreeSet::from([*header, *condition_block]);
                blocks.extend(self.region_covered_blocks(*body));
                blocks
            }
            Region::NumericFor { header, body, .. } | Region::GenericFor { header, body, .. } => {
                let mut blocks = BTreeSet::from([*header]);
                blocks.extend(self.region_covered_blocks(*body));
                blocks
            }
            Region::BreakIf { from, .. } => BTreeSet::from([*from]),
            Region::BreakWith { from, body, .. } => {
                let mut blocks = BTreeSet::from([*from]);
                blocks.extend(self.region_covered_blocks(*body));
                blocks
            }
            Region::Fallback { blocks, .. } => blocks.iter().copied().collect(),
        }
    }

    fn is_unknown_control(&self, block_id: BlockId) -> bool {
        self.ssa.block(block_id).is_some_and(|block| {
            matches!(block.terminator, SsaTerminator::UnknownControl { .. })
                || self.graph.node(block_id).is_some_and(|node| {
                    node.successors.iter().any(|edge_id| {
                        matches!(
                            self.graph.edge(*edge_id).kind,
                            GraphEdgeKind::UnknownExit | GraphEdgeKind::UnknownSuccessor
                        )
                    })
                })
        })
    }

    fn has_payload(&self, block_id: BlockId) -> bool {
        self.function.blocks.get(block_id.0).is_some_and(|block| {
            !block.instructions.is_empty()
                || matches!(block.terminator, Some(MirTerminator::Return { .. }))
        })
    }

    fn is_synthetic_exit(&self, block_id: BlockId) -> bool {
        (block_id == self.graph.normal_exit || Some(block_id) == self.graph.unknown_exit)
            && block_id != self.function.entry
            && self
                .function
                .blocks
                .get(block_id.0)
                .is_none_or(|block| block.instructions.is_empty())
    }

    fn push_region(&mut self, kind: Region, proof: RegionProofKind) -> RegionId {
        let id = RegionId(self.regions.len());
        self.regions.push(RegionNode {
            id,
            kind,
            proof: RegionProof { kind: proof },
        });
        id
    }

    fn sequence_region(&mut self, items: Vec<RegionId>, proof: RegionProofKind) -> RegionId {
        match items.as_slice() {
            [single] => *single,
            _ => self.push_region(Region::Sequence(items), proof),
        }
    }

    fn mark_top_level_loop_region(&mut self, loop_info: &LoopInfo, region: RegionId) {
        self.top_level_seen.extend(loop_info.blocks.iter().copied());
        let covered = self.region_covered_blocks(region);
        self.top_level_seen.extend(covered);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luna_base::ids::{InstId, ProtoId};
    use luna_base::origin::Origin;
    use luna_graph::build_graph;
    use luna_mir::{
        BinaryOp, BlockId, MirEdge, MirFunction, MirFunctionBuilder, MirInst, MirOp, MirTerminator,
        MirValue, PackUse, Primitive, Slot,
    };
    use luna_ssa::build_ssa;

    #[test]
    fn two_sequential_if_regions_recover_as_sequence() {
        let function = two_diamonds();
        let graph = build_graph(&function).expect("graph should build");
        let ssa = build_ssa(&function, &graph)
            .into_artifact()
            .expect("SSA should build");

        let tree = recover_regions(&function, &graph, &ssa)
            .into_artifact()
            .expect("regions should recover");

        let Region::Sequence(items) = tree.root_region() else {
            panic!("root should be a sequence");
        };
        let if_count = items
            .iter()
            .filter(|region| matches!(tree.region(**region), Region::If { .. }))
            .count();
        assert_eq!(if_count, 2);
        assert!(verify_region_tree(&tree, &graph, &ssa).is_ok());
    }

    #[test]
    fn nested_if_inside_loop_recovers_recursively() {
        let function = loop_with_inner_if();
        let graph = build_graph(&function).expect("graph should build");
        let ssa = build_ssa(&function, &graph)
            .into_artifact()
            .expect("SSA should build");

        let tree = recover_regions(&function, &graph, &ssa)
            .into_artifact()
            .expect("regions should recover");

        let loop_region = tree
            .regions
            .iter()
            .find(|region| matches!(region.kind, Region::Loop { .. }))
            .expect("loop region should exist");
        let Region::Loop { body, .. } = &loop_region.kind else {
            unreachable!();
        };
        let Region::Sequence(body_items) = tree.region(*body) else {
            panic!("loop body should be a sequence");
        };
        assert!(
            body_items
                .iter()
                .any(|region| region_contains_if(&tree, *region))
        );
        assert!(verify_region_tree(&tree, &graph, &ssa).is_ok());
    }

    #[test]
    fn loop_in_if_branch_survives_empty_exit_block_to_join() {
        let function = if_branch_with_inner_loop_and_empty_exit();
        let entry = function.entry;
        let graph = build_graph(&function).expect("graph should build");
        let ssa = build_ssa(&function, &graph)
            .into_artifact()
            .expect("SSA should build");

        let tree = recover_regions(&function, &graph, &ssa)
            .into_artifact()
            .expect("regions should recover");

        let then_region = tree
            .regions
            .iter()
            .find_map(|region| match &region.kind {
                Region::If {
                    condition_block,
                    then_region,
                    ..
                } if *condition_block == entry => Some(*then_region),
                _ => None,
            })
            .expect("entry if region should exist");
        assert!(region_contains_loop(&tree, then_region));

        let Region::Sequence(items) = tree.root_region() else {
            panic!("root should be a sequence");
        };
        assert!(
            !items
                .iter()
                .any(|region| matches!(tree.region(*region), Region::Loop { .. }))
        );
        assert!(verify_region_tree(&tree, &graph, &ssa).is_ok());
    }

    #[test]
    fn break_branch_payload_stays_inside_loop_region() {
        let (function, break_branch, payload) = loop_with_break_payload();
        let graph = build_graph(&function).expect("graph should build");
        let ssa = build_ssa(&function, &graph)
            .into_artifact()
            .expect("SSA should build");

        let tree = recover_regions(&function, &graph, &ssa)
            .into_artifact()
            .expect("regions should recover");

        let body = tree
            .regions
            .iter()
            .find_map(|region| match &region.kind {
                Region::BreakWith { from, to, body, .. }
                    if *from == break_branch && *to == payload =>
                {
                    Some(*body)
                }
                _ => None,
            })
            .expect("break payload should be represented inside the loop");
        assert!(matches!(tree.region(body), Region::Basic(block) if *block == payload));

        let Region::Sequence(items) = tree.root_region() else {
            panic!("root should be a sequence");
        };
        assert!(!items.iter().any(
            |region| matches!(tree.region(*region), Region::Basic(block) if *block == payload)
        ));
        assert!(verify_region_tree(&tree, &graph, &ssa).is_ok());
    }

    #[test]
    fn branch_that_reaches_loop_header_before_postdom_joins_at_header() {
        let (function, branch_block, header) = loop_with_continue_like_branch();
        let graph = build_graph(&function).expect("graph should build");
        let ssa = build_ssa(&function, &graph)
            .into_artifact()
            .expect("SSA should build");

        let tree = recover_regions(&function, &graph, &ssa)
            .into_artifact()
            .expect("regions should recover");

        let join = tree
            .regions
            .iter()
            .find_map(|region| match &region.kind {
                Region::If {
                    condition_block,
                    join,
                    ..
                } if *condition_block == branch_block => Some(*join),
                _ => None,
            })
            .expect("loop branch should recover as an if region");
        assert_eq!(join, header);
        assert!(verify_region_tree(&tree, &graph, &ssa).is_ok());
    }

    fn region_contains_if(tree: &RegionTree, region: RegionId) -> bool {
        match tree.region(region) {
            Region::If { .. } => true,
            Region::Sequence(items) => items.iter().any(|item| region_contains_if(tree, *item)),
            Region::Loop { body, .. }
            | Region::RepeatUntil { body, .. }
            | Region::NumericFor { body, .. }
            | Region::GenericFor { body, .. } => region_contains_if(tree, *body),
            Region::BreakWith { body, .. } => region_contains_if(tree, *body),
            Region::Basic(_) | Region::BreakIf { .. } | Region::Fallback { .. } => false,
        }
    }

    fn region_contains_loop(tree: &RegionTree, region: RegionId) -> bool {
        match tree.region(region) {
            Region::Loop { .. } | Region::NumericFor { .. } | Region::GenericFor { .. } => true,
            Region::If {
                then_region,
                else_region,
                ..
            } => {
                region_contains_loop(tree, *then_region)
                    || else_region
                        .is_some_and(|else_region| region_contains_loop(tree, else_region))
            }
            Region::Sequence(items) => items.iter().any(|item| region_contains_loop(tree, *item)),
            Region::RepeatUntil { body, .. } => region_contains_loop(tree, *body),
            Region::BreakWith { body, .. } => region_contains_loop(tree, *body),
            Region::Basic(_) | Region::BreakIf { .. } | Region::Fallback { .. } => false,
        }
    }

    #[test]
    fn unsupported_subregion_does_not_drop_outer_function() {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 1);
        let entry = builder.entry();
        let unknown = builder.push_block();
        builder
            .block_mut(entry)
            .instructions
            .push(assign_inst(0, Slot(0), 1));
        builder.block_mut(entry).terminator = Some(MirTerminator::Goto(edge(unknown)));
        builder.block_mut(unknown).terminator = Some(MirTerminator::UnknownControl {
            successors: Vec::new(),
            may_exit: true,
        });
        let mut function = builder.finish().expect("MIR should verify");
        function.unknown_exit = Some(function.normal_exit);
        let graph = build_graph(&function).expect("graph should build");
        let ssa = build_ssa(&function, &graph)
            .into_artifact()
            .expect("SSA should build");

        let tree = recover_regions(&function, &graph, &ssa)
            .into_artifact()
            .expect("regions should recover");

        let Region::Sequence(items) = tree.root_region() else {
            panic!("root should be a sequence");
        };
        assert!(items.iter().any(|region| matches!(
            tree.region(*region),
            Region::Fallback { reason, .. } if reason.contains("unknown control")
        )));
        assert!(items.iter().any(|region| matches!(
            tree.region(*region),
            Region::Basic(block) if *block == entry
        )));
    }

    #[test]
    fn short_circuit_uses_join_value_param_not_branch_assignment() {
        let function = single_diamond_with_join_param();
        let graph = build_graph(&function).expect("graph should build");
        let ssa = build_ssa(&function, &graph)
            .into_artifact()
            .expect("SSA should build");
        let join = BlockId(4);
        let join_param = ssa.block(join).unwrap().params[0].value;

        let tree = recover_regions(&function, &graph, &ssa)
            .into_artifact()
            .expect("regions should recover");

        let if_region = tree
            .regions
            .iter()
            .find_map(|region| match &region.kind {
                Region::If { join_params, .. } => Some(join_params),
                _ => None,
            })
            .expect("if region should exist");
        assert_eq!(if_region, &vec![join_param]);
    }

    #[test]
    fn return_block_marked_as_normal_exit_is_not_dropped() {
        let function = MirFunction {
            proto: ProtoId(0),
            register_count: 1,
            entry: BlockId(0),
            normal_exit: BlockId(0),
            unknown_exit: None,
            params: Vec::new(),
            captures: Vec::new(),
            blocks: vec![luna_mir::MirBlock {
                id: BlockId(0),
                params: Vec::new(),
                instructions: vec![assign_inst(0, Slot(0), 42)],
                terminator: Some(MirTerminator::Return {
                    values: PackUse::Explicit(vec![MirValue::Slot(Slot(0))]),
                }),
                origin: Origin::unknown(),
            }],
            packs: Vec::new(),
        };
        let graph = build_graph(&function).expect("graph should build");
        let ssa = build_ssa(&function, &graph)
            .into_artifact()
            .expect("SSA should build");

        let tree = recover_regions(&function, &graph, &ssa)
            .into_artifact()
            .expect("regions should recover");

        let Region::Sequence(items) = tree.root_region() else {
            panic!("root should be a sequence");
        };
        assert!(
            items
                .iter()
                .any(|region| matches!(tree.region(*region), Region::Basic(BlockId(0))))
        );
    }

    fn two_diamonds() -> MirFunction {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 1);
        let first = builder.entry();
        let first_then = builder.push_block();
        let first_else = builder.push_block();
        let second = builder.push_block();
        let second_then = builder.push_block();
        let second_else = builder.push_block();
        let join = builder.push_block();
        branch(&mut builder, first, first_then, first_else);
        goto(&mut builder, first_then, second);
        goto(&mut builder, first_else, second);
        branch(&mut builder, second, second_then, second_else);
        goto(&mut builder, second_then, join);
        goto(&mut builder, second_else, join);
        ret(&mut builder, join);
        builder.finish().expect("MIR should verify")
    }

    fn single_diamond_with_join_param() -> MirFunction {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 1);
        let entry = builder.entry();
        let then_block = builder.push_block();
        let else_block = builder.push_block();
        let join = builder.push_block();
        branch(&mut builder, entry, then_block, else_block);
        builder
            .block_mut(then_block)
            .instructions
            .push(assign_inst(0, Slot(0), 1));
        goto(&mut builder, then_block, join);
        builder
            .block_mut(else_block)
            .instructions
            .push(assign_inst(1, Slot(0), 2));
        goto(&mut builder, else_block, join);
        ret(&mut builder, join);
        builder.finish().expect("MIR should verify")
    }

    fn loop_with_inner_if() -> MirFunction {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 1);
        let entry = builder.entry();
        let header = builder.push_block();
        let body_branch = builder.push_block();
        let then_block = builder.push_block();
        let else_block = builder.push_block();
        let latch = builder.push_block();
        builder
            .block_mut(entry)
            .instructions
            .push(assign_inst(0, Slot(0), 0));
        goto(&mut builder, entry, header);
        branch_to_exit(&mut builder, header, body_branch);
        branch(&mut builder, body_branch, then_block, else_block);
        builder
            .block_mut(then_block)
            .instructions
            .push(assign_inst(1, Slot(0), 10));
        builder
            .block_mut(else_block)
            .instructions
            .push(assign_inst(2, Slot(0), 20));
        goto(&mut builder, then_block, latch);
        goto(&mut builder, else_block, latch);
        builder.block_mut(latch).instructions.push(MirInst {
            id: InstId(3),
            origin: Origin::unknown(),
            op: MirOp::Binary {
                op: BinaryOp::Add,
                dst: Slot(0),
                left: MirValue::Slot(Slot(0)),
                right: MirValue::Integer(1),
                effect: None,
            },
        });
        goto(&mut builder, latch, header);
        builder.finish().expect("MIR should verify")
    }

    fn if_branch_with_inner_loop_and_empty_exit() -> MirFunction {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 1);
        let entry = builder.entry();
        let join = builder.normal_exit();
        let prep = builder.push_block();
        let header = builder.push_block();
        let body = builder.push_block();
        let empty_exit = builder.push_block();

        branch(&mut builder, entry, prep, join);
        builder
            .block_mut(prep)
            .instructions
            .push(assign_inst(0, Slot(0), 1));
        goto(&mut builder, prep, header);
        branch(&mut builder, header, body, empty_exit);
        builder
            .block_mut(body)
            .instructions
            .push(assign_inst(1, Slot(0), 2));
        goto(&mut builder, body, header);
        goto(&mut builder, empty_exit, join);
        builder.finish().expect("MIR should verify")
    }

    fn loop_with_break_payload() -> (MirFunction, BlockId, BlockId) {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 1);
        let entry = builder.entry();
        let exit = builder.normal_exit();
        let header = builder.push_block();
        let break_branch = builder.push_block();
        let payload = builder.push_block();
        let latch = builder.push_block();

        builder
            .block_mut(entry)
            .instructions
            .push(assign_inst(0, Slot(0), 1));
        goto(&mut builder, entry, header);
        branch_to_exit(&mut builder, header, break_branch);
        branch(&mut builder, break_branch, payload, latch);
        builder
            .block_mut(payload)
            .instructions
            .push(assign_inst(1, Slot(0), 2));
        goto(&mut builder, payload, exit);
        builder
            .block_mut(latch)
            .instructions
            .push(assign_inst(2, Slot(0), 3));
        goto(&mut builder, latch, header);

        (
            builder.finish().expect("MIR should verify"),
            break_branch,
            payload,
        )
    }

    fn loop_with_continue_like_branch() -> (MirFunction, BlockId, BlockId) {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 1);
        let entry = builder.entry();
        let exit = builder.normal_exit();
        let header = builder.push_block();
        let branch_block = builder.push_block();
        let continue_payload = builder.push_block();
        let break_check = builder.push_block();
        let fallthrough_payload = builder.push_block();

        goto(&mut builder, entry, header);
        branch_to_exit(&mut builder, header, branch_block);
        branch(&mut builder, branch_block, continue_payload, break_check);
        builder
            .block_mut(continue_payload)
            .instructions
            .push(assign_inst(0, Slot(0), 1));
        goto(&mut builder, continue_payload, header);
        branch(&mut builder, break_check, exit, fallthrough_payload);
        builder
            .block_mut(fallthrough_payload)
            .instructions
            .push(assign_inst(1, Slot(0), 2));
        goto(&mut builder, fallthrough_payload, header);

        (
            builder.finish().expect("MIR should verify"),
            branch_block,
            header,
        )
    }

    fn branch(
        builder: &mut MirFunctionBuilder,
        block: BlockId,
        then_block: BlockId,
        else_block: BlockId,
    ) {
        builder.block_mut(block).terminator = Some(MirTerminator::Branch {
            condition: MirValue::Primitive(Primitive::Bool(true)),
            then_edge: edge(then_block),
            else_edge: edge(else_block),
        });
    }

    fn branch_to_exit(builder: &mut MirFunctionBuilder, block: BlockId, body: BlockId) {
        let exit = builder.normal_exit();
        builder.block_mut(block).terminator = Some(MirTerminator::Branch {
            condition: MirValue::Slot(Slot(0)),
            then_edge: edge(body),
            else_edge: edge(exit),
        });
    }

    fn goto(builder: &mut MirFunctionBuilder, block: BlockId, target: BlockId) {
        builder.block_mut(block).terminator = Some(MirTerminator::Goto(edge(target)));
    }

    fn ret(builder: &mut MirFunctionBuilder, block: BlockId) {
        builder.block_mut(block).terminator = Some(MirTerminator::Return {
            values: PackUse::Explicit(Vec::new()),
        });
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
}
