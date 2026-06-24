use luna_mir::{BlockId, MirFunction, MirTerminator};
use std::collections::BTreeSet;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EdgeId(pub usize);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphFunction {
    pub proto: luna_base::ids::ProtoId,
    pub entry: BlockId,
    pub normal_exit: BlockId,
    pub unknown_exit: Option<BlockId>,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub rpo: Vec<BlockId>,
    pub dominators: DominatorTree,
    pub postdominators: DominatorTree,
    pub sccs: Vec<Scc>,
    pub loops: LoopForest,
}

impl GraphFunction {
    pub fn node(&self, id: BlockId) -> Option<&GraphNode> {
        self.nodes.get(id.0)
    }

    pub fn edge(&self, id: EdgeId) -> &GraphEdge {
        &self.edges[id.0]
    }

    pub fn has_edge(&self, from: BlockId, to: BlockId, kind: GraphEdgeKind) -> bool {
        self.node(from).is_some_and(|node| {
            node.successors.iter().any(|edge_id| {
                let edge = self.edge(*edge_id);
                edge.to == to && edge.kind == kind
            })
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphNode {
    pub id: BlockId,
    pub successors: Vec<EdgeId>,
    pub predecessors: Vec<EdgeId>,
    pub reachable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphEdge {
    pub id: EdgeId,
    pub from: BlockId,
    pub to: BlockId,
    pub kind: GraphEdgeKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GraphEdgeKind {
    Goto,
    BranchThen,
    BranchElse,
    Return,
    TailCall,
    UnknownSuccessor,
    UnknownExit,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DominatorTree {
    pub start: BlockId,
    pub reachable: Vec<bool>,
    immediate: Vec<Option<BlockId>>,
    sets: Vec<BTreeSet<BlockId>>,
}

impl DominatorTree {
    pub fn immediate_dominator(&self, block: BlockId) -> Option<BlockId> {
        self.immediate.get(block.0).copied().flatten()
    }

    pub fn dominates(&self, dominator: BlockId, block: BlockId) -> bool {
        self.sets
            .get(block.0)
            .is_some_and(|dominators| dominators.contains(&dominator))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Scc {
    pub blocks: Vec<BlockId>,
    pub entry_blocks: Vec<BlockId>,
    pub self_loop: bool,
    pub irreducible: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LoopForest {
    pub loops: Vec<LoopInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoopInfo {
    pub header: Option<BlockId>,
    pub blocks: Vec<BlockId>,
    pub irreducible: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphError {
    pub message: String,
}

impl GraphError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for GraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for GraphError {}

pub fn build_graph(function: &MirFunction) -> Result<GraphFunction, GraphError> {
    luna_mir::verify_mir(function).map_err(|error| GraphError::new(error.to_string()))?;

    let mut builder = GraphBuilder {
        nodes: function
            .blocks
            .iter()
            .map(|block| GraphNode {
                id: block.id,
                successors: Vec::new(),
                predecessors: Vec::new(),
                reachable: false,
            })
            .collect(),
        edges: Vec::new(),
    };

    for block in &function.blocks {
        let is_normal_exit = block.id == function.normal_exit;
        let is_unknown_exit = Some(block.id) == function.unknown_exit;
        if is_normal_exit || is_unknown_exit {
            continue;
        }

        let terminator = block
            .terminator
            .as_ref()
            .ok_or_else(|| GraphError::new(format!("block {} has no terminator", block.id.0)))?;
        builder.add_terminator_edges(block.id, terminator, function)?;
    }

    let mut graph = GraphFunction {
        proto: function.proto,
        entry: function.entry,
        normal_exit: function.normal_exit,
        unknown_exit: function.unknown_exit,
        nodes: builder.nodes,
        edges: builder.edges,
        rpo: Vec::new(),
        dominators: empty_dominator_tree(function.entry, function.blocks.len()),
        postdominators: empty_dominator_tree(function.normal_exit, function.blocks.len()),
        sccs: Vec::new(),
        loops: LoopForest::default(),
    };

    let entry = graph.entry;
    graph.rpo = compute_rpo(&mut graph, entry, Direction::Forward);
    graph.dominators = compute_dominators(&graph, graph.entry, Direction::Forward);
    graph.postdominators = compute_dominators(&graph, graph.normal_exit, Direction::Reverse);
    graph.sccs = compute_sccs(&graph);
    graph.loops = build_loop_forest(&graph);
    verify_graph(&graph)?;

    Ok(graph)
}

pub fn verify_graph(graph: &GraphFunction) -> Result<(), GraphError> {
    for (index, node) in graph.nodes.iter().enumerate() {
        if node.id != BlockId(index) {
            return Err(GraphError::new(format!(
                "node at index {index} has id {}",
                node.id.0
            )));
        }
    }

    for (index, edge) in graph.edges.iter().enumerate() {
        if edge.id != EdgeId(index) {
            return Err(GraphError::new(format!(
                "edge at index {index} has id {}",
                edge.id.0
            )));
        }

        let from = graph
            .node(edge.from)
            .ok_or_else(|| GraphError::new("edge source is out of range"))?;
        let to = graph
            .node(edge.to)
            .ok_or_else(|| GraphError::new("edge target is out of range"))?;
        if !from.successors.contains(&edge.id) {
            return Err(GraphError::new(format!(
                "edge {} missing from source adjacency",
                edge.id.0
            )));
        }
        if !to.predecessors.contains(&edge.id) {
            return Err(GraphError::new(format!(
                "edge {} missing from target adjacency",
                edge.id.0
            )));
        }
    }

    let mut seen = BTreeSet::new();
    for block in &graph.rpo {
        if !seen.insert(*block) {
            return Err(GraphError::new(format!("RPO repeats block {}", block.0)));
        }
        if !graph.node(*block).is_some_and(|node| node.reachable) {
            return Err(GraphError::new(format!(
                "RPO contains unreachable block {}",
                block.0
            )));
        }
    }

    for node in &graph.nodes {
        if node.reachable && !seen.contains(&node.id) {
            return Err(GraphError::new(format!(
                "reachable block {} missing from RPO",
                node.id.0
            )));
        }
    }

    if graph
        .dominators
        .sets
        .get(graph.entry.0)
        .is_none_or(|set| set != &BTreeSet::from([graph.entry]))
    {
        return Err(GraphError::new("entry must dominate only itself"));
    }

    Ok(())
}

struct GraphBuilder {
    nodes: Vec<GraphNode>,
    edges: Vec<GraphEdge>,
}

impl GraphBuilder {
    fn add_terminator_edges(
        &mut self,
        from: BlockId,
        terminator: &MirTerminator,
        function: &MirFunction,
    ) -> Result<(), GraphError> {
        match terminator {
            MirTerminator::Goto(edge) => {
                self.add_edge(from, edge.target, GraphEdgeKind::Goto)?;
            }
            MirTerminator::Branch {
                then_edge,
                else_edge,
                ..
            } => {
                self.add_edge(from, then_edge.target, GraphEdgeKind::BranchThen)?;
                self.add_edge(from, else_edge.target, GraphEdgeKind::BranchElse)?;
            }
            MirTerminator::Return { .. } => {
                self.add_edge(from, function.normal_exit, GraphEdgeKind::Return)?;
            }
            MirTerminator::TailCall { .. } => {
                self.add_edge(from, function.normal_exit, GraphEdgeKind::TailCall)?;
            }
            MirTerminator::UnknownControl {
                successors,
                may_exit,
            } => {
                for edge in successors {
                    self.add_edge(from, edge.target, GraphEdgeKind::UnknownSuccessor)?;
                }
                if *may_exit {
                    let unknown_exit = function.unknown_exit.ok_or_else(|| {
                        GraphError::new(
                            "unknown-control terminator may exit but function has no unknown exit",
                        )
                    })?;
                    self.add_edge(from, unknown_exit, GraphEdgeKind::UnknownExit)?;
                }
            }
        }

        Ok(())
    }

    fn add_edge(
        &mut self,
        from: BlockId,
        to: BlockId,
        kind: GraphEdgeKind,
    ) -> Result<EdgeId, GraphError> {
        if from.0 >= self.nodes.len() {
            return Err(GraphError::new("edge source is out of range"));
        }
        if to.0 >= self.nodes.len() {
            return Err(GraphError::new("edge target is out of range"));
        }

        let id = EdgeId(self.edges.len());
        self.edges.push(GraphEdge { id, from, to, kind });
        self.nodes[from.0].successors.push(id);
        self.nodes[to.0].predecessors.push(id);
        Ok(id)
    }
}

#[derive(Clone, Copy)]
enum Direction {
    Forward,
    Reverse,
}

fn compute_rpo(graph: &mut GraphFunction, start: BlockId, direction: Direction) -> Vec<BlockId> {
    let mut visited = vec![false; graph.nodes.len()];
    let mut postorder = Vec::new();
    let mut stack = vec![(start, false)];

    while let Some((block, expanded)) = stack.pop() {
        if block.0 >= graph.nodes.len() {
            continue;
        }

        if expanded {
            postorder.push(block);
            continue;
        }

        if visited[block.0] {
            continue;
        }

        visited[block.0] = true;
        graph.nodes[block.0].reachable = true;
        stack.push((block, true));

        let mut neighbors = neighbor_blocks(graph, block, direction);
        neighbors.reverse();
        for neighbor in neighbors {
            if !visited[neighbor.0] {
                stack.push((neighbor, false));
            }
        }
    }

    postorder.reverse();
    postorder
}

fn compute_dominators(
    graph: &GraphFunction,
    start: BlockId,
    direction: Direction,
) -> DominatorTree {
    let reachable = reachability(graph, start, direction);
    let reachable_blocks: BTreeSet<_> = reachable
        .iter()
        .enumerate()
        .filter_map(|(index, is_reachable)| is_reachable.then_some(BlockId(index)))
        .collect();
    let mut sets = vec![BTreeSet::new(); graph.nodes.len()];

    for node in &graph.nodes {
        if !reachable[node.id.0] {
            continue;
        }

        if node.id == start {
            sets[node.id.0].insert(node.id);
        } else {
            sets[node.id.0] = reachable_blocks.clone();
        }
    }

    let mut changed = true;
    while changed {
        changed = false;
        for node in &graph.nodes {
            if !reachable[node.id.0] || node.id == start {
                continue;
            }

            let incoming: Vec<_> = incoming_blocks(graph, node.id, direction)
                .into_iter()
                .filter(|block| reachable[block.0])
                .collect();
            if incoming.is_empty() {
                continue;
            }

            let mut next = sets[incoming[0].0].clone();
            for pred in incoming.iter().skip(1) {
                next = next.intersection(&sets[pred.0]).copied().collect();
            }
            next.insert(node.id);

            if next != sets[node.id.0] {
                sets[node.id.0] = next;
                changed = true;
            }
        }
    }

    let mut immediate = vec![None; graph.nodes.len()];
    for node in &graph.nodes {
        if !reachable[node.id.0] || node.id == start {
            continue;
        }

        let strict: Vec<_> = sets[node.id.0]
            .iter()
            .copied()
            .filter(|candidate| *candidate != node.id)
            .collect();
        immediate[node.id.0] = strict.iter().copied().find(|candidate| {
            strict
                .iter()
                .all(|other| *other == *candidate || sets[candidate.0].contains(other))
        });
    }

    DominatorTree {
        start,
        reachable,
        immediate,
        sets,
    }
}

fn empty_dominator_tree(start: BlockId, len: usize) -> DominatorTree {
    DominatorTree {
        start,
        reachable: vec![false; len],
        immediate: vec![None; len],
        sets: vec![BTreeSet::new(); len],
    }
}

fn reachability(graph: &GraphFunction, start: BlockId, direction: Direction) -> Vec<bool> {
    let mut reachable = vec![false; graph.nodes.len()];
    let mut stack = vec![start];
    while let Some(block) = stack.pop() {
        if block.0 >= graph.nodes.len() || reachable[block.0] {
            continue;
        }

        reachable[block.0] = true;
        for neighbor in neighbor_blocks(graph, block, direction) {
            if !reachable[neighbor.0] {
                stack.push(neighbor);
            }
        }
    }
    reachable
}

fn neighbor_blocks(graph: &GraphFunction, block: BlockId, direction: Direction) -> Vec<BlockId> {
    let Some(node) = graph.node(block) else {
        return Vec::new();
    };
    match direction {
        Direction::Forward => node
            .successors
            .iter()
            .map(|edge| graph.edge(*edge).to)
            .collect(),
        Direction::Reverse => node
            .predecessors
            .iter()
            .map(|edge| graph.edge(*edge).from)
            .collect(),
    }
}

fn incoming_blocks(graph: &GraphFunction, block: BlockId, direction: Direction) -> Vec<BlockId> {
    let Some(node) = graph.node(block) else {
        return Vec::new();
    };
    match direction {
        Direction::Forward => node
            .predecessors
            .iter()
            .map(|edge| graph.edge(*edge).from)
            .collect(),
        Direction::Reverse => node
            .successors
            .iter()
            .map(|edge| graph.edge(*edge).to)
            .collect(),
    }
}

fn compute_sccs(graph: &GraphFunction) -> Vec<Scc> {
    let mut tarjan = Tarjan::new(graph);
    for node in &graph.nodes {
        if node.reachable && tarjan.indices[node.id.0].is_none() {
            tarjan.strong_connect(node.id);
        }
    }

    let mut sccs: Vec<_> = tarjan
        .components
        .into_iter()
        .map(|mut blocks| {
            blocks.sort();
            let block_set: BTreeSet<_> = blocks.iter().copied().collect();
            let has_self_loop = blocks.iter().any(|block| {
                graph.node(*block).is_some_and(|node| {
                    node.successors
                        .iter()
                        .any(|edge| graph.edge(*edge).to == *block)
                })
            });
            let loop_like = blocks.len() > 1 || has_self_loop;
            let mut entry_blocks = BTreeSet::new();

            for block in &blocks {
                if *block == graph.entry {
                    entry_blocks.insert(*block);
                }
                if let Some(node) = graph.node(*block) {
                    for edge_id in &node.predecessors {
                        let edge = graph.edge(*edge_id);
                        if !block_set.contains(&edge.from) {
                            entry_blocks.insert(*block);
                        }
                    }
                }
            }

            let entry_blocks: Vec<_> = entry_blocks.into_iter().collect();
            Scc {
                blocks,
                self_loop: has_self_loop,
                irreducible: loop_like && entry_blocks.len() > 1,
                entry_blocks,
            }
        })
        .collect();

    sccs.sort_by_key(|scc| scc.blocks.first().copied().unwrap_or(BlockId(usize::MAX)));
    sccs
}

struct Tarjan<'a> {
    graph: &'a GraphFunction,
    next_index: usize,
    stack: Vec<BlockId>,
    on_stack: Vec<bool>,
    indices: Vec<Option<usize>>,
    lowlink: Vec<usize>,
    components: Vec<Vec<BlockId>>,
}

impl<'a> Tarjan<'a> {
    fn new(graph: &'a GraphFunction) -> Self {
        Self {
            graph,
            next_index: 0,
            stack: Vec::new(),
            on_stack: vec![false; graph.nodes.len()],
            indices: vec![None; graph.nodes.len()],
            lowlink: vec![0; graph.nodes.len()],
            components: Vec::new(),
        }
    }

    fn strong_connect(&mut self, block: BlockId) {
        self.indices[block.0] = Some(self.next_index);
        self.lowlink[block.0] = self.next_index;
        self.next_index += 1;
        self.stack.push(block);
        self.on_stack[block.0] = true;

        for successor in neighbor_blocks(self.graph, block, Direction::Forward) {
            if !self
                .graph
                .node(successor)
                .is_some_and(|node| node.reachable)
            {
                continue;
            }

            if self.indices[successor.0].is_none() {
                self.strong_connect(successor);
                self.lowlink[block.0] = self.lowlink[block.0].min(self.lowlink[successor.0]);
            } else if self.on_stack[successor.0] {
                let successor_index =
                    self.indices[successor.0].expect("successor on stack has an index");
                self.lowlink[block.0] = self.lowlink[block.0].min(successor_index);
            }
        }

        if self.lowlink[block.0] == self.indices[block.0].expect("block has an index") {
            let mut component = Vec::new();
            loop {
                let member = self.stack.pop().expect("SCC stack must contain block");
                self.on_stack[member.0] = false;
                component.push(member);
                if member == block {
                    break;
                }
            }
            self.components.push(component);
        }
    }
}

fn build_loop_forest(graph: &GraphFunction) -> LoopForest {
    let mut natural_loops = std::collections::BTreeMap::<BlockId, BTreeSet<BlockId>>::new();
    for edge in &graph.edges {
        if !graph.node(edge.from).is_some_and(|node| node.reachable)
            || !graph.node(edge.to).is_some_and(|node| node.reachable)
        {
            continue;
        }
        if graph.dominators.dominates(edge.to, edge.from) {
            let blocks = natural_loop_blocks(graph, edge.to, edge.from);
            natural_loops.entry(edge.to).or_default().extend(blocks);
        }
    }

    let mut loops = natural_loops
        .into_iter()
        .map(|(header, blocks)| LoopInfo {
            header: Some(header),
            blocks: blocks.into_iter().collect(),
            irreducible: false,
        })
        .collect::<Vec<_>>();

    loops.extend(
        graph
            .sccs
            .iter()
            .filter(|scc| scc.blocks.len() > 1 || scc.self_loop || scc.irreducible)
            .filter(|scc| scc.irreducible || scc.entry_blocks.len() != 1)
            .map(|scc| LoopInfo {
                header: if scc.entry_blocks.len() == 1 {
                    scc.entry_blocks.first().copied()
                } else {
                    None
                },
                blocks: scc.blocks.clone(),
                irreducible: scc.irreducible,
            }),
    );
    loops.sort_by_key(|loop_info| {
        loop_info
            .header
            .or_else(|| loop_info.blocks.first().copied())
            .unwrap_or(BlockId(usize::MAX))
    });
    LoopForest { loops }
}

fn natural_loop_blocks(
    graph: &GraphFunction,
    header: BlockId,
    latch: BlockId,
) -> BTreeSet<BlockId> {
    let mut blocks = BTreeSet::from([header, latch]);
    let mut stack = vec![latch];
    while let Some(block) = stack.pop() {
        let Some(node) = graph.node(block) else {
            continue;
        };
        for edge_id in &node.predecessors {
            let predecessor = graph.edge(*edge_id).from;
            if predecessor != header && !graph.dominators.dominates(header, predecessor) {
                continue;
            }
            if blocks.insert(predecessor) && predecessor != header {
                stack.push(predecessor);
            }
        }
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;
    use luna_base::ids::ProtoId;
    use luna_base::origin::Origin;
    use luna_mir::{
        BlockId, MirBlock, MirEdge, MirFunction, MirFunctionBuilder, MirTerminator, MirValue,
        PackUse, Primitive,
    };

    fn edge(target: BlockId) -> MirEdge {
        MirEdge {
            target,
            assignments: Vec::new(),
            origin: Origin::unknown(),
        }
    }

    fn diamond_function() -> (MirFunction, BlockId, BlockId, BlockId, BlockId) {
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
        builder.block_mut(then_block).terminator = Some(MirTerminator::Goto(edge(join)));
        builder.block_mut(else_block).terminator = Some(MirTerminator::Goto(edge(join)));
        builder.block_mut(join).terminator = Some(MirTerminator::Return {
            values: PackUse::Explicit(Vec::new()),
        });

        let function = builder.finish().expect("diamond MIR should verify");
        (function, entry, then_block, else_block, join)
    }

    #[test]
    fn graph_builds_symmetric_adjacency_from_mir_edges() {
        let (function, entry, then_block, else_block, _) = diamond_function();

        let graph = build_graph(&function).expect("graph should build");
        let entry_node = graph.node(entry).expect("entry node should exist");

        assert_eq!(entry_node.successors.len(), 2);
        let successors: Vec<BlockId> = entry_node
            .successors
            .iter()
            .map(|edge_id| graph.edge(*edge_id).to)
            .collect();
        assert_eq!(successors, vec![then_block, else_block]);

        for edge_id in &entry_node.successors {
            let edge = graph.edge(*edge_id);
            assert_eq!(edge.from, entry);
            assert!(
                graph
                    .node(edge.to)
                    .expect("successor node should exist")
                    .predecessors
                    .contains(edge_id)
            );
        }
    }

    #[test]
    fn graph_has_synthetic_normal_and_unknown_exits() {
        let proto = ProtoId(0);
        let entry = BlockId(0);
        let normal_exit = BlockId(1);
        let return_block = BlockId(2);
        let unknown_block = BlockId(3);
        let unknown_exit = BlockId(4);
        let function = MirFunction {
            proto,
            register_count: 0,
            entry,
            normal_exit,
            unknown_exit: Some(unknown_exit),
            params: Vec::new(),
            captures: Vec::new(),
            blocks: vec![
                MirBlock {
                    id: entry,
                    params: Vec::new(),
                    instructions: Vec::new(),
                    terminator: Some(MirTerminator::Branch {
                        condition: MirValue::Primitive(Primitive::Bool(true)),
                        then_edge: edge(return_block),
                        else_edge: edge(unknown_block),
                    }),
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
                MirBlock {
                    id: return_block,
                    params: Vec::new(),
                    instructions: Vec::new(),
                    terminator: Some(MirTerminator::Return {
                        values: PackUse::Explicit(Vec::new()),
                    }),
                    origin: Origin::unknown(),
                },
                MirBlock {
                    id: unknown_block,
                    params: Vec::new(),
                    instructions: Vec::new(),
                    terminator: Some(MirTerminator::UnknownControl {
                        successors: Vec::new(),
                        may_exit: true,
                    }),
                    origin: Origin::unknown(),
                },
                MirBlock {
                    id: unknown_exit,
                    params: Vec::new(),
                    instructions: Vec::new(),
                    terminator: Some(MirTerminator::Return {
                        values: PackUse::Explicit(Vec::new()),
                    }),
                    origin: Origin::unknown(),
                },
            ],
            packs: Vec::new(),
        };

        let graph = build_graph(&function).expect("graph should build");

        assert!(graph.has_edge(return_block, normal_exit, GraphEdgeKind::Return));
        assert!(graph.has_edge(unknown_block, unknown_exit, GraphEdgeKind::UnknownExit));
    }

    #[test]
    fn dominators_identify_if_join() {
        let (function, entry, then_block, else_block, join) = diamond_function();

        let graph = build_graph(&function).expect("graph should build");

        assert_eq!(
            graph.dominators.immediate_dominator(then_block),
            Some(entry)
        );
        assert_eq!(
            graph.dominators.immediate_dominator(else_block),
            Some(entry)
        );
        assert_eq!(graph.dominators.immediate_dominator(join), Some(entry));
    }

    #[test]
    fn scc_marks_multi_entry_loop_irreducible() {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 1);
        let entry = builder.entry();
        let left_entry = builder.push_block();
        let right_entry = builder.push_block();

        builder.block_mut(entry).terminator = Some(MirTerminator::Branch {
            condition: MirValue::Primitive(Primitive::Bool(true)),
            then_edge: edge(left_entry),
            else_edge: edge(right_entry),
        });
        builder.block_mut(left_entry).terminator = Some(MirTerminator::Goto(edge(right_entry)));
        builder.block_mut(right_entry).terminator = Some(MirTerminator::Branch {
            condition: MirValue::Primitive(Primitive::Bool(false)),
            then_edge: edge(left_entry),
            else_edge: edge(builder.normal_exit()),
        });

        let function = builder.finish().expect("irreducible MIR should verify");
        let graph = build_graph(&function).expect("graph should build");
        let loop_scc = graph
            .sccs
            .iter()
            .find(|scc| scc.blocks == vec![left_entry, right_entry])
            .expect("two-block SCC should exist");

        assert!(loop_scc.irreducible);
        assert_eq!(loop_scc.entry_blocks, vec![left_entry, right_entry]);
    }

    #[test]
    fn natural_loop_includes_acyclic_body_between_header_and_latch() {
        let mut builder = MirFunctionBuilder::new(ProtoId(0), 1);
        let entry = builder.entry();
        let header = builder.push_block();
        let body_branch = builder.push_block();
        let then_block = builder.push_block();
        let else_block = builder.push_block();
        let latch = builder.push_block();

        builder.block_mut(entry).terminator = Some(MirTerminator::Goto(edge(header)));
        builder.block_mut(header).terminator = Some(MirTerminator::Branch {
            condition: MirValue::Slot(luna_mir::Slot(0)),
            then_edge: edge(body_branch),
            else_edge: edge(builder.normal_exit()),
        });
        builder.block_mut(body_branch).terminator = Some(MirTerminator::Branch {
            condition: MirValue::Primitive(Primitive::Bool(true)),
            then_edge: edge(then_block),
            else_edge: edge(else_block),
        });
        builder.block_mut(then_block).terminator = Some(MirTerminator::Goto(edge(latch)));
        builder.block_mut(else_block).terminator = Some(MirTerminator::Goto(edge(latch)));
        builder.block_mut(latch).terminator = Some(MirTerminator::Goto(edge(header)));

        let function = builder.finish().expect("loop MIR should verify");
        let graph = build_graph(&function).expect("graph should build");
        let loop_info = graph
            .loops
            .loops
            .iter()
            .find(|loop_info| loop_info.header == Some(header))
            .expect("natural loop should be discovered");

        assert_eq!(
            loop_info.blocks,
            vec![header, body_branch, then_block, else_block, latch]
        );
    }
}
