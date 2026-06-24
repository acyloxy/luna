use luna_ast::{
    BinaryOp as AstBinaryOp, Block, Expr, LuaChunk, LuaFunction, Stmt, StructuredRegion,
    TableField, UnaryOp as AstUnaryOp,
};
use luna_base::artifact::PassOutcome;
use luna_base::diagnostic::{
    Diagnostic, DiagnosticCode, DiagnosticSeverity, DiagnosticStage, RecoveryAction,
};
use luna_base::ids::ProtoId;
use luna_base::origin::Origin;
use luna_bytecode::raw::{ByteString, Constant, DebugLocal, RawChunk, RawProto};
use luna_mir::{
    BinaryOp as MirBinaryOp, BlockId, CallId, CaptureSource, CompareOp as MirCompareOp,
    MirFunction, MirInst, MirOp, MirTerminator, MirValue, PackArity, PackId, PackProducer,
    PackTail, PackUse, Primitive, Slot, UnaryOp as MirUnaryOp,
};
use luna_recover::{LoopExit, Region, RegionId, RegionTree};
use luna_ssa::{SsaFunction, SsaTerminator, SsaValueId, SsaValueKind};
use luna_symbol::{SymbolId, SymbolKind, SymbolTable, SymbolTables};
use std::collections::{BTreeMap, BTreeSet};
use std::mem;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiftedLua {
    pub chunk: LuaChunk,
    pub symbols: SymbolTables,
}

pub fn lift_lua_chunk(
    raw: &RawChunk,
    functions: &[MirFunction],
    ssa: &[SsaFunction],
    regions: &[RegionTree],
) -> PassOutcome<LiftedLua> {
    let mut diagnostics = Vec::new();
    let mut lifted_functions = BTreeMap::new();
    let mut symbol_tables = SymbolTables::new();
    let mut base_symbols = functions
        .iter()
        .filter_map(|function| {
            raw.protos
                .get(function.proto)
                .map(|raw_proto| (function.proto, stripped_symbol_table(raw_proto, function)))
        })
        .collect::<BTreeMap<_, _>>();
    let upvalue_refs = resolve_upvalue_refs(functions, &mut base_symbols);
    avoid_captured_name_conflicts(&mut base_symbols, &upvalue_refs);

    for function in functions {
        let Some(raw_proto) = raw.protos.get(function.proto) else {
            diagnostics.push(ast_diagnostic(
                "MIR function references a missing raw prototype",
                Origin::unknown(),
            ));
            continue;
        };
        let Some(region_tree) = regions.iter().find(|tree| tree.proto == function.proto) else {
            diagnostics.push(ast_diagnostic(
                format!(
                    "missing recovered region tree for proto #{}",
                    function.proto.0
                ),
                Origin::unknown(),
            ));
            continue;
        };
        let ssa_function = ssa.iter().find(|ssa| ssa.proto == function.proto);

        let symbols = base_symbols
            .remove(&function.proto)
            .unwrap_or_else(|| stripped_symbol_table(raw_proto, function));
        let upvalues = upvalue_refs
            .get(&function.proto)
            .cloned()
            .unwrap_or_default();
        let mut lift = FunctionLift::new(
            raw_proto,
            function,
            ssa_function,
            region_tree,
            symbols,
            upvalues,
        );
        let block = lift.lift_region(region_tree.root);
        diagnostics.extend(lift.diagnostics);
        let params = proto_params(raw_proto, &lift.symbols);
        let lifted = LuaFunction::new(
            function.proto,
            structured_region(region_tree.root_region()),
            block,
        );
        symbol_tables.insert(lift.symbols);
        lifted_functions.insert(
            function.proto,
            LiftedFunctionBody {
                function: lifted,
                params,
                is_vararg: raw_proto.is_vararg,
            },
        );
    }

    let body_map = lifted_functions
        .iter()
        .map(|(proto, lifted)| (*proto, lifted.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut lua_functions = Vec::new();
    for function in functions {
        let Some(raw_proto) = raw.protos.get(function.proto) else {
            continue;
        };
        if raw_proto.parent.is_some() {
            continue;
        }
        if let Some(mut lifted) = lifted_functions.remove(&function.proto) {
            inline_child_functions_in_block(&mut lifted.function.block, &body_map);
            fold_temporary_slots_in_block(
                &mut lifted.function.block,
                &symbol_tables,
                lifted.function.proto,
            );
            normalize_local_functions_in_block(
                &mut lifted.function.block,
                &symbol_tables,
                lifted.function.proto,
            );
            lua_functions.push(lifted.function);
        }
    }

    let lifted = LiftedLua {
        chunk: LuaChunk::new(lua_functions),
        symbols: symbol_tables,
    };
    if diagnostics.is_empty() {
        PassOutcome::complete(lifted)
    } else {
        PassOutcome::partial(lifted, diagnostics)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ScopedSymbol {
    proto: ProtoId,
    symbol: SymbolId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CaptureEdge {
    parent: ProtoId,
    child: ProtoId,
    upvalue: u16,
    source: CaptureSource,
    pc: u32,
}

fn stripped_symbol_table(raw: &RawProto, function: &MirFunction) -> SymbolTable {
    let mut symbols = SymbolTable::new(function.proto);
    let lifetime = 0..raw.raw_code.len().saturating_add(1) as u32;
    for slot in 0..function.register_count {
        symbols.define_stripped_slot_web(Slot(slot), lifetime.clone());
    }
    for (slot, local) in debug_local_slots(&raw.debug.locals, function.register_count) {
        if local.start_pc >= local.end_pc {
            continue;
        }
        let Some(name) = debug_name(&local.name) else {
            continue;
        };
        symbols.define_debug_local(slot, name, local.start_pc..local.end_pc);
    }
    symbols
}

fn debug_local_slots(locals: &[DebugLocal], register_count: u16) -> Vec<(Slot, &DebugLocal)> {
    let mut bindings = Vec::new();
    for (index, local) in locals.iter().enumerate() {
        let active_before = locals[..index]
            .iter()
            .filter(|previous| {
                previous.start_pc <= local.start_pc && local.start_pc < previous.end_pc
            })
            .count();
        let Ok(slot) = u16::try_from(active_before) else {
            continue;
        };
        if slot < register_count {
            bindings.push((Slot(slot), local));
        }
    }
    bindings
}

fn debug_name(name: &ByteString) -> Option<String> {
    let name = std::str::from_utf8(&name.0).ok()?;
    is_lua_identifier(name).then(|| name.to_string())
}

fn resolve_upvalue_refs(
    functions: &[MirFunction],
    symbols: &mut BTreeMap<ProtoId, SymbolTable>,
) -> BTreeMap<ProtoId, BTreeMap<u16, ScopedSymbol>> {
    let edges = closure_capture_edges(functions);
    let mut resolved: BTreeMap<ProtoId, BTreeMap<u16, ScopedSymbol>> = BTreeMap::new();

    loop {
        let mut changed = false;
        for edge in &edges {
            let Some(symbol) = resolve_capture_edge(*edge, symbols, &resolved) else {
                continue;
            };
            let child_upvalues = resolved.entry(edge.child).or_default();
            if child_upvalues.get(&edge.upvalue) == Some(&symbol) {
                continue;
            }
            child_upvalues.insert(edge.upvalue, symbol);
            if let CaptureSource::ParentSlot(_) = edge.source
                && let Some(parent_symbols) = symbols.get_mut(&edge.parent)
            {
                parent_symbols.promote_to_cell(symbol.symbol, edge.child, edge.upvalue);
            }
            changed = true;
        }
        if !changed {
            break;
        }
    }

    resolved
}

fn closure_capture_edges(functions: &[MirFunction]) -> Vec<CaptureEdge> {
    let mut edges = Vec::new();
    for function in functions {
        for block in &function.blocks {
            for inst in &block.instructions {
                let MirOp::Closure {
                    proto: child,
                    captures,
                    ..
                } = &inst.op
                else {
                    continue;
                };
                let pc = origin_pc_after(&inst.origin).saturating_add(captures.len() as u32);
                edges.extend(captures.iter().map(|capture| CaptureEdge {
                    parent: function.proto,
                    child: *child,
                    upvalue: capture.upvalue,
                    source: capture.source,
                    pc,
                }));
            }
        }
    }
    edges
}

fn resolve_capture_edge(
    edge: CaptureEdge,
    symbols: &BTreeMap<ProtoId, SymbolTable>,
    resolved: &BTreeMap<ProtoId, BTreeMap<u16, ScopedSymbol>>,
) -> Option<ScopedSymbol> {
    match edge.source {
        CaptureSource::ParentSlot(slot) => {
            let symbol = symbols
                .get(&edge.parent)?
                .symbol_for_slot_at(slot, edge.pc)?;
            Some(ScopedSymbol {
                proto: edge.parent,
                symbol,
            })
        }
        CaptureSource::ParentUpvalue(upvalue) => resolved.get(&edge.parent)?.get(&upvalue).copied(),
        CaptureSource::Unknown(_) => None,
    }
}

fn avoid_captured_name_conflicts(
    symbols: &mut BTreeMap<ProtoId, SymbolTable>,
    upvalue_refs: &BTreeMap<ProtoId, BTreeMap<u16, ScopedSymbol>>,
) {
    let mut reserved_by_child = BTreeMap::<ProtoId, BTreeSet<String>>::new();
    for (child, upvalues) in upvalue_refs {
        let reserved = reserved_by_child.entry(*child).or_default();
        for scoped in upvalues.values() {
            if let Some(name) = symbols
                .get(&scoped.proto)
                .and_then(|table| table.name(scoped.symbol))
            {
                reserved.insert(name.to_string());
            }
        }
    }

    for (child, reserved) in reserved_by_child {
        let Some(table) = symbols.get_mut(&child) else {
            continue;
        };
        rename_conflicting_local_symbols(table, &reserved);
    }
}

fn rename_conflicting_local_symbols(table: &mut SymbolTable, reserved: &BTreeSet<String>) {
    let mut unavailable = table
        .symbol_ids()
        .filter_map(|symbol| table.name(symbol).map(str::to_owned))
        .collect::<BTreeSet<_>>();
    unavailable.extend(reserved.iter().cloned());

    let symbols = table.symbol_ids().collect::<Vec<_>>();
    for symbol in symbols {
        if !matches!(
            table.kind(symbol),
            Some(
                SymbolKind::Local { .. }
                    | SymbolKind::Temporary { .. }
                    | SymbolKind::CapturedLocal { .. }
            )
        ) {
            continue;
        }
        let Some(name) = table.name(symbol).map(str::to_owned) else {
            continue;
        };
        if !reserved.contains(&name) {
            continue;
        }
        let new_name = non_conflicting_local_name(&name, &unavailable);
        unavailable.insert(new_name.clone());
        table.rename_symbol(symbol, new_name);
    }
}

fn non_conflicting_local_name(base: &str, unavailable: &BTreeSet<String>) -> String {
    let candidate = format!("{base}_local");
    if !unavailable.contains(&candidate) {
        return candidate;
    }
    for index in 1usize.. {
        let candidate = format!("{base}_local_{index}");
        if !unavailable.contains(&candidate) {
            return candidate;
        }
    }
    unreachable!("usize range is unbounded")
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct LiftedFunctionBody {
    function: LuaFunction,
    params: Vec<SymbolId>,
    is_vararg: bool,
}

fn proto_params(raw: &RawProto, symbols: &SymbolTable) -> Vec<SymbolId> {
    (0..raw.num_params)
        .filter_map(|slot| symbols.symbol_for_slot_at(Slot(u16::from(slot)), 0))
        .collect()
}

fn inline_child_functions_in_block(
    block: &mut Block,
    functions: &BTreeMap<ProtoId, LiftedFunctionBody>,
) {
    for statement in &mut block.statements {
        inline_child_functions_in_stmt(statement, functions);
    }
}

fn inline_child_functions_in_stmt(
    stmt: &mut Stmt,
    functions: &BTreeMap<ProtoId, LiftedFunctionBody>,
) {
    match stmt {
        Stmt::LocalAssign { values, .. } | Stmt::Assign { values, .. } | Stmt::Return(values) => {
            for value in values {
                inline_child_functions_in_expr(value, functions);
            }
        }
        Stmt::LocalFunction {
            proto,
            params,
            is_vararg,
            body,
            ..
        } => {
            if let Some(lifted) = functions.get(proto) {
                *params = lifted.params.clone();
                *is_vararg = lifted.is_vararg;
                *body = lifted.function.block.clone();
            }
            inline_child_functions_in_block(body, functions);
        }
        Stmt::FunctionAssign {
            target,
            proto,
            params,
            is_vararg,
            body,
        } => {
            inline_child_functions_in_expr(target, functions);
            if let Some(lifted) = functions.get(proto) {
                *params = lifted.params.clone();
                *is_vararg = lifted.is_vararg;
                *body = lifted.function.block.clone();
            }
            inline_child_functions_in_block(body, functions);
        }
        Stmt::IfElse {
            condition,
            then_block,
            else_block,
        } => {
            inline_child_functions_in_expr(condition, functions);
            inline_child_functions_in_block(then_block, functions);
            inline_child_functions_in_block(else_block, functions);
        }
        Stmt::While { condition, body } | Stmt::RepeatUntil { body, condition } => {
            inline_child_functions_in_expr(condition, functions);
            inline_child_functions_in_block(body, functions);
        }
        Stmt::NumericFor {
            start,
            end,
            step,
            body,
            ..
        } => {
            inline_child_functions_in_expr(start, functions);
            inline_child_functions_in_expr(end, functions);
            inline_child_functions_in_expr(step, functions);
            inline_child_functions_in_block(body, functions);
        }
        Stmt::GenericFor { iterator, body, .. } => {
            for value in iterator {
                inline_child_functions_in_expr(value, functions);
            }
            inline_child_functions_in_block(body, functions);
        }
        Stmt::Expr(expr) => inline_child_functions_in_expr(expr, functions),
        Stmt::Break | Stmt::Opaque(_) => {}
    }
}

fn normalize_local_functions_in_block(
    block: &mut Block,
    symbols: &SymbolTables,
    current_proto: ProtoId,
) {
    for statement in &mut block.statements {
        normalize_local_functions_in_stmt(statement, symbols, current_proto);
    }

    let mut index = 0;
    while index + 1 < block.statements.len() {
        let replacement = match (&block.statements[index], &block.statements[index + 1]) {
            (
                Stmt::LocalAssign { symbols, values },
                Stmt::FunctionAssign {
                    target: Expr::Local(target),
                    proto,
                    params,
                    is_vararg,
                    body,
                },
            ) if values.is_empty() && symbols.as_slice() == [*target] => {
                Some(Stmt::LocalFunction {
                    symbol: *target,
                    proto: *proto,
                    params: params.clone(),
                    is_vararg: *is_vararg,
                    body: body.clone(),
                })
            }
            _ => None,
        };

        if let Some(statement) = replacement {
            block.statements[index] = statement;
            block.statements.remove(index + 1);
        } else {
            index += 1;
        }
    }

    for statement in &mut block.statements {
        let replacement = match statement {
            Stmt::LocalAssign {
                symbols: assigned,
                values,
            } if assigned.len() == 1 && values.len() == 1 => match &values[0] {
                Expr::Function {
                    proto,
                    params,
                    is_vararg,
                    body,
                } if local_function_assignment_is_safe(
                    symbols,
                    current_proto,
                    assigned[0],
                    *proto,
                    body,
                ) =>
                {
                    Some(Stmt::LocalFunction {
                        symbol: assigned[0],
                        proto: *proto,
                        params: params.clone(),
                        is_vararg: *is_vararg,
                        body: body.clone(),
                    })
                }
                _ => None,
            },
            _ => None,
        };

        if let Some(replacement) = replacement {
            *statement = replacement;
        }
    }
}

fn normalize_local_functions_in_stmt(
    statement: &mut Stmt,
    symbols: &SymbolTables,
    current_proto: ProtoId,
) {
    match statement {
        Stmt::LocalFunction { proto, body, .. } => {
            normalize_local_functions_in_block(body, symbols, *proto);
        }
        Stmt::FunctionAssign { proto, body, .. } => {
            normalize_local_functions_in_block(body, symbols, *proto);
        }
        Stmt::LocalAssign { values, .. } | Stmt::Assign { values, .. } | Stmt::Return(values) => {
            for value in values {
                normalize_local_functions_in_expr(value, symbols);
            }
        }
        Stmt::IfElse {
            condition,
            then_block,
            else_block,
        } => {
            normalize_local_functions_in_expr(condition, symbols);
            normalize_local_functions_in_block(then_block, symbols, current_proto);
            normalize_local_functions_in_block(else_block, symbols, current_proto);
        }
        Stmt::While { condition, body } | Stmt::RepeatUntil { body, condition } => {
            normalize_local_functions_in_expr(condition, symbols);
            normalize_local_functions_in_block(body, symbols, current_proto);
        }
        Stmt::NumericFor {
            start,
            end,
            step,
            body,
            ..
        } => {
            normalize_local_functions_in_expr(start, symbols);
            normalize_local_functions_in_expr(end, symbols);
            normalize_local_functions_in_expr(step, symbols);
            normalize_local_functions_in_block(body, symbols, current_proto);
        }
        Stmt::GenericFor { iterator, body, .. } => {
            for value in iterator {
                normalize_local_functions_in_expr(value, symbols);
            }
            normalize_local_functions_in_block(body, symbols, current_proto);
        }
        Stmt::Expr(expr) => normalize_local_functions_in_expr(expr, symbols),
        Stmt::Break | Stmt::Opaque(_) => {}
    }
}

fn normalize_local_functions_in_expr(expr: &mut Expr, symbols: &SymbolTables) {
    match expr {
        Expr::Unary { expr, .. } => normalize_local_functions_in_expr(expr, symbols),
        Expr::Binary { left, right, .. } => {
            normalize_local_functions_in_expr(left, symbols);
            normalize_local_functions_in_expr(right, symbols);
        }
        Expr::Index { table, key } => {
            normalize_local_functions_in_expr(table, symbols);
            normalize_local_functions_in_expr(key, symbols);
        }
        Expr::Field { table, .. } => normalize_local_functions_in_expr(table, symbols),
        Expr::Call { function, args } => {
            normalize_local_functions_in_expr(function, symbols);
            for arg in args {
                normalize_local_functions_in_expr(arg, symbols);
            }
        }
        Expr::MethodCall { receiver, args, .. } => {
            normalize_local_functions_in_expr(receiver, symbols);
            for arg in args {
                normalize_local_functions_in_expr(arg, symbols);
            }
        }
        Expr::Function { proto, body, .. } => {
            normalize_local_functions_in_block(body, symbols, *proto)
        }
        Expr::Table(fields) => {
            for field in fields {
                match field {
                    TableField::Value(value) | TableField::Named { value, .. } => {
                        normalize_local_functions_in_expr(value, symbols);
                    }
                    TableField::KeyValue { key, value } => {
                        normalize_local_functions_in_expr(key, symbols);
                        normalize_local_functions_in_expr(value, symbols);
                    }
                }
            }
        }
        Expr::Nil
        | Expr::Bool(_)
        | Expr::Integer(_)
        | Expr::CDataInteger { .. }
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Local(_)
        | Expr::ScopedLocal { .. }
        | Expr::Global(_)
        | Expr::Vararg
        | Expr::Opaque(_) => {}
    }
}

fn local_function_assignment_is_safe(
    symbols: &SymbolTables,
    current_proto: ProtoId,
    symbol: SymbolId,
    function_proto: ProtoId,
    body: &Block,
) -> bool {
    let Some(name) = symbols.display_name(current_proto, symbol) else {
        return false;
    };
    !block_has_free_name_reference(body, symbols, function_proto, &name)
}

fn block_has_free_name_reference(
    block: &Block,
    symbols: &SymbolTables,
    current_proto: ProtoId,
    name: &str,
) -> bool {
    block
        .statements
        .iter()
        .any(|statement| stmt_has_free_name_reference(statement, symbols, current_proto, name))
}

fn stmt_has_free_name_reference(
    statement: &Stmt,
    symbols: &SymbolTables,
    current_proto: ProtoId,
    name: &str,
) -> bool {
    match statement {
        Stmt::LocalAssign { values, .. } | Stmt::Assign { values, .. } | Stmt::Return(values) => {
            values
                .iter()
                .any(|value| expr_has_free_name_reference(value, symbols, name))
        }
        Stmt::LocalFunction { proto, body, .. } | Stmt::FunctionAssign { proto, body, .. } => {
            block_has_free_name_reference(body, symbols, *proto, name)
        }
        Stmt::IfElse {
            condition,
            then_block,
            else_block,
        } => {
            expr_has_free_name_reference(condition, symbols, name)
                || block_has_free_name_reference(then_block, symbols, current_proto, name)
                || block_has_free_name_reference(else_block, symbols, current_proto, name)
        }
        Stmt::While { condition, body } | Stmt::RepeatUntil { body, condition } => {
            expr_has_free_name_reference(condition, symbols, name)
                || block_has_free_name_reference(body, symbols, current_proto, name)
        }
        Stmt::NumericFor {
            start,
            end,
            step,
            body,
            ..
        } => {
            expr_has_free_name_reference(start, symbols, name)
                || expr_has_free_name_reference(end, symbols, name)
                || expr_has_free_name_reference(step, symbols, name)
                || block_has_free_name_reference(body, symbols, current_proto, name)
        }
        Stmt::GenericFor { iterator, body, .. } => {
            iterator
                .iter()
                .any(|value| expr_has_free_name_reference(value, symbols, name))
                || block_has_free_name_reference(body, symbols, current_proto, name)
        }
        Stmt::Expr(expr) => expr_has_free_name_reference(expr, symbols, name),
        Stmt::Break | Stmt::Opaque(_) => false,
    }
}

fn expr_has_free_name_reference(expr: &Expr, symbols: &SymbolTables, name: &str) -> bool {
    match expr {
        Expr::Global(global) => global == name,
        Expr::ScopedLocal {
            proto: symbol_proto,
            symbol,
        } => symbols
            .display_name(*symbol_proto, *symbol)
            .is_some_and(|symbol_name| symbol_name == name),
        Expr::Unary { expr, .. } => expr_has_free_name_reference(expr, symbols, name),
        Expr::Binary { left, right, .. } => {
            expr_has_free_name_reference(left, symbols, name)
                || expr_has_free_name_reference(right, symbols, name)
        }
        Expr::Index { table, key } => {
            expr_has_free_name_reference(table, symbols, name)
                || expr_has_free_name_reference(key, symbols, name)
        }
        Expr::Field { table, .. } => expr_has_free_name_reference(table, symbols, name),
        Expr::Call { function, args } => {
            expr_has_free_name_reference(function, symbols, name)
                || args
                    .iter()
                    .any(|arg| expr_has_free_name_reference(arg, symbols, name))
        }
        Expr::MethodCall { receiver, args, .. } => {
            expr_has_free_name_reference(receiver, symbols, name)
                || args
                    .iter()
                    .any(|arg| expr_has_free_name_reference(arg, symbols, name))
        }
        Expr::Function { proto, body, .. } => {
            block_has_free_name_reference(body, symbols, *proto, name)
        }
        Expr::Table(fields) => fields.iter().any(|field| match field {
            TableField::Value(value) | TableField::Named { value, .. } => {
                expr_has_free_name_reference(value, symbols, name)
            }
            TableField::KeyValue { key, value } => {
                expr_has_free_name_reference(key, symbols, name)
                    || expr_has_free_name_reference(value, symbols, name)
            }
        }),
        Expr::Nil
        | Expr::Bool(_)
        | Expr::Integer(_)
        | Expr::CDataInteger { .. }
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Local(_)
        | Expr::Vararg
        | Expr::Opaque(_) => false,
    }
}

fn inline_child_functions_in_expr(
    expr: &mut Expr,
    functions: &BTreeMap<ProtoId, LiftedFunctionBody>,
) {
    match expr {
        Expr::Unary { expr, .. } => inline_child_functions_in_expr(expr, functions),
        Expr::Binary { left, right, .. } => {
            inline_child_functions_in_expr(left, functions);
            inline_child_functions_in_expr(right, functions);
        }
        Expr::Index { table, key } => {
            inline_child_functions_in_expr(table, functions);
            inline_child_functions_in_expr(key, functions);
        }
        Expr::Field { table, .. } => {
            inline_child_functions_in_expr(table, functions);
        }
        Expr::Call { function, args } => {
            inline_child_functions_in_expr(function, functions);
            for arg in args {
                inline_child_functions_in_expr(arg, functions);
            }
        }
        Expr::MethodCall { receiver, args, .. } => {
            inline_child_functions_in_expr(receiver, functions);
            for arg in args {
                inline_child_functions_in_expr(arg, functions);
            }
        }
        Expr::Function {
            proto,
            params,
            is_vararg,
            body,
        } => {
            if let Some(lifted) = functions.get(proto) {
                *params = lifted.params.clone();
                *is_vararg = lifted.is_vararg;
                *body = lifted.function.block.clone();
            }
            inline_child_functions_in_block(body, functions);
        }
        Expr::Table(fields) => {
            for field in fields {
                match field {
                    TableField::Value(value) => inline_child_functions_in_expr(value, functions),
                    TableField::Named { value, .. } => {
                        inline_child_functions_in_expr(value, functions);
                    }
                    TableField::KeyValue { key, value } => {
                        inline_child_functions_in_expr(key, functions);
                        inline_child_functions_in_expr(value, functions);
                    }
                }
            }
        }
        Expr::Nil
        | Expr::Bool(_)
        | Expr::Integer(_)
        | Expr::CDataInteger { .. }
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Local(_)
        | Expr::ScopedLocal { .. }
        | Expr::Global(_)
        | Expr::Vararg
        | Expr::Opaque(_) => {}
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PendingTemp {
    symbol: SymbolId,
    value: Expr,
    emit: PendingTempEmit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PendingTempEmit {
    LocalAssign,
    Assign,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingUse {
    symbol: SymbolId,
    conditional: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExprRewriteMode {
    Value,
    AssignTarget,
}

fn fold_temporary_slots_in_block(
    block: &mut Block,
    symbols: &SymbolTables,
    current_proto: ProtoId,
) {
    let mut pending = Vec::<PendingTemp>::new();
    let statements = mem::take(&mut block.statements);

    for mut statement in statements {
        if let Some((symbol, mut value, emit)) =
            temporary_definition(&statement, symbols, current_proto)
        {
            if !try_rewrite_expr_with_pending(
                &mut value,
                &mut pending,
                symbols,
                current_proto,
                ExprRewriteMode::Value,
            ) {
                flush_pending_temps(&mut pending, &mut block.statements);
                let rewritten = try_rewrite_expr_with_pending(
                    &mut value,
                    &mut pending,
                    symbols,
                    current_proto,
                    ExprRewriteMode::Value,
                );
                debug_assert!(rewritten);
            }
            replace_pending_temp(symbol, value, emit, &mut pending, &mut block.statements);
            continue;
        }

        if !try_rewrite_stmt_with_pending(&mut statement, &mut pending, symbols, current_proto) {
            flush_pending_temps(&mut pending, &mut block.statements);
            let rewritten =
                try_rewrite_stmt_with_pending(&mut statement, &mut pending, symbols, current_proto);
            debug_assert!(rewritten);
        }

        flush_pending_temps(&mut pending, &mut block.statements);
        block.statements.push(statement);
    }

    flush_pending_temps(&mut pending, &mut block.statements);
}

fn temporary_definition(
    statement: &Stmt,
    symbols: &SymbolTables,
    current_proto: ProtoId,
) -> Option<(SymbolId, Expr, PendingTempEmit)> {
    match statement {
        Stmt::LocalAssign {
            symbols: assigned,
            values,
        } if assigned.len() == 1 && is_temporary_symbol(symbols, current_proto, assigned[0]) => {
            let value = match values.as_slice() {
                [] => Expr::Nil,
                [value] => value.clone(),
                _ => return None,
            };
            Some((assigned[0], value, PendingTempEmit::LocalAssign))
        }
        Stmt::Assign { targets, values } if targets.len() == 1 && values.len() == 1 => {
            let Expr::Local(symbol) = targets[0] else {
                return None;
            };
            is_temporary_symbol(symbols, current_proto, symbol)
                .then(|| (symbol, values[0].clone(), PendingTempEmit::Assign))
        }
        _ => None,
    }
}

fn is_temporary_symbol(symbols: &SymbolTables, current_proto: ProtoId, symbol: SymbolId) -> bool {
    symbols
        .table(current_proto)
        .and_then(|table| table.kind(symbol))
        .is_some_and(|kind| matches!(kind, SymbolKind::Temporary { .. }))
}

fn replace_pending_temp(
    symbol: SymbolId,
    value: Expr,
    emit: PendingTempEmit,
    pending: &mut Vec<PendingTemp>,
    statements: &mut Vec<Stmt>,
) {
    let mut retained = Vec::new();
    for temp in mem::take(pending) {
        if temp.symbol == symbol {
            flush_pending_temp(temp, statements);
        } else {
            retained.push(temp);
        }
    }
    retained.push(PendingTemp {
        symbol,
        value,
        emit,
    });
    *pending = retained;
}

fn flush_pending_temps(pending: &mut Vec<PendingTemp>, statements: &mut Vec<Stmt>) {
    for temp in mem::take(pending) {
        flush_pending_temp(temp, statements);
    }
}

fn flush_pending_temp(temp: PendingTemp, statements: &mut Vec<Stmt>) {
    match temp.emit {
        PendingTempEmit::LocalAssign => statements.push(Stmt::LocalAssign {
            symbols: vec![temp.symbol],
            values: vec![temp.value],
        }),
        PendingTempEmit::Assign => statements.push(Stmt::Assign {
            targets: vec![Expr::Local(temp.symbol)],
            values: vec![temp.value],
        }),
    }
}

fn try_rewrite_stmt_with_pending(
    statement: &mut Stmt,
    pending: &mut Vec<PendingTemp>,
    symbols: &SymbolTables,
    current_proto: ProtoId,
) -> bool {
    let uses = collect_statement_pending_uses(statement, pending);
    if !pending_uses_are_safe(&uses, pending)
        || statement_rewrite_would_inline_loop_carried_temp(statement, &uses)
    {
        return false;
    }
    rewrite_statement_with_pending(statement, pending, symbols, current_proto);
    true
}

fn try_rewrite_expr_with_pending(
    expr: &mut Expr,
    pending: &mut Vec<PendingTemp>,
    symbols: &SymbolTables,
    current_proto: ProtoId,
    mode: ExprRewriteMode,
) -> bool {
    let uses = collect_expr_pending_uses(expr, pending, mode);
    if !pending_uses_are_safe(&uses, pending) {
        return false;
    }
    rewrite_expr_with_pending(expr, pending, symbols, current_proto, mode);
    true
}

fn pending_uses_are_safe(uses: &[PendingUse], pending: &[PendingTemp]) -> bool {
    let pending_order = pending
        .iter()
        .enumerate()
        .map(|(index, temp)| (temp.symbol, index))
        .collect::<BTreeMap<_, _>>();
    let pending_values = pending
        .iter()
        .map(|temp| (temp.symbol, &temp.value))
        .collect::<BTreeMap<_, _>>();
    let mut counts = BTreeMap::<SymbolId, usize>::new();
    let mut last_index = None::<usize>;

    for usage in uses {
        let Some(index) = pending_order.get(&usage.symbol).copied() else {
            continue;
        };
        if let Some(previous) = last_index
            && index < previous
        {
            return false;
        }
        last_index = Some(index);

        if pending_values
            .get(&usage.symbol)
            .is_some_and(|value| matches!(value, Expr::Vararg))
        {
            return false;
        }

        if usage.conditional
            && pending_values
                .get(&usage.symbol)
                .is_some_and(|value| expr_has_observable_effect(value))
        {
            return false;
        }

        *counts.entry(usage.symbol).or_default() += 1;
    }

    counts.into_iter().all(|(symbol, count)| {
        count == 1
            || pending_values
                .get(&symbol)
                .is_some_and(|value| expr_is_duplicable(value))
    })
}

fn statement_rewrite_would_inline_loop_carried_temp(statement: &Stmt, uses: &[PendingUse]) -> bool {
    let Stmt::While { body, .. } = statement else {
        return false;
    };
    uses.iter()
        .any(|usage| block_writes_symbol(body, usage.symbol))
}

fn block_writes_symbol(block: &Block, symbol: SymbolId) -> bool {
    block
        .statements
        .iter()
        .any(|statement| statement_writes_symbol(statement, symbol))
}

fn statement_writes_symbol(statement: &Stmt, symbol: SymbolId) -> bool {
    match statement {
        Stmt::LocalAssign { symbols, .. } | Stmt::GenericFor { symbols, .. } => {
            symbols.contains(&symbol)
        }
        Stmt::Assign { targets, .. } => targets
            .iter()
            .any(|target| target_writes_symbol(target, symbol)),
        Stmt::FunctionAssign { target, .. } => target_writes_symbol(target, symbol),
        Stmt::IfElse {
            then_block,
            else_block,
            ..
        } => block_writes_symbol(then_block, symbol) || block_writes_symbol(else_block, symbol),
        Stmt::While { body, .. } | Stmt::RepeatUntil { body, .. } => {
            block_writes_symbol(body, symbol)
        }
        Stmt::NumericFor {
            symbol: loop_symbol,
            body,
            ..
        } => *loop_symbol == symbol || block_writes_symbol(body, symbol),
        Stmt::LocalFunction {
            symbol: local_symbol,
            ..
        } => *local_symbol == symbol,
        Stmt::Return(_) | Stmt::Break | Stmt::Expr(_) | Stmt::Opaque(_) => false,
    }
}

fn target_writes_symbol(target: &Expr, symbol: SymbolId) -> bool {
    matches!(target, Expr::Local(target) if *target == symbol)
}

fn collect_statement_pending_uses(statement: &Stmt, pending: &[PendingTemp]) -> Vec<PendingUse> {
    let mut uses = Vec::new();
    match statement {
        Stmt::LocalAssign { values, .. } | Stmt::Return(values) => {
            collect_expr_list_pending_uses(values, pending, &mut uses);
        }
        Stmt::Assign { targets, values } => {
            for target in targets {
                collect_expr_pending_uses_into(
                    target,
                    pending,
                    ExprRewriteMode::AssignTarget,
                    false,
                    &mut uses,
                );
            }
            collect_expr_list_pending_uses(values, pending, &mut uses);
        }
        Stmt::FunctionAssign { target, .. } => {
            collect_expr_pending_uses_into(
                target,
                pending,
                ExprRewriteMode::AssignTarget,
                false,
                &mut uses,
            );
        }
        Stmt::IfElse { condition, .. } | Stmt::While { condition, .. } => {
            collect_expr_pending_uses_into(
                condition,
                pending,
                ExprRewriteMode::Value,
                false,
                &mut uses,
            );
        }
        Stmt::RepeatUntil { .. } | Stmt::LocalFunction { .. } => {}
        Stmt::NumericFor {
            start, end, step, ..
        } => {
            collect_expr_pending_uses_into(
                start,
                pending,
                ExprRewriteMode::Value,
                false,
                &mut uses,
            );
            collect_expr_pending_uses_into(end, pending, ExprRewriteMode::Value, false, &mut uses);
            collect_expr_pending_uses_into(step, pending, ExprRewriteMode::Value, false, &mut uses);
        }
        Stmt::GenericFor { iterator, .. } => {
            collect_expr_list_pending_uses(iterator, pending, &mut uses);
        }
        Stmt::Expr(expr) => {
            collect_expr_pending_uses_into(expr, pending, ExprRewriteMode::Value, false, &mut uses);
        }
        Stmt::Break | Stmt::Opaque(_) => {}
    }
    uses
}

fn collect_expr_list_pending_uses(
    exprs: &[Expr],
    pending: &[PendingTemp],
    uses: &mut Vec<PendingUse>,
) {
    for expr in exprs {
        collect_expr_pending_uses_into(expr, pending, ExprRewriteMode::Value, false, uses);
    }
}

fn collect_expr_pending_uses(
    expr: &Expr,
    pending: &[PendingTemp],
    mode: ExprRewriteMode,
) -> Vec<PendingUse> {
    let mut uses = Vec::new();
    collect_expr_pending_uses_into(expr, pending, mode, false, &mut uses);
    uses
}

fn collect_expr_pending_uses_into(
    expr: &Expr,
    pending: &[PendingTemp],
    mode: ExprRewriteMode,
    conditional: bool,
    uses: &mut Vec<PendingUse>,
) {
    match (mode, expr) {
        (ExprRewriteMode::Value, Expr::Local(symbol))
            if pending.iter().any(|temp| temp.symbol == *symbol) =>
        {
            uses.push(PendingUse {
                symbol: *symbol,
                conditional,
            });
        }
        (ExprRewriteMode::Value, Expr::Local(_)) => {}
        (ExprRewriteMode::AssignTarget, Expr::Local(_))
        | (_, Expr::Nil)
        | (_, Expr::Bool(_))
        | (_, Expr::Integer(_))
        | (_, Expr::CDataInteger { .. })
        | (_, Expr::Number(_))
        | (_, Expr::String(_))
        | (_, Expr::ScopedLocal { .. })
        | (_, Expr::Global(_))
        | (_, Expr::Vararg)
        | (_, Expr::Opaque(_)) => {}
        (_, Expr::Unary { expr, .. }) => {
            collect_expr_pending_uses_into(
                expr,
                pending,
                ExprRewriteMode::Value,
                conditional,
                uses,
            );
        }
        (
            _,
            Expr::Binary {
                left,
                op: AstBinaryOp::And | AstBinaryOp::Or,
                right,
            },
        ) => {
            collect_expr_pending_uses_into(
                left,
                pending,
                ExprRewriteMode::Value,
                conditional,
                uses,
            );
            collect_expr_pending_uses_into(right, pending, ExprRewriteMode::Value, true, uses);
        }
        (_, Expr::Binary { left, right, .. }) => {
            collect_expr_pending_uses_into(
                left,
                pending,
                ExprRewriteMode::Value,
                conditional,
                uses,
            );
            collect_expr_pending_uses_into(
                right,
                pending,
                ExprRewriteMode::Value,
                conditional,
                uses,
            );
        }
        (_, Expr::Index { table, key }) => {
            collect_expr_pending_uses_into(
                table,
                pending,
                ExprRewriteMode::Value,
                conditional,
                uses,
            );
            collect_expr_pending_uses_into(key, pending, ExprRewriteMode::Value, conditional, uses);
        }
        (_, Expr::Field { table, .. }) => {
            collect_expr_pending_uses_into(
                table,
                pending,
                ExprRewriteMode::Value,
                conditional,
                uses,
            );
        }
        (_, Expr::Call { function, args }) => {
            collect_expr_pending_uses_into(
                function,
                pending,
                ExprRewriteMode::Value,
                conditional,
                uses,
            );
            collect_expr_list_pending_uses(args, pending, uses);
        }
        (_, Expr::MethodCall { receiver, args, .. }) => {
            collect_expr_pending_uses_into(
                receiver,
                pending,
                ExprRewriteMode::Value,
                conditional,
                uses,
            );
            collect_expr_list_pending_uses(args, pending, uses);
        }
        (_, Expr::Function { .. }) => {}
        (_, Expr::Table(fields)) => {
            for field in fields {
                match field {
                    TableField::Value(value) | TableField::Named { value, .. } => {
                        collect_expr_pending_uses_into(
                            value,
                            pending,
                            ExprRewriteMode::Value,
                            conditional,
                            uses,
                        );
                    }
                    TableField::KeyValue { key, value } => {
                        collect_expr_pending_uses_into(
                            key,
                            pending,
                            ExprRewriteMode::Value,
                            conditional,
                            uses,
                        );
                        collect_expr_pending_uses_into(
                            value,
                            pending,
                            ExprRewriteMode::Value,
                            conditional,
                            uses,
                        );
                    }
                }
            }
        }
    }
}

fn rewrite_statement_with_pending(
    statement: &mut Stmt,
    pending: &mut Vec<PendingTemp>,
    symbols: &SymbolTables,
    current_proto: ProtoId,
) {
    match statement {
        Stmt::LocalAssign { values, .. } | Stmt::Return(values) => {
            rewrite_expr_list_with_pending(values, pending, symbols, current_proto);
        }
        Stmt::Assign { targets, values } => {
            for target in targets {
                rewrite_expr_with_pending(
                    target,
                    pending,
                    symbols,
                    current_proto,
                    ExprRewriteMode::AssignTarget,
                );
            }
            rewrite_expr_list_with_pending(values, pending, symbols, current_proto);
        }
        Stmt::LocalFunction { proto, body, .. } => {
            fold_temporary_slots_in_block(body, symbols, *proto);
        }
        Stmt::FunctionAssign {
            target,
            proto,
            body,
            ..
        } => {
            rewrite_expr_with_pending(
                target,
                pending,
                symbols,
                current_proto,
                ExprRewriteMode::AssignTarget,
            );
            fold_temporary_slots_in_block(body, symbols, *proto);
        }
        Stmt::IfElse {
            condition,
            then_block,
            else_block,
        } => {
            rewrite_expr_with_pending(
                condition,
                pending,
                symbols,
                current_proto,
                ExprRewriteMode::Value,
            );
            fold_temporary_slots_in_block(then_block, symbols, current_proto);
            fold_temporary_slots_in_block(else_block, symbols, current_proto);
        }
        Stmt::While { condition, body } => {
            rewrite_expr_with_pending(
                condition,
                pending,
                symbols,
                current_proto,
                ExprRewriteMode::Value,
            );
            fold_temporary_slots_in_block(body, symbols, current_proto);
        }
        Stmt::RepeatUntil { body, condition } => {
            fold_temporary_slots_in_block(body, symbols, current_proto);
            fold_temporary_slots_in_expr(condition, symbols, current_proto);
        }
        Stmt::NumericFor {
            start,
            end,
            step,
            body,
            ..
        } => {
            rewrite_expr_with_pending(
                start,
                pending,
                symbols,
                current_proto,
                ExprRewriteMode::Value,
            );
            rewrite_expr_with_pending(end, pending, symbols, current_proto, ExprRewriteMode::Value);
            rewrite_expr_with_pending(
                step,
                pending,
                symbols,
                current_proto,
                ExprRewriteMode::Value,
            );
            fold_temporary_slots_in_block(body, symbols, current_proto);
        }
        Stmt::GenericFor { iterator, body, .. } => {
            rewrite_expr_list_with_pending(iterator, pending, symbols, current_proto);
            fold_temporary_slots_in_block(body, symbols, current_proto);
        }
        Stmt::Expr(expr) => {
            rewrite_expr_with_pending(
                expr,
                pending,
                symbols,
                current_proto,
                ExprRewriteMode::Value,
            );
        }
        Stmt::Break | Stmt::Opaque(_) => {}
    }
}

fn rewrite_expr_list_with_pending(
    exprs: &mut [Expr],
    pending: &mut Vec<PendingTemp>,
    symbols: &SymbolTables,
    current_proto: ProtoId,
) {
    for expr in exprs {
        rewrite_expr_with_pending(
            expr,
            pending,
            symbols,
            current_proto,
            ExprRewriteMode::Value,
        );
    }
}

fn rewrite_expr_with_pending(
    expr: &mut Expr,
    pending: &mut Vec<PendingTemp>,
    symbols: &SymbolTables,
    current_proto: ProtoId,
    mode: ExprRewriteMode,
) {
    match expr {
        Expr::Local(symbol) => {
            if matches!(mode, ExprRewriteMode::Value)
                && let Some(index) = pending.iter().position(|temp| temp.symbol == *symbol)
            {
                let temp = pending.remove(index);
                *expr = temp.value;
            }
        }
        Expr::Nil
        | Expr::Bool(_)
        | Expr::Integer(_)
        | Expr::CDataInteger { .. }
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::ScopedLocal { .. }
        | Expr::Global(_)
        | Expr::Vararg
        | Expr::Opaque(_) => {}
        Expr::Unary { expr, .. } => {
            rewrite_expr_with_pending(
                expr,
                pending,
                symbols,
                current_proto,
                ExprRewriteMode::Value,
            );
        }
        Expr::Binary { left, right, .. } => {
            rewrite_expr_with_pending(
                left,
                pending,
                symbols,
                current_proto,
                ExprRewriteMode::Value,
            );
            rewrite_expr_with_pending(
                right,
                pending,
                symbols,
                current_proto,
                ExprRewriteMode::Value,
            );
        }
        Expr::Index { table, key } => {
            rewrite_expr_with_pending(
                table,
                pending,
                symbols,
                current_proto,
                ExprRewriteMode::Value,
            );
            rewrite_expr_with_pending(key, pending, symbols, current_proto, ExprRewriteMode::Value);
        }
        Expr::Field { table, .. } => {
            rewrite_expr_with_pending(
                table,
                pending,
                symbols,
                current_proto,
                ExprRewriteMode::Value,
            );
        }
        Expr::Call { function, args } => {
            rewrite_expr_with_pending(
                function,
                pending,
                symbols,
                current_proto,
                ExprRewriteMode::Value,
            );
            rewrite_expr_list_with_pending(args, pending, symbols, current_proto);
        }
        Expr::MethodCall { receiver, args, .. } => {
            rewrite_expr_with_pending(
                receiver,
                pending,
                symbols,
                current_proto,
                ExprRewriteMode::Value,
            );
            rewrite_expr_list_with_pending(args, pending, symbols, current_proto);
        }
        Expr::Function { proto, body, .. } => {
            fold_temporary_slots_in_block(body, symbols, *proto);
        }
        Expr::Table(fields) => {
            for field in fields {
                match field {
                    TableField::Value(value) | TableField::Named { value, .. } => {
                        rewrite_expr_with_pending(
                            value,
                            pending,
                            symbols,
                            current_proto,
                            ExprRewriteMode::Value,
                        );
                    }
                    TableField::KeyValue { key, value } => {
                        rewrite_expr_with_pending(
                            key,
                            pending,
                            symbols,
                            current_proto,
                            ExprRewriteMode::Value,
                        );
                        rewrite_expr_with_pending(
                            value,
                            pending,
                            symbols,
                            current_proto,
                            ExprRewriteMode::Value,
                        );
                    }
                }
            }
        }
    }
}

fn fold_temporary_slots_in_expr(expr: &mut Expr, symbols: &SymbolTables, current_proto: ProtoId) {
    let mut pending = Vec::new();
    if !try_rewrite_expr_with_pending(
        expr,
        &mut pending,
        symbols,
        current_proto,
        ExprRewriteMode::Value,
    ) {
        pending.clear();
        rewrite_expr_with_pending(
            expr,
            &mut pending,
            symbols,
            current_proto,
            ExprRewriteMode::Value,
        );
    }
}

fn expr_is_duplicable(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Nil
            | Expr::Bool(_)
            | Expr::Integer(_)
            | Expr::CDataInteger { .. }
            | Expr::Number(_)
            | Expr::String(_)
            | Expr::Local(_)
            | Expr::ScopedLocal { .. }
            | Expr::Vararg
    )
}

fn expr_has_observable_effect(expr: &Expr) -> bool {
    match expr {
        Expr::Nil
        | Expr::Bool(_)
        | Expr::Integer(_)
        | Expr::CDataInteger { .. }
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Local(_)
        | Expr::ScopedLocal { .. }
        | Expr::Vararg
        | Expr::Function { .. }
        | Expr::Opaque(_) => false,
        Expr::Global(_) | Expr::Index { .. } | Expr::Field { .. } => true,
        Expr::Unary { op, expr } => *op != AstUnaryOp::Not || expr_has_observable_effect(expr),
        Expr::Binary { left, op, right } => {
            expr_has_observable_effect(left)
                || expr_has_observable_effect(right)
                || !matches!(op, AstBinaryOp::And | AstBinaryOp::Or)
        }
        Expr::Call { .. } | Expr::MethodCall { .. } => true,
        Expr::Table(fields) => fields.iter().any(|field| match field {
            TableField::Value(value) | TableField::Named { value, .. } => {
                expr_has_observable_effect(value)
            }
            TableField::KeyValue { key, value } => {
                expr_has_observable_effect(key) || expr_has_observable_effect(value)
            }
        }),
    }
}

fn structured_region(region: &Region) -> StructuredRegion {
    match region {
        Region::Sequence(_) => StructuredRegion::SingleBlock,
        Region::Basic(_) => StructuredRegion::SingleBlock,
        Region::If { else_region, .. } if else_region.is_some() => StructuredRegion::IfElse,
        Region::If { .. } => StructuredRegion::If,
        Region::Loop { .. } => StructuredRegion::While,
        Region::RepeatUntil { .. } => StructuredRegion::RepeatUntil,
        Region::NumericFor { .. } => StructuredRegion::NumericFor,
        Region::GenericFor { .. } => StructuredRegion::GenericFor,
        Region::BreakIf { .. } => StructuredRegion::If,
        Region::BreakWith { .. } => StructuredRegion::If,
        Region::Fallback { .. } => StructuredRegion::Fallback,
    }
}

struct FunctionLift<'a> {
    raw: &'a RawProto,
    function: &'a MirFunction,
    ssa: Option<&'a SsaFunction>,
    regions: &'a RegionTree,
    symbols: SymbolTable,
    slot_values: BTreeMap<Slot, Expr>,
    method_values: BTreeMap<Slot, MethodRef>,
    pending_tables: BTreeMap<Slot, Vec<TableField>>,
    pack_values: BTreeMap<PackId, Expr>,
    call_values: BTreeMap<CallId, Expr>,
    upvalues: BTreeMap<u16, ScopedSymbol>,
    emit_slot_assignments: bool,
    assignment_symbols: BTreeMap<Slot, SymbolId>,
    declared_symbols: BTreeSet<SymbolId>,
    current_pc: u32,
    diagnostics: Vec<Diagnostic>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct TrailingLoopCondition {
    condition: SsaValueId,
    break_when_true: bool,
    condition_block: BlockId,
    prep_regions: Vec<RegionId>,
    body_regions: Vec<RegionId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct LeadingLoopCondition {
    condition: SsaValueId,
    break_when_true: bool,
    condition_block: BlockId,
    prep_regions: Vec<RegionId>,
    body_regions: Vec<RegionId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct MethodRef {
    receiver: Expr,
    receiver_slot: Slot,
    method: String,
}

impl<'a> FunctionLift<'a> {
    fn new(
        raw: &'a RawProto,
        function: &'a MirFunction,
        ssa: Option<&'a SsaFunction>,
        regions: &'a RegionTree,
        symbols: SymbolTable,
        upvalues: BTreeMap<u16, ScopedSymbol>,
    ) -> Self {
        let declared_symbols = (0..raw.num_params)
            .filter_map(|slot| symbols.symbol_for_slot_at(Slot(u16::from(slot)), 0))
            .collect();

        Self {
            raw,
            function,
            ssa,
            regions,
            symbols,
            slot_values: BTreeMap::new(),
            method_values: BTreeMap::new(),
            pending_tables: BTreeMap::new(),
            pack_values: BTreeMap::new(),
            call_values: BTreeMap::new(),
            upvalues,
            emit_slot_assignments: false,
            assignment_symbols: BTreeMap::new(),
            declared_symbols,
            current_pc: 0,
            diagnostics: Vec::new(),
        }
    }

    fn lift_region(&mut self, id: RegionId) -> Block {
        match self.regions.region(id).clone() {
            Region::Sequence(items) => {
                let mut statements = Vec::new();
                for child in items {
                    statements.extend(self.lift_region(child).statements);
                }
                Block::new(statements)
            }
            Region::Basic(block) => self.lift_block(block),
            Region::Fallback { blocks, reason } => {
                self.diagnostics.push(ast_diagnostic(
                    format!("fallback region emitted as opaque Lua: {reason}"),
                    Origin::unknown(),
                ));
                let mut statements = Vec::new();
                statements.push(Stmt::Opaque(reason));
                for block in blocks {
                    statements.extend(self.lift_block(block).statements);
                }
                Block::new(statements)
            }
            Region::If {
                condition_block,
                condition,
                condition_true_enters_then,
                then_region,
                else_region,
                join_params,
                join,
                ..
            } => {
                let raw_condition = self.expr_for_ssa_value(condition);
                if let Some((slot, expr)) = self.try_one_armed_or_expr(
                    condition,
                    raw_condition.clone(),
                    condition_true_enters_then,
                    then_region,
                    else_region,
                ) {
                    self.slot_values.insert(slot, expr);
                    return Block::default();
                }
                let mut condition = raw_condition;
                if !condition_true_enters_then {
                    condition = self.negated_condition(condition);
                }
                if let Some((slot, expr)) = self.try_chained_short_circuit_expr(
                    condition.clone(),
                    condition_block,
                    condition_true_enters_then,
                    then_region,
                    else_region,
                ) {
                    self.slot_values.insert(slot, expr);
                    return Block::default();
                }
                if let Some((slot, expr)) =
                    self.try_short_circuit_expr(condition.clone(), then_region, else_region)
                {
                    self.slot_values.insert(slot, expr);
                    return Block::default();
                }

                let incoming_slots = self.slot_values.clone();
                let incoming_emit = self.emit_slot_assignments;
                let incoming_assignment_symbols = self.assignment_symbols.clone();
                let join_symbols = if self.is_synthetic_exit(join) {
                    BTreeMap::new()
                } else {
                    let join_pc = self.block_entry_pc(join);
                    join_params
                        .iter()
                        .filter_map(|value| self.slot_for_ssa_value(*value))
                        .filter(|slot| self.slot_read_before_write_from_block(join, *slot))
                        .map(|slot| (slot, self.symbol_for_slot_at(slot, join_pc)))
                        .collect::<BTreeMap<_, _>>()
                };
                let mut statements = Vec::new();
                for (slot, symbol) in &join_symbols {
                    self.declare_slot_symbol_if_needed(*slot, *symbol, &mut statements);
                }

                self.emit_slot_assignments = true;
                self.assignment_symbols = join_symbols.clone();
                self.slot_values = incoming_slots.clone();
                let then_block = self.lift_region(then_region);
                self.slot_values = incoming_slots.clone();
                let else_block = else_region
                    .map(|region| self.lift_region(region))
                    .unwrap_or_default();
                self.emit_slot_assignments = incoming_emit;
                self.assignment_symbols = incoming_assignment_symbols;
                self.slot_values = incoming_slots;
                for (slot, symbol) in join_symbols {
                    self.slot_values.insert(slot, Expr::Local(symbol));
                }
                statements.push(Stmt::IfElse {
                    condition,
                    then_block,
                    else_block,
                });
                Block::new(statements)
            }
            Region::Loop {
                header,
                body,
                exits,
                ..
            } => self.lift_loop(header, body, &exits),
            Region::RepeatUntil {
                condition,
                condition_true_exits,
                header,
                body,
                exit,
                ..
            } => self.lift_repeat_until(condition, condition_true_exits, header, body, exit),
            Region::NumericFor {
                base,
                header,
                body,
                exits,
            } => self.lift_numeric_for(base, header, body, &exits),
            Region::GenericFor {
                base,
                vars,
                header,
                body,
                exits,
            } => self.lift_generic_for(base, vars, header, body, &exits),
            Region::BreakIf {
                condition,
                break_when_true,
                ..
            } => {
                let mut condition = self.expr_for_ssa_value(condition);
                if !break_when_true {
                    condition = self.negated_condition(condition);
                }
                Block::new(vec![Stmt::IfElse {
                    condition,
                    then_block: Block::new(vec![Stmt::Break]),
                    else_block: Block::default(),
                }])
            }
            Region::BreakWith {
                condition,
                break_when_true,
                body,
                ..
            } => self.lift_break_with_body(condition, break_when_true, body),
        }
    }

    fn lift_break_with_body(
        &mut self,
        condition: SsaValueId,
        break_when_true: bool,
        body: RegionId,
    ) -> Block {
        let mut condition = self.expr_for_ssa_value(condition);
        if !break_when_true {
            condition = self.negated_condition(condition);
        }

        let incoming_slots = self.slot_values.clone();
        let incoming_declared_symbols = self.declared_symbols.clone();
        let mut then_block = self.lift_region_without_block_terminators(body);
        then_block.statements.push(Stmt::Break);
        self.slot_values = incoming_slots;
        self.declared_symbols = incoming_declared_symbols;

        Block::new(vec![Stmt::IfElse {
            condition,
            then_block,
            else_block: Block::default(),
        }])
    }

    fn lift_loop(&mut self, header: BlockId, body: RegionId, exits: &[LoopExit]) -> Block {
        let loop_slots = self.loop_live_slots(header, body, exits);
        let mut statements = Vec::new();
        for slot in &loop_slots {
            let symbol = self.symbol_for_slot(*slot);
            let local = Expr::Local(symbol);
            let initial = self
                .slot_values
                .get(slot)
                .cloned()
                .unwrap_or_else(|| local.clone());
            if initial != local {
                self.push_local_assign(vec![symbol], vec![initial], &mut statements);
            }
            self.slot_values.insert(*slot, local);
        }

        let trailing_condition = self.trailing_loop_condition(body, exits);
        let leading_condition =
            if trailing_condition.is_none() && !exits.iter().any(|exit| exit.from == header) {
                self.leading_loop_condition(body, exits)
            } else {
                None
            };
        let condition = if let Some(trailing) = &trailing_condition {
            let prep_target = trailing
                .prep_regions
                .first()
                .and_then(|region| self.basic_region_block(*region))
                .unwrap_or(trailing.condition_block);
            let mut prep_blocks = Vec::new();
            if self.is_condition_prep_block(header, prep_target) {
                prep_blocks.push(header);
            }
            prep_blocks.extend(
                trailing
                    .prep_regions
                    .iter()
                    .filter_map(|region| self.basic_region_block(*region)),
            );
            self.materialize_condition_prep_inputs(&prep_blocks, &mut statements);

            let incoming_emit = self.emit_slot_assignments;
            let incoming_assignment_symbols = self.assignment_symbols.clone();
            self.emit_slot_assignments = false;
            self.assignment_symbols = BTreeMap::new();
            if prep_blocks.first() == Some(&header) {
                let _ = self.lift_block_instructions(header);
            }
            for prep_region in &trailing.prep_regions {
                let _ = self.lift_region_without_block_terminators(*prep_region);
            }
            self.emit_slot_assignments = incoming_emit;
            self.assignment_symbols = incoming_assignment_symbols;

            let mut condition = self.expr_for_ssa_value(trailing.condition);
            if trailing.break_when_true {
                condition = self.negated_condition(condition);
            }
            condition
        } else if let Some(leading) = &leading_condition {
            let prep_target = leading
                .prep_regions
                .first()
                .and_then(|region| self.basic_region_block(*region))
                .unwrap_or(leading.condition_block);
            let mut prep_blocks = Vec::new();
            if self.is_condition_prep_block(header, prep_target) {
                prep_blocks.push(header);
            }
            prep_blocks.extend(
                leading
                    .prep_regions
                    .iter()
                    .filter_map(|region| self.basic_region_block(*region)),
            );
            self.materialize_condition_prep_inputs(&prep_blocks, &mut statements);

            let incoming_emit = self.emit_slot_assignments;
            let incoming_assignment_symbols = self.assignment_symbols.clone();
            self.emit_slot_assignments = false;
            self.assignment_symbols = BTreeMap::new();
            if prep_blocks.first() == Some(&header) {
                let _ = self.lift_block_instructions(header);
            }
            for prep_region in &leading.prep_regions {
                let _ = self.lift_region_without_block_terminators(*prep_region);
            }
            self.emit_slot_assignments = incoming_emit;
            self.assignment_symbols = incoming_assignment_symbols;

            let mut condition = self.expr_for_ssa_value(leading.condition);
            if leading.break_when_true {
                condition = self.negated_condition(condition);
            }
            condition
        } else {
            self.loop_condition(header, exits)
        };
        let incoming_emit = self.emit_slot_assignments;
        let incoming_assignment_symbols = self.assignment_symbols.clone();
        self.emit_slot_assignments = true;
        self.assignment_symbols = self.assignment_symbols_for_slots(&loop_slots);
        let body = if let Some(trailing) = trailing_condition {
            self.lift_regions_as_sequence(&trailing.body_regions)
        } else if let Some(leading) = leading_condition {
            self.lift_regions_as_sequence(&leading.body_regions)
        } else {
            let mut statements = Vec::new();
            if self.loop_header_is_body_prep(header) {
                statements.extend(self.lift_block_instructions(header).statements);
            }
            statements.extend(self.lift_region(body).statements);
            Block::new(statements)
        };
        self.emit_slot_assignments = incoming_emit;
        self.assignment_symbols = incoming_assignment_symbols;
        for slot in loop_slots {
            self.slot_values
                .insert(slot, Expr::Local(self.symbol_for_slot(slot)));
        }
        statements.push(Stmt::While { condition, body });
        Block::new(statements)
    }

    fn materialize_condition_prep_inputs(
        &mut self,
        prep_blocks: &[BlockId],
        statements: &mut Vec<Stmt>,
    ) {
        let mut written = BTreeSet::new();
        let mut reads = BTreeSet::new();
        for block_id in prep_blocks {
            let Some(block) = self.function.blocks.get(block_id.0) else {
                continue;
            };
            for inst in &block.instructions {
                for slot in read_slots_for_lift_op(&inst.op) {
                    if !written.contains(&slot) {
                        reads.insert(slot);
                    }
                }
                written.extend(written_slots_for_lift_op(&inst.op));
            }
        }
        for slot in reads {
            self.materialize_slot(slot, statements);
        }
    }

    fn loop_header_is_body_prep(&self, header: BlockId) -> bool {
        self.function.blocks.get(header.0).is_some_and(|block| {
            !block.instructions.is_empty()
                && matches!(block.terminator, Some(MirTerminator::Goto(_)))
        })
    }

    fn lift_repeat_until(
        &mut self,
        condition: SsaValueId,
        condition_true_exits: bool,
        header: BlockId,
        body: RegionId,
        exit: BlockId,
    ) -> Block {
        let loop_slots = self.repeat_loop_carried_slots(header, body, exit);
        let mut statements = Vec::new();
        for slot in &loop_slots {
            let symbol = self.symbol_for_slot(*slot);
            let local = Expr::Local(symbol);
            let initial = self
                .slot_values
                .get(slot)
                .cloned()
                .unwrap_or_else(|| local.clone());
            if initial != local {
                self.push_local_assign(vec![symbol], vec![initial], &mut statements);
            }
            self.slot_values.insert(*slot, local);
        }

        let incoming_emit = self.emit_slot_assignments;
        let incoming_assignment_symbols = self.assignment_symbols.clone();
        self.emit_slot_assignments = true;
        self.assignment_symbols = self.assignment_symbols_for_slots(&loop_slots);
        let body = self.lift_region(body);
        let mut condition = self.expr_for_ssa_value(condition);
        if !condition_true_exits {
            condition = self.negated_condition(condition);
        }
        self.emit_slot_assignments = incoming_emit;
        self.assignment_symbols = incoming_assignment_symbols;
        for slot in loop_slots {
            self.slot_values
                .insert(slot, Expr::Local(self.symbol_for_slot(slot)));
        }

        statements.push(Stmt::RepeatUntil { body, condition });
        Block::new(statements)
    }

    fn lift_generic_for(
        &mut self,
        base: Slot,
        vars: u16,
        header: BlockId,
        body: RegionId,
        exits: &[LoopExit],
    ) -> Block {
        let var_slots = (0..vars)
            .map(|offset| Slot(base.0 + 3 + offset))
            .collect::<Vec<_>>();
        let mut control_slots = BTreeSet::from([base, Slot(base.0 + 1), Slot(base.0 + 2)]);
        control_slots.extend(var_slots.iter().copied());
        let mut loop_slots = self.loop_live_slots(header, body, exits);
        loop_slots.retain(|slot| !control_slots.contains(slot));

        let mut statements = Vec::new();
        for slot in &loop_slots {
            let symbol = self.symbol_for_slot(*slot);
            let local = Expr::Local(symbol);
            let initial = self
                .slot_values
                .get(slot)
                .cloned()
                .unwrap_or_else(|| local.clone());
            if initial != local {
                self.push_local_assign(vec![symbol], vec![initial], &mut statements);
            }
            self.slot_values.insert(*slot, local);
        }

        let iterator = self
            .slot_values
            .get(&base)
            .cloned()
            .unwrap_or_else(|| Expr::Local(self.symbol_for_slot(base)));
        let body_pc = self
            .region_entry_pc(body)
            .unwrap_or_else(|| self.block_entry_pc(header));
        let symbols = var_slots
            .iter()
            .map(|slot| self.symbol_for_slot_at(*slot, body_pc))
            .collect::<Vec<_>>();

        let incoming_emit = self.emit_slot_assignments;
        let incoming_assignment_symbols = self.assignment_symbols.clone();
        let incoming_declared_symbols = self.declared_symbols.clone();
        self.emit_slot_assignments = true;
        self.assignment_symbols = self.assignment_symbols_for_slots(&loop_slots);
        self.declared_symbols.extend(symbols.iter().copied());
        for (slot, symbol) in var_slots.iter().zip(symbols.iter().copied()) {
            self.slot_values.insert(*slot, Expr::Local(symbol));
        }
        let body = self.lift_region_without_block_terminators(body);
        self.emit_slot_assignments = incoming_emit;
        self.assignment_symbols = incoming_assignment_symbols;
        self.declared_symbols = incoming_declared_symbols;
        for slot in loop_slots {
            self.slot_values
                .insert(slot, Expr::Local(self.symbol_for_slot(slot)));
        }

        statements.push(Stmt::GenericFor {
            symbols,
            iterator: vec![iterator],
            body,
        });
        Block::new(statements)
    }

    fn lift_numeric_for(
        &mut self,
        base: Slot,
        header: BlockId,
        body: RegionId,
        exits: &[LoopExit],
    ) -> Block {
        let index_slot = Slot(base.0 + 3);
        let body_pc = self
            .region_entry_pc(body)
            .unwrap_or_else(|| self.block_entry_pc(header));
        let index_symbol = self.symbol_for_slot_at(index_slot, body_pc);
        let control_slots = BTreeSet::from([base, Slot(base.0 + 1), Slot(base.0 + 2), index_slot]);
        let mut loop_slots = self.loop_live_slots(header, body, exits);
        loop_slots.retain(|slot| !control_slots.contains(slot));

        let mut statements = Vec::new();
        for slot in &loop_slots {
            let symbol = self.symbol_for_slot(*slot);
            let local = Expr::Local(symbol);
            let initial = self
                .slot_values
                .get(slot)
                .cloned()
                .unwrap_or_else(|| local.clone());
            if initial != local {
                self.push_local_assign(vec![symbol], vec![initial], &mut statements);
            }
            self.slot_values.insert(*slot, local);
        }

        let start = self
            .slot_values
            .get(&base)
            .cloned()
            .unwrap_or_else(|| Expr::Local(self.symbol_for_slot(base)));
        let end_slot = Slot(base.0 + 1);
        let end = self
            .slot_values
            .get(&end_slot)
            .cloned()
            .unwrap_or_else(|| Expr::Local(self.symbol_for_slot(end_slot)));
        let step_slot = Slot(base.0 + 2);
        let step = self
            .slot_values
            .get(&step_slot)
            .cloned()
            .unwrap_or_else(|| Expr::Local(self.symbol_for_slot(step_slot)));

        let incoming_emit = self.emit_slot_assignments;
        let incoming_assignment_symbols = self.assignment_symbols.clone();
        let incoming_declared_symbols = self.declared_symbols.clone();
        self.emit_slot_assignments = true;
        self.assignment_symbols = self.assignment_symbols_for_slots(&loop_slots);
        self.declared_symbols.insert(index_symbol);
        self.slot_values
            .insert(index_slot, Expr::Local(index_symbol));
        let body = self.lift_region_without_block_terminators(body);
        self.emit_slot_assignments = incoming_emit;
        self.assignment_symbols = incoming_assignment_symbols;
        self.declared_symbols = incoming_declared_symbols;
        for slot in loop_slots {
            self.slot_values
                .insert(slot, Expr::Local(self.symbol_for_slot(slot)));
        }

        statements.push(Stmt::NumericFor {
            symbol: index_symbol,
            start,
            end,
            step,
            body,
        });
        Block::new(statements)
    }

    fn lift_region_without_block_terminators(&mut self, id: RegionId) -> Block {
        match self.regions.region(id).clone() {
            Region::Sequence(items) => {
                let mut statements = Vec::new();
                for child in items {
                    statements.extend(self.lift_region_without_block_terminators(child).statements);
                }
                Block::new(statements)
            }
            Region::Basic(block) => self.lift_block_instructions(block),
            _ => self.lift_region(id),
        }
    }

    fn lift_regions_as_sequence(&mut self, items: &[RegionId]) -> Block {
        let mut statements = Vec::new();
        for item in items {
            statements.extend(self.lift_region(*item).statements);
        }
        Block::new(statements)
    }

    fn lift_block_instructions(&mut self, id: BlockId) -> Block {
        let Some(block) = self.function.blocks.get(id.0) else {
            self.diagnostics.push(ast_diagnostic(
                format!("region references missing MIR block #{}", id.0),
                Origin::unknown(),
            ));
            return Block::default();
        };

        let mut statements = Vec::new();
        for inst in &block.instructions {
            self.lift_inst(inst, &mut statements);
        }
        Block::new(statements)
    }

    fn lift_block(&mut self, id: BlockId) -> Block {
        let Some(block) = self.function.blocks.get(id.0) else {
            self.diagnostics.push(ast_diagnostic(
                format!("region references missing MIR block #{}", id.0),
                Origin::unknown(),
            ));
            return Block::default();
        };

        let mut statements = Vec::new();
        for inst in &block.instructions {
            self.lift_inst(inst, &mut statements);
        }
        self.materialize_pending_tables_read_by_terminator(
            block.terminator.as_ref(),
            &mut statements,
        );
        if let Some(terminator) = &block.terminator {
            self.lift_terminator(terminator, &mut statements);
        }
        Block::new(statements)
    }

    fn try_short_circuit_expr(
        &mut self,
        condition: Expr,
        then_region: RegionId,
        else_region: Option<RegionId>,
    ) -> Option<(Slot, Expr)> {
        let else_region = else_region?;
        let (then_dst, then_value) = self.single_assignment(then_region)?;
        let (else_dst, else_value) = self.single_assignment(else_region)?;
        if then_dst != else_dst {
            return None;
        }

        let condition_slot = self.slot_for_expr(&condition)?;
        if matches!(else_value, MirValue::Slot(slot) | MirValue::RkSlot(slot) if slot == condition_slot)
        {
            let right = self.expr_for_value(&then_value);
            return Some((
                then_dst,
                Expr::Binary {
                    left: Box::new(condition),
                    op: AstBinaryOp::And,
                    right: Box::new(right),
                },
            ));
        }

        if matches!(then_value, MirValue::Slot(slot) | MirValue::RkSlot(slot) if slot == condition_slot)
        {
            let right = self.expr_for_value(&else_value);
            return Some((
                then_dst,
                Expr::Binary {
                    left: Box::new(condition),
                    op: AstBinaryOp::Or,
                    right: Box::new(right),
                },
            ));
        }

        None
    }

    fn try_one_armed_or_expr(
        &self,
        condition_value: SsaValueId,
        raw_condition: Expr,
        condition_true_enters_then: bool,
        then_region: RegionId,
        else_region: Option<RegionId>,
    ) -> Option<(Slot, Expr)> {
        if condition_true_enters_then
            || else_region.is_some_and(|region| !self.region_is_empty(region))
        {
            return None;
        }
        let slot = self.slot_for_ssa_value(condition_value)?;
        let fallback = self.slot_expr_after_region(then_region, slot)?;
        Some((
            slot,
            Expr::Binary {
                left: Box::new(raw_condition),
                op: AstBinaryOp::Or,
                right: Box::new(fallback),
            },
        ))
    }

    fn try_chained_short_circuit_expr(
        &mut self,
        condition: Expr,
        condition_block: BlockId,
        condition_true_enters_then: bool,
        then_region: RegionId,
        else_region: Option<RegionId>,
    ) -> Option<(Slot, Expr)> {
        if else_region.is_some_and(|region| !self.region_is_empty(region)) {
            return None;
        }

        let logical_false_target =
            self.logical_false_target(condition_block, condition_true_enters_then)?;
        let Region::Sequence(items) = self.regions.region(then_region) else {
            return None;
        };
        let (inner_region, prefix_items) = items.split_last()?;
        if prefix_items.is_empty() {
            return None;
        }
        let Region::If {
            condition: inner_condition,
            condition_true_enters_then: false,
            then_region: fallback_region,
            else_region: None,
            ..
        } = self.regions.region(*inner_region)
        else {
            return None;
        };
        if self.region_entry_block(*fallback_region) != Some(logical_false_target) {
            return None;
        }

        let slot = self.slot_for_ssa_value(*inner_condition)?;
        let then_value = self.slot_expr_after_regions(prefix_items, slot)?;
        let fallback_value = self.slot_expr_after_region(*fallback_region, slot)?;
        Some((
            slot,
            Expr::Binary {
                left: Box::new(Expr::Binary {
                    left: Box::new(condition),
                    op: AstBinaryOp::And,
                    right: Box::new(then_value),
                }),
                op: AstBinaryOp::Or,
                right: Box::new(fallback_value),
            },
        ))
    }

    fn logical_false_target(
        &self,
        condition_block: BlockId,
        condition_true_enters_then: bool,
    ) -> Option<BlockId> {
        let block = self.ssa?.block(condition_block)?;
        let SsaTerminator::Branch {
            then_edge,
            else_edge,
            ..
        } = &block.terminator
        else {
            return None;
        };
        Some(if condition_true_enters_then {
            else_edge.target
        } else {
            then_edge.target
        })
    }

    fn region_is_empty(&self, region: RegionId) -> bool {
        matches!(self.regions.region(region), Region::Sequence(items) if items.is_empty())
    }

    fn slot_expr_after_region(&self, region: RegionId, slot: Slot) -> Option<Expr> {
        self.slot_expr_after_regions(&[region], slot)
    }

    fn slot_expr_after_regions(&self, regions: &[RegionId], slot: Slot) -> Option<Expr> {
        let mut trial = self.expression_trial();
        if let Some(entry_pc) = regions
            .first()
            .and_then(|region| self.region_entry_pc(*region))
        {
            for pc in [entry_pc, entry_pc.saturating_add(1)] {
                let symbol = trial.symbol_for_slot_at(slot, pc);
                trial.declared_symbols.insert(symbol);
            }
        }
        for region in regions {
            let block = trial.lift_region_without_block_terminators(*region);
            if !block.statements.is_empty() {
                return None;
            }
        }
        trial.slot_values.get(&slot).cloned()
    }

    fn expression_trial(&self) -> Self {
        Self {
            raw: self.raw,
            function: self.function,
            ssa: self.ssa,
            regions: self.regions,
            symbols: self.symbols.clone(),
            slot_values: self.slot_values.clone(),
            method_values: self.method_values.clone(),
            pending_tables: self.pending_tables.clone(),
            pack_values: self.pack_values.clone(),
            call_values: self.call_values.clone(),
            upvalues: self.upvalues.clone(),
            emit_slot_assignments: false,
            assignment_symbols: BTreeMap::new(),
            declared_symbols: self.declared_symbols.clone(),
            current_pc: self.current_pc,
            diagnostics: Vec::new(),
        }
    }

    fn is_synthetic_exit(&self, block: BlockId) -> bool {
        (block == self.function.normal_exit || Some(block) == self.function.unknown_exit)
            && self.function.blocks.get(block.0).is_some_and(|block| {
                block.instructions.is_empty()
                    && matches!(
                        block.terminator,
                        Some(MirTerminator::Return {
                            values: PackUse::Explicit(ref values),
                        }) if values.is_empty()
                    )
            })
    }

    fn loop_carried_slots(&self, header: BlockId, body: RegionId) -> BTreeSet<Slot> {
        let body_written = self.loop_body_written_slots(header, body);
        self.ssa
            .and_then(|ssa| ssa.block(header))
            .map(|block| {
                block
                    .params
                    .iter()
                    .map(|param| param.slot)
                    .filter(|slot| body_written.contains(slot))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn loop_live_slots(
        &self,
        header: BlockId,
        body: RegionId,
        exits: &[LoopExit],
    ) -> BTreeSet<Slot> {
        let mut slots = self.loop_carried_slots(header, body);
        let body_written = self.loop_body_written_slots(header, body);
        for slot in body_written {
            if exits
                .iter()
                .any(|exit| self.slot_read_before_write_from_block(exit.to, slot))
            {
                slots.insert(slot);
            }
        }
        slots
    }

    fn loop_body_written_slots(&self, header: BlockId, body: RegionId) -> BTreeSet<Slot> {
        let mut written = self.region_written_slots(body);
        if self.loop_header_is_body_prep(header)
            && let Some(block) = self.function.blocks.get(header.0)
        {
            written.extend(
                block
                    .instructions
                    .iter()
                    .flat_map(|inst| written_slots_for_lift_op(&inst.op)),
            );
        }
        written
    }

    fn repeat_loop_carried_slots(
        &self,
        header: BlockId,
        body: RegionId,
        exit: BlockId,
    ) -> BTreeSet<Slot> {
        let body_read_before_write = self.region_read_before_write_slots(body);
        let mut loop_slots = self.loop_carried_slots(header, body);
        loop_slots.retain(|slot| {
            body_read_before_write.contains(slot)
                || self.slot_read_before_write_from_block(exit, *slot)
        });
        loop_slots
    }

    fn trailing_loop_condition(
        &self,
        body: RegionId,
        exits: &[LoopExit],
    ) -> Option<TrailingLoopCondition> {
        let items = self.condition_candidate_items(body)?;
        let (last, rest) = items.split_last()?;
        let Region::BreakIf {
            condition,
            break_when_true,
            from,
            to,
        } = self.regions.region(*last)
        else {
            return None;
        };
        if !exits
            .iter()
            .any(|exit| exit.from == *from && exit.to == *to)
        {
            return None;
        }

        let mut body_end = rest.len();
        let mut target = *from;
        while body_end > 0 {
            let candidate = rest[body_end - 1];
            let Some(block) = self.condition_prep_block(candidate, target) else {
                break;
            };
            target = block;
            body_end -= 1;
        }

        Some(TrailingLoopCondition {
            condition: *condition,
            break_when_true: *break_when_true,
            condition_block: *from,
            prep_regions: rest[body_end..].to_vec(),
            body_regions: rest[..body_end].to_vec(),
        })
    }

    fn leading_loop_condition(
        &self,
        body: RegionId,
        exits: &[LoopExit],
    ) -> Option<LeadingLoopCondition> {
        let items = self.condition_candidate_items(body)?;

        for (condition_index, item) in items.iter().enumerate() {
            let Region::BreakIf {
                condition,
                break_when_true,
                from,
                to,
            } = self.regions.region(*item)
            else {
                continue;
            };
            if !exits
                .iter()
                .any(|exit| exit.from == *from && exit.to == *to)
            {
                continue;
            }

            let mut prep_start = condition_index;
            let mut target = *from;
            while prep_start > 0 {
                let candidate = items[prep_start - 1];
                let Some(block) = self.condition_prep_block(candidate, target) else {
                    break;
                };
                target = block;
                prep_start -= 1;
            }
            if prep_start != 0 {
                continue;
            }

            return Some(LeadingLoopCondition {
                condition: *condition,
                break_when_true: *break_when_true,
                condition_block: *from,
                prep_regions: items[..condition_index].to_vec(),
                body_regions: items[condition_index + 1..].to_vec(),
            });
        }

        None
    }

    fn condition_candidate_items(&self, body: RegionId) -> Option<Vec<RegionId>> {
        match self.regions.region(body) {
            Region::Sequence(items) => Some(items.clone()),
            Region::BreakIf { .. } => Some(vec![body]),
            _ => None,
        }
    }

    fn basic_region_block(&self, region: RegionId) -> Option<BlockId> {
        let Region::Basic(block_id) = self.regions.region(region) else {
            return None;
        };
        Some(*block_id)
    }

    fn condition_prep_block(&self, region: RegionId, target: BlockId) -> Option<BlockId> {
        let block_id = self.basic_region_block(region)?;
        self.is_condition_prep_block(block_id, target)
            .then_some(block_id)
    }

    fn is_condition_prep_block(&self, block_id: BlockId, target: BlockId) -> bool {
        let Some(block) = self.function.blocks.get(block_id.0) else {
            return false;
        };
        let Some(MirTerminator::Goto(edge)) = &block.terminator else {
            return false;
        };
        if edge.target != target {
            return false;
        }
        block
            .instructions
            .iter()
            .all(|inst| is_condition_prep_op(&inst.op))
    }

    fn region_written_slots(&self, region: RegionId) -> BTreeSet<Slot> {
        match self.regions.region(region) {
            Region::Sequence(items) => items
                .iter()
                .flat_map(|item| self.region_written_slots(*item))
                .collect(),
            Region::Basic(block) => self
                .function
                .blocks
                .get(block.0)
                .map(|block| {
                    block
                        .instructions
                        .iter()
                        .flat_map(|inst| written_slots_for_lift_op(&inst.op))
                        .collect()
                })
                .unwrap_or_default(),
            Region::If {
                then_region,
                else_region,
                ..
            } => {
                let mut slots = self.region_written_slots(*then_region);
                if let Some(else_region) = else_region {
                    slots.extend(self.region_written_slots(*else_region));
                }
                slots
            }
            Region::Loop { body, .. }
            | Region::RepeatUntil { body, .. }
            | Region::NumericFor { body, .. }
            | Region::GenericFor { body, .. } => self.region_written_slots(*body),
            Region::BreakIf { .. } => BTreeSet::new(),
            Region::BreakWith { body, .. } => self.region_written_slots(*body),
            Region::Fallback { blocks, .. } => blocks
                .iter()
                .filter_map(|block| self.function.blocks.get(block.0))
                .flat_map(|block| {
                    block
                        .instructions
                        .iter()
                        .flat_map(|inst| written_slots_for_lift_op(&inst.op))
                })
                .collect(),
        }
    }

    fn region_read_before_write_slots(&self, region: RegionId) -> BTreeSet<Slot> {
        let mut reads = BTreeSet::new();
        let mut written = BTreeSet::new();
        self.collect_region_read_before_write_slots(region, &mut written, &mut reads);
        reads
    }

    fn collect_region_read_before_write_slots(
        &self,
        region: RegionId,
        written: &mut BTreeSet<Slot>,
        reads: &mut BTreeSet<Slot>,
    ) {
        match self.regions.region(region) {
            Region::Sequence(items) => {
                for item in items {
                    self.collect_region_read_before_write_slots(*item, written, reads);
                }
            }
            Region::Basic(block) => {
                if let Some(block) = self.function.blocks.get(block.0) {
                    for inst in &block.instructions {
                        for slot in read_slots_for_lift_op(&inst.op) {
                            if !written.contains(&slot) {
                                reads.insert(slot);
                            }
                        }
                        written.extend(written_slots_for_lift_op(&inst.op));
                    }
                    if let Some(terminator) = &block.terminator {
                        for slot in read_slots_for_lift_terminator(terminator) {
                            if !written.contains(&slot) {
                                reads.insert(slot);
                            }
                        }
                    }
                }
            }
            Region::If {
                condition,
                then_region,
                else_region,
                ..
            } => {
                if let Some(slot) = self.slot_for_ssa_value(*condition)
                    && !written.contains(&slot)
                {
                    reads.insert(slot);
                }
                let incoming = written.clone();
                let mut then_written = incoming.clone();
                self.collect_region_read_before_write_slots(*then_region, &mut then_written, reads);
                let mut else_written = incoming.clone();
                if let Some(else_region) = else_region {
                    self.collect_region_read_before_write_slots(
                        *else_region,
                        &mut else_written,
                        reads,
                    );
                }
                *written = then_written
                    .intersection(&else_written)
                    .copied()
                    .collect::<BTreeSet<_>>();
            }
            Region::BreakIf { condition, .. } => {
                if let Some(slot) = self.slot_for_ssa_value(*condition)
                    && !written.contains(&slot)
                {
                    reads.insert(slot);
                }
            }
            Region::BreakWith {
                condition, body, ..
            } => {
                if let Some(slot) = self.slot_for_ssa_value(*condition)
                    && !written.contains(&slot)
                {
                    reads.insert(slot);
                }
                let mut break_written = written.clone();
                self.collect_region_read_before_write_slots(*body, &mut break_written, reads);
            }
            Region::Loop { body, .. }
            | Region::RepeatUntil { body, .. }
            | Region::NumericFor { body, .. }
            | Region::GenericFor { body, .. } => {
                let mut nested_written = written.clone();
                self.collect_region_read_before_write_slots(*body, &mut nested_written, reads);
            }
            Region::Fallback { blocks, .. } => {
                for block in blocks {
                    if let Some(block) = self.function.blocks.get(block.0) {
                        for inst in &block.instructions {
                            for slot in read_slots_for_lift_op(&inst.op) {
                                if !written.contains(&slot) {
                                    reads.insert(slot);
                                }
                            }
                            written.extend(written_slots_for_lift_op(&inst.op));
                        }
                    }
                }
            }
        }
    }

    fn slot_read_before_write_from_block(&self, start: BlockId, slot: Slot) -> bool {
        let mut stack = vec![start];
        let mut visited = BTreeSet::new();

        while let Some(block_id) = stack.pop() {
            if !visited.insert(block_id) {
                continue;
            }
            let Some(block) = self.function.blocks.get(block_id.0) else {
                continue;
            };

            let mut killed = false;
            for inst in &block.instructions {
                if read_slots_for_lift_op(&inst.op).contains(&slot) {
                    return true;
                }
                if written_slots_for_lift_op(&inst.op).contains(&slot) {
                    killed = true;
                    break;
                }
            }
            if killed {
                continue;
            }

            let Some(terminator) = &block.terminator else {
                continue;
            };
            if read_slots_for_lift_terminator(terminator).contains(&slot) {
                return true;
            }
            stack.extend(successors_for_lift_terminator(terminator));
        }

        false
    }

    fn loop_condition(&mut self, header: BlockId, exits: &[LoopExit]) -> Expr {
        let Some(ssa) = self.ssa else {
            self.diagnostics.push(ast_diagnostic(
                "SSA function is missing while lifting loop condition",
                Origin::unknown(),
            ));
            return Expr::Bool(true);
        };
        let Some(block) = ssa.block(header) else {
            self.diagnostics.push(ast_diagnostic(
                format!("loop header block #{} is missing from SSA", header.0),
                Origin::unknown(),
            ));
            return Expr::Bool(true);
        };
        let SsaTerminator::Branch {
            condition,
            then_edge,
            else_edge,
        } = &block.terminator
        else {
            self.diagnostics.push(ast_diagnostic(
                format!(
                    "loop header block #{} is not a conditional branch",
                    header.0
                ),
                Origin::unknown(),
            ));
            return Expr::Bool(true);
        };

        let condition = self.expr_for_ssa_value(*condition);
        let then_exits = exits
            .iter()
            .any(|exit| exit.from == header && exit.to == then_edge.target);
        let else_exits = exits
            .iter()
            .any(|exit| exit.from == header && exit.to == else_edge.target);
        match (then_exits, else_exits) {
            (false, true) => condition,
            (true, false) => self.negated_condition(condition),
            _ => {
                self.diagnostics.push(ast_diagnostic(
                    format!(
                        "loop header block #{} does not expose a single conditional exit",
                        header.0
                    ),
                    Origin::unknown(),
                ));
                condition
            }
        }
    }

    fn negated_condition(&self, condition: Expr) -> Expr {
        match condition {
            Expr::Binary { left, op, right } => {
                let Some(op) = negated_binary_op(op) else {
                    return Expr::Unary {
                        op: AstUnaryOp::Not,
                        expr: Box::new(Expr::Binary { left, op, right }),
                    };
                };
                Expr::Binary { left, op, right }
            }
            condition => Expr::Unary {
                op: AstUnaryOp::Not,
                expr: Box::new(condition),
            },
        }
    }

    fn single_assignment(&self, region: RegionId) -> Option<(Slot, MirValue)> {
        let Region::Basic(block_id) = self.regions.region(region) else {
            return None;
        };
        let block = self.function.blocks.get(block_id.0)?;
        if block.instructions.len() != 1 {
            return None;
        }
        if !matches!(block.terminator, Some(MirTerminator::Goto(_))) {
            return None;
        }
        let MirOp::Assign { dst, value } = &block.instructions[0].op else {
            return None;
        };
        Some((*dst, value.clone()))
    }

    fn slot_for_expr(&self, expr: &Expr) -> Option<Slot> {
        let Expr::Local(symbol) = expr else {
            return None;
        };
        match self.symbols.kind(*symbol)? {
            SymbolKind::Local { slot } | SymbolKind::Temporary { slot } => Some(*slot),
            SymbolKind::Upvalue { .. } | SymbolKind::CapturedLocal { .. } => None,
        }
    }

    fn lift_inst(&mut self, inst: &MirInst, statements: &mut Vec<Stmt>) {
        let incoming_pc = self.current_pc;
        self.current_pc = origin_pc_after(&inst.origin);
        self.materialize_pending_tables_before_op(&inst.op, statements);
        for slot in written_slots_for_lift_op(&inst.op) {
            self.clear_method_refs_for_written_slot(slot);
        }
        match &inst.op {
            MirOp::Assign { dst, value } => {
                let expr = self.expr_for_value(value);
                self.write_slot(*dst, expr, statements);
            }
            MirOp::LoadRangeNil { first, last } => {
                for slot in first.0..=last.0 {
                    self.slot_values.insert(Slot(slot), Expr::Nil);
                }
            }
            MirOp::GetGlobal {
                dst, name_constant, ..
            } => {
                let expr = self.global_expr(*name_constant, inst.origin.clone());
                self.write_slot(*dst, expr, statements);
            }
            MirOp::SetGlobal {
                src, name_constant, ..
            } => {
                let target = self.global_expr(*name_constant, inst.origin.clone());
                let value = self.expr_for_value(src);
                self.push_assign_or_function_assign(target, value, statements);
            }
            MirOp::GetUpvalue { dst, upvalue } => {
                let expr = self.upvalue_expr(*upvalue);
                self.slot_values.insert(*dst, expr);
            }
            MirOp::SetUpvalue { upvalue, value } => {
                let target = self.upvalue_expr(*upvalue);
                let value = self.expr_for_value(value);
                self.push_assign_or_function_assign(target, value, statements);
            }
            MirOp::GetTable {
                dst, table, key, ..
            } => {
                let table = self.expr_for_value(table);
                let expr = self.field_or_index_expr(table, key);
                self.write_slot(*dst, expr, statements);
            }
            MirOp::SelfMethod {
                dst,
                receiver_dst,
                table,
                key,
                ..
            } => {
                let receiver = self.expr_for_value(table);
                let receiver = if expr_can_be_reused_as_receiver(&receiver) {
                    receiver
                } else {
                    self.materialize_expr_in_slot(*receiver_dst, receiver, statements)
                };
                let method = self.field_or_index_expr(receiver.clone(), key);
                self.slot_values.insert(*dst, method);
                self.slot_values.insert(*receiver_dst, receiver);
                if let Some(method) = self.field_name_for_value(key) {
                    self.method_values.insert(
                        *dst,
                        MethodRef {
                            receiver: self.slot_values.get(receiver_dst).cloned().unwrap_or_else(
                                || Expr::Local(self.symbol_for_slot(*receiver_dst)),
                            ),
                            receiver_slot: *receiver_dst,
                            method,
                        },
                    );
                }
            }
            MirOp::SetTable {
                table, key, value, ..
            } => {
                if let MirValue::Slot(slot) | MirValue::RkSlot(slot) = table
                    && self.pending_tables.contains_key(slot)
                {
                    let value = self.expr_for_value(value);
                    let field = self.table_field_for_key_value(key, value);
                    self.pending_tables.entry(*slot).or_default().push(field);
                    return;
                }
                let target = {
                    let table = self.expr_for_value(table);
                    self.field_or_index_expr(table, key)
                };
                let value = self.expr_for_value(value);
                self.push_assign_or_function_assign(target, value, statements);
            }
            MirOp::NewTable { dst, .. } => {
                self.pending_tables.insert(*dst, Vec::new());
                self.slot_values.remove(dst);
            }
            MirOp::Binary {
                op,
                dst,
                left,
                right,
                ..
            } => {
                let expr = Expr::Binary {
                    left: Box::new(self.expr_for_value(left)),
                    op: ast_binary_op(*op),
                    right: Box::new(self.expr_for_value(right)),
                };
                self.write_slot(*dst, expr, statements);
            }
            MirOp::Unary { op, dst, value, .. } => {
                let expr = Expr::Unary {
                    op: ast_unary_op(*op),
                    expr: Box::new(self.expr_for_value(value)),
                };
                self.write_slot(*dst, expr, statements);
            }
            MirOp::Concat { dst, values, .. } => {
                let expr = values
                    .iter()
                    .rev()
                    .map(|value| self.expr_for_value(value))
                    .reduce(|right, left| Expr::Binary {
                        left: Box::new(left),
                        op: AstBinaryOp::Concat,
                        right: Box::new(right),
                    })
                    .unwrap_or_else(|| Expr::Opaque("empty concat".to_string()));
                self.write_slot(*dst, expr, statements);
            }
            MirOp::Call {
                id,
                callee,
                args,
                result,
                tail,
                ..
            } => {
                let expr = self
                    .method_call_expr(callee, args)
                    .unwrap_or_else(|| Expr::Call {
                        function: Box::new(self.expr_for_value(callee)),
                        args: self.exprs_for_pack_use(args),
                    });
                self.call_values.insert(*id, expr.clone());
                self.pack_values.insert(*result, expr.clone());
                if *tail {
                    return;
                }
                if let Some(base) = self.pack_feeds_generic_for(*result, self.current_pc) {
                    self.slot_values.insert(base, expr);
                    self.current_pc = incoming_pc.max(self.current_pc);
                    return;
                }
                let result_slots = self.pack_result_slots(*result);
                if result_slots.len() > 1
                    && !self.result_slots_feed_generic_for(&result_slots, self.current_pc)
                {
                    for slot in &result_slots {
                        self.clear_method_refs_for_written_slot(*slot);
                    }
                    self.write_multi_result_slots(&result_slots, expr, statements);
                } else if let Some(first_slot) = result_slots.first() {
                    self.clear_method_refs_for_written_slot(*first_slot);
                    self.write_slot(*first_slot, expr, statements);
                } else {
                    match self.pack_tail(*result) {
                        Some(PackTail::Closed) => statements.push(Stmt::Expr(expr)),
                        Some(PackTail::Open) => {}
                        None => {
                            statements.push(Stmt::Expr(expr));
                            self.diagnostics.push(ast_diagnostic(
                                format!("call #{id:?} result pack is missing"),
                                inst.origin.clone(),
                            ));
                        }
                    }
                }
            }
            MirOp::Closure {
                dst,
                proto,
                captures,
                ..
            } => {
                for capture in captures {
                    if let CaptureSource::ParentSlot(slot) = capture.source
                        && slot != *dst
                    {
                        self.materialize_slot(slot, statements);
                    }
                }
                let expr = Expr::Function {
                    proto: *proto,
                    params: Vec::new(),
                    is_vararg: false,
                    body: Block::new(vec![Stmt::Opaque(format!(
                        "nested proto #{} body emitted separately",
                        proto.0
                    ))]),
                };
                if captures
                    .iter()
                    .any(|capture| matches!(capture.source, CaptureSource::ParentSlot(slot) if slot == *dst))
                {
                    let future_pc =
                        origin_pc_after(&inst.origin).saturating_add(captures.len() as u32);
                    if let Some(symbol) = self.symbols.symbol_for_slot_at(*dst, future_pc)
                        && self.should_declare_symbol(symbol)
                    {
                        if !self.declared_symbols.contains(&symbol) {
                            self.push_local_assign(vec![symbol], Vec::new(), statements);
                        }
                        self.push_assign_or_function_assign(Expr::Local(symbol), expr, statements);
                        self.slot_values.insert(*dst, Expr::Local(symbol));
                        return;
                    }
                }
                self.write_slot(*dst, expr, statements);
            }
            MirOp::SetList { table, values, .. } => {
                let fields = self
                    .exprs_for_pack_use(values)
                    .into_iter()
                    .map(TableField::Value)
                    .collect();
                if let Some(pending) = self.pending_tables.get_mut(table) {
                    pending.extend(fields);
                    return;
                }
                let symbol = self.symbol_for_slot(*table);
                if self.should_materialize_local_write(symbol) {
                    self.push_local_assign(vec![symbol], vec![Expr::Table(fields)], statements);
                } else {
                    statements.push(Stmt::Assign {
                        targets: vec![Expr::Local(symbol)],
                        values: vec![Expr::Table(fields)],
                    });
                }
                self.slot_values.insert(*table, Expr::Local(symbol));
            }
            MirOp::NumericForPrepare { .. }
            | MirOp::NumericForStep { .. }
            | MirOp::GenericForStep { .. } => {}
            MirOp::CloseUpvalues { .. } => {}
            MirOp::Vararg { dst, values } => {
                let slots = self.vararg_slots(*values);
                if slots.is_empty() {
                    self.slot_values.insert(*dst, Expr::Vararg);
                } else {
                    let symbols = slots
                        .iter()
                        .map(|slot| self.symbol_for_slot(*slot))
                        .collect::<Vec<_>>();
                    self.push_local_assign(symbols, vec![Expr::Vararg], statements);
                    for slot in slots {
                        self.slot_values
                            .insert(slot, Expr::Local(self.symbol_for_slot(slot)));
                    }
                }
            }
            MirOp::Unsupported { opcode, reason } => {
                self.diagnostics.push(ast_diagnostic(
                    format!("unsupported MIR op {opcode}: {reason}"),
                    inst.origin.clone(),
                ));
                statements.push(Stmt::Opaque(format!("{opcode}: {reason}")));
            }
        }
        self.materialize_newly_active_symbols(statements);
        self.current_pc = incoming_pc.max(self.current_pc);
    }

    fn result_slots_feed_generic_for(&self, slots: &[Slot], after_pc: u32) -> bool {
        let Some(base) = slots.first() else {
            return false;
        };
        slots.len() >= 3 && self.generic_for_step_after(*base, after_pc)
    }

    fn pack_feeds_generic_for(&self, pack: PackId, after_pc: u32) -> Option<Slot> {
        let slots = self.pack_result_slots(pack);
        let base = *slots.first()?;
        (slots.len() >= 3 && self.generic_for_step_after(base, after_pc)).then_some(base)
    }

    fn generic_for_step_after(&self, base: Slot, after_pc: u32) -> bool {
        self.function.blocks.iter().any(|block| {
            block.instructions.iter().any(|inst| {
                matches!(inst.op, MirOp::GenericForStep { base: step_base, .. }
                    if step_base == base && origin_pc_after(&inst.origin) > after_pc)
            })
        })
    }

    fn write_multi_result_slots(
        &mut self,
        slots: &[Slot],
        value: Expr,
        statements: &mut Vec<Stmt>,
    ) {
        if self.emit_slot_assignments
            && slots
                .iter()
                .any(|slot| self.assignment_symbols.contains_key(slot))
        {
            let symbols = slots
                .iter()
                .map(|slot| {
                    self.assignment_symbols
                        .get(slot)
                        .copied()
                        .unwrap_or_else(|| self.symbol_for_slot(*slot))
                })
                .collect::<Vec<_>>();
            let targets = symbols.iter().copied().map(Expr::Local).collect::<Vec<_>>();
            statements.push(Stmt::Assign {
                targets,
                values: vec![value],
            });
            for (slot, symbol) in slots.iter().zip(symbols) {
                self.slot_values.insert(*slot, Expr::Local(symbol));
            }
        } else {
            let symbols = slots
                .iter()
                .map(|slot| self.symbol_for_slot(*slot))
                .collect::<Vec<_>>();
            self.push_local_assign(symbols, vec![value], statements);
            for slot in slots {
                self.slot_values
                    .insert(*slot, Expr::Local(self.symbol_for_slot(*slot)));
            }
        }
    }

    fn lift_terminator(&mut self, terminator: &MirTerminator, statements: &mut Vec<Stmt>) {
        match terminator {
            MirTerminator::Return { values } => {
                statements.push(Stmt::Return(self.exprs_for_pack_use(values)));
            }
            MirTerminator::TailCall { call } => {
                if let Some(expr) = self.call_values.get(call).cloned() {
                    statements.push(Stmt::Return(vec![expr]));
                } else {
                    self.diagnostics.push(ast_diagnostic(
                        format!("tail call #{call:?} does not reference a lifted call"),
                        Origin::unknown(),
                    ));
                    statements.push(Stmt::Opaque("unlifted tailcall terminator".to_string()));
                }
            }
            MirTerminator::Goto(_) => {}
            MirTerminator::Branch { .. } | MirTerminator::UnknownControl { .. } => {
                self.diagnostics.push(ast_diagnostic(
                    "MIR terminator is not lifted to Lua AST yet",
                    Origin::unknown(),
                ));
                statements.push(Stmt::Opaque("unlifted control terminator".to_string()));
            }
        }
    }

    fn expr_for_value(&mut self, value: &MirValue) -> Expr {
        match value {
            MirValue::Slot(slot) | MirValue::RkSlot(slot) => self
                .slot_values
                .get(slot)
                .cloned()
                .unwrap_or_else(|| Expr::Local(self.symbol_for_slot(*slot))),
            MirValue::Constant(index) | MirValue::RkConstant(index) => self.constant_expr(*index),
            MirValue::Upvalue(upvalue) => self.upvalue_expr(*upvalue),
            MirValue::Primitive(Primitive::Nil) => Expr::Nil,
            MirValue::Primitive(Primitive::Bool(value)) => Expr::Bool(*value),
            MirValue::Integer(value) => Expr::Integer(i64::from(*value)),
            MirValue::FloatBits(bits) => Expr::Number(luna_bytecode::raw::FloatBits(*bits)),
            MirValue::Compare { op, left, right } => {
                let left = self.expr_for_value(left);
                let right = self.expr_for_value(right);
                compare_expr(left, *op, right)
            }
            MirValue::NumericForCondition { base } => {
                Expr::Opaque(format!("numeric_for_condition_r{}", base.0))
            }
            MirValue::GenericForCondition { base, .. } => {
                Expr::Opaque(format!("generic_for_condition_r{}", base.0))
            }
        }
    }

    fn expr_for_ssa_value(&mut self, value: SsaValueId) -> Expr {
        let Some(ssa) = self.ssa else {
            self.diagnostics.push(ast_diagnostic(
                "SSA function is missing while lifting region condition",
                Origin::unknown(),
            ));
            return Expr::Opaque(format!("ssa{}", value.0));
        };
        let Some(value) = ssa.values.get(value.0) else {
            self.diagnostics.push(ast_diagnostic(
                "region condition references missing SSA value",
                Origin::unknown(),
            ));
            return Expr::Opaque(format!("ssa{}", value.0));
        };
        match &value.kind {
            SsaValueKind::EntryParam(slot)
            | SsaValueKind::BlockParam { slot, .. }
            | SsaValueKind::SlotWrite { slot, .. }
            | SsaValueKind::EdgeAssignment { slot, .. }
            | SsaValueKind::UndefinedSlot(slot) => self
                .slot_values
                .get(slot)
                .cloned()
                .unwrap_or_else(|| Expr::Local(self.symbol_for_slot(*slot))),
            SsaValueKind::Literal(value) => self.expr_for_value(value),
        }
    }

    fn slot_for_ssa_value(&self, value: SsaValueId) -> Option<Slot> {
        let value = self.ssa?.values.get(value.0)?;
        match &value.kind {
            SsaValueKind::EntryParam(slot)
            | SsaValueKind::BlockParam { slot, .. }
            | SsaValueKind::SlotWrite { slot, .. }
            | SsaValueKind::EdgeAssignment { slot, .. }
            | SsaValueKind::UndefinedSlot(slot) => Some(*slot),
            SsaValueKind::Literal(_) => None,
        }
    }

    fn write_slot(&mut self, slot: Slot, value: Expr, statements: &mut Vec<Stmt>) {
        if self.emit_slot_assignments
            && let Some(symbol) = self.assignment_symbols.get(&slot).copied()
        {
            statements.push(Stmt::Assign {
                targets: vec![Expr::Local(symbol)],
                values: vec![value],
            });
            self.slot_values.insert(slot, Expr::Local(symbol));
            return;
        }

        let symbol = self.symbol_for_slot(slot);
        if self.should_materialize_local_write(symbol) {
            self.push_local_assign(vec![symbol], vec![value], statements);
            self.slot_values.insert(slot, Expr::Local(symbol));
        } else {
            self.slot_values.insert(slot, value);
        }
    }

    fn materialize_slot(&mut self, slot: Slot, statements: &mut Vec<Stmt>) -> SymbolId {
        let symbol = self.symbol_for_slot(slot);
        if matches!(self.slot_values.get(&slot), Some(Expr::Local(existing)) if *existing == symbol)
        {
            return symbol;
        }
        let value = self
            .pending_tables
            .remove(&slot)
            .map(Expr::Table)
            .or_else(|| self.slot_values.get(&slot).cloned())
            .unwrap_or(Expr::Local(symbol));
        if self.declared_symbols.contains(&symbol) {
            statements.push(Stmt::Assign {
                targets: vec![Expr::Local(symbol)],
                values: vec![value],
            });
        } else {
            self.push_local_assign(vec![symbol], vec![value], statements);
        }
        self.slot_values.insert(slot, Expr::Local(symbol));
        symbol
    }

    fn materialize_expr_in_slot(
        &mut self,
        slot: Slot,
        value: Expr,
        statements: &mut Vec<Stmt>,
    ) -> Expr {
        let symbol = self.symbol_for_slot(slot);
        if self.declared_symbols.contains(&symbol) {
            statements.push(Stmt::Assign {
                targets: vec![Expr::Local(symbol)],
                values: vec![value],
            });
        } else {
            self.push_local_assign(vec![symbol], vec![value], statements);
        }
        let local = Expr::Local(symbol);
        self.slot_values.insert(slot, local.clone());
        local
    }

    fn materialize_pending_tables_before_op(&mut self, op: &MirOp, statements: &mut Vec<Stmt>) {
        let mut reads = read_slots_for_lift_op(op)
            .into_iter()
            .collect::<BTreeSet<_>>();
        match op {
            MirOp::SetTable { table, .. } => {
                if let MirValue::Slot(slot) | MirValue::RkSlot(slot) = table
                    && self.pending_tables.contains_key(slot)
                {
                    reads.remove(slot);
                }
            }
            MirOp::SetList { table, .. } if self.pending_tables.contains_key(table) => {
                reads.remove(table);
            }
            _ => {}
        }

        for slot in reads {
            self.materialize_pending_table(slot, statements);
        }
    }

    fn materialize_pending_tables_read_by_terminator(
        &mut self,
        terminator: Option<&MirTerminator>,
        statements: &mut Vec<Stmt>,
    ) {
        let Some(terminator) = terminator else {
            return;
        };
        for slot in read_slots_for_lift_terminator(terminator) {
            self.materialize_pending_table(slot, statements);
        }
    }

    fn materialize_pending_table(&mut self, slot: Slot, statements: &mut Vec<Stmt>) {
        let Some(fields) = self.pending_tables.remove(&slot) else {
            return;
        };
        let symbol = self.symbol_for_slot(slot);
        let value = Expr::Table(fields);
        if self.declared_symbols.contains(&symbol) {
            statements.push(Stmt::Assign {
                targets: vec![Expr::Local(symbol)],
                values: vec![value],
            });
        } else {
            self.push_local_assign(vec![symbol], vec![value], statements);
        }
        self.slot_values.insert(slot, Expr::Local(symbol));
    }

    fn declare_slot_symbol_if_needed(
        &mut self,
        slot: Slot,
        symbol: SymbolId,
        statements: &mut Vec<Stmt>,
    ) {
        if self.declared_symbols.contains(&symbol) {
            return;
        }
        let value = self
            .pending_tables
            .remove(&slot)
            .map(Expr::Table)
            .or_else(|| self.slot_values.get(&slot).cloned())
            .filter(|value| !matches!(value, Expr::Local(existing) if *existing == symbol));
        let values = value.into_iter().collect();
        self.push_local_assign(vec![symbol], values, statements);
        self.slot_values.insert(slot, Expr::Local(symbol));
    }

    fn materialize_newly_active_symbols(&mut self, statements: &mut Vec<Stmt>) {
        let mut pending = Vec::new();
        for slot in 0..self.function.register_count {
            let slot = Slot(slot);
            let symbol = self.symbol_for_slot(slot);
            if self.declared_symbols.contains(&symbol) || !self.should_declare_symbol(symbol) {
                continue;
            }
            if self.pending_tables.contains_key(&slot) {
                pending.push((slot, symbol, None));
                continue;
            }
            let Some(value) = self.slot_values.get(&slot).cloned() else {
                continue;
            };
            if matches!(value, Expr::Local(existing) if existing == symbol) {
                continue;
            }
            pending.push((slot, symbol, Some(value)));
        }
        for (slot, symbol, value) in pending {
            let value = value
                .or_else(|| self.pending_tables.remove(&slot).map(Expr::Table))
                .unwrap_or(Expr::Local(symbol));
            self.push_local_assign(vec![symbol], vec![value], statements);
            self.slot_values.insert(slot, Expr::Local(symbol));
        }
    }

    fn should_materialize_local_write(&self, symbol: SymbolId) -> bool {
        !self.declared_symbols.contains(&symbol) && self.should_declare_symbol(symbol)
    }

    fn should_declare_symbol(&self, symbol: SymbolId) -> bool {
        matches!(
            self.symbols.kind(symbol),
            Some(SymbolKind::Local { .. } | SymbolKind::CapturedLocal { .. })
        )
    }

    fn push_local_assign(
        &mut self,
        symbols: Vec<SymbolId>,
        values: Vec<Expr>,
        statements: &mut Vec<Stmt>,
    ) {
        self.declared_symbols.extend(symbols.iter().copied());
        statements.push(Stmt::LocalAssign { symbols, values });
    }

    fn push_assign_or_function_assign(
        &mut self,
        target: Expr,
        value: Expr,
        statements: &mut Vec<Stmt>,
    ) {
        match value {
            Expr::Function {
                proto,
                params,
                is_vararg,
                body,
            } if expr_can_be_function_assign_target(&target) => {
                statements.push(Stmt::FunctionAssign {
                    target,
                    proto,
                    params,
                    is_vararg,
                    body,
                });
            }
            value => statements.push(Stmt::Assign {
                targets: vec![target],
                values: vec![value],
            }),
        }
    }

    fn upvalue_expr(&mut self, upvalue: u16) -> Expr {
        if let Some(symbol) = self.upvalues.get(&upvalue) {
            return Expr::ScopedLocal {
                proto: symbol.proto,
                symbol: symbol.symbol,
            };
        }
        self.diagnostics.push(ast_diagnostic(
            format!(
                "upvalue {upvalue} in proto #{} has no resolved capture source",
                self.function.proto.0
            ),
            Origin::unknown(),
        ));
        Expr::Opaque(format!("upvalue{upvalue}"))
    }

    fn exprs_for_pack_use(&mut self, values: &PackUse) -> Vec<Expr> {
        match values {
            PackUse::Explicit(values) => values
                .iter()
                .map(|value| self.expr_for_value(value))
                .collect(),
            PackUse::PrefixPack { prefix, pack } => {
                let mut values = prefix
                    .iter()
                    .map(|value| self.expr_for_value(value))
                    .collect::<Vec<_>>();
                values.extend(self.exprs_for_pack_id(*pack));
                values
            }
            PackUse::RegisterRange { base, values } => match values {
                PackArity::Fixed(count) => (0..*count)
                    .map(|offset| self.expr_for_value(&MirValue::Slot(Slot(base.0 + offset))))
                    .collect(),
                PackArity::Open => {
                    self.diagnostics.push(ast_diagnostic(
                        "open register range is emitted as vararg placeholder",
                        Origin::unknown(),
                    ));
                    vec![Expr::Vararg]
                }
            },
            PackUse::Pack(pack) => self.exprs_for_pack_id(*pack),
        }
    }

    fn method_call_expr(&mut self, callee: &MirValue, args: &PackUse) -> Option<Expr> {
        let callee_slot = match callee {
            MirValue::Slot(slot) | MirValue::RkSlot(slot) => *slot,
            _ => return None,
        };
        let method = self.method_values.get(&callee_slot).cloned()?;
        let args = self.method_call_args(args, method.receiver_slot)?;
        Some(Expr::MethodCall {
            receiver: Box::new(method.receiver),
            method: method.method,
            args,
        })
    }

    fn clear_method_refs_for_written_slot(&mut self, slot: Slot) {
        self.method_values.remove(&slot);
        self.method_values
            .retain(|_, method| method.receiver_slot != slot);
    }

    fn method_call_args(&mut self, args: &PackUse, receiver_slot: Slot) -> Option<Vec<Expr>> {
        match args {
            PackUse::Explicit(values) => {
                let (first, rest) = values.split_first()?;
                is_receiver_value(first, receiver_slot).then(|| {
                    rest.iter()
                        .map(|value| self.expr_for_value(value))
                        .collect()
                })
            }
            PackUse::PrefixPack { prefix, pack } => {
                let (first, rest) = prefix.split_first()?;
                if !is_receiver_value(first, receiver_slot) {
                    return None;
                }
                let mut values = rest
                    .iter()
                    .map(|value| self.expr_for_value(value))
                    .collect::<Vec<_>>();
                values.extend(self.exprs_for_pack_id(*pack));
                Some(values)
            }
            PackUse::RegisterRange { base, values } => match values {
                PackArity::Fixed(count) if *base == receiver_slot && *count >= 1 => Some(
                    (1..*count)
                        .map(|offset| self.expr_for_value(&MirValue::Slot(Slot(base.0 + offset))))
                        .collect(),
                ),
                PackArity::Fixed(_) | PackArity::Open => None,
            },
            PackUse::Pack(_) => None,
        }
    }

    fn field_or_index_expr(&mut self, table: Expr, key: &MirValue) -> Expr {
        if let Some(name) = self.field_name_for_value(key) {
            Expr::Field {
                table: Box::new(table),
                name,
            }
        } else {
            Expr::Index {
                table: Box::new(table),
                key: Box::new(self.expr_for_value(key)),
            }
        }
    }

    fn table_field_for_key_value(&mut self, key: &MirValue, value: Expr) -> TableField {
        if let Some(name) = self.field_name_for_value(key) {
            TableField::Named { name, value }
        } else {
            TableField::KeyValue {
                key: self.expr_for_value(key),
                value,
            }
        }
    }

    fn field_name_for_value(&self, value: &MirValue) -> Option<String> {
        let index = match value {
            MirValue::Constant(index) | MirValue::RkConstant(index) => *index,
            _ => return None,
        };
        let Constant::String(value) = self.raw.constants.get(index as usize)? else {
            return None;
        };
        let name = std::str::from_utf8(&value.0).ok()?;
        is_lua_identifier(name).then(|| name.to_string())
    }

    fn exprs_for_pack_id(&mut self, pack: PackId) -> Vec<Expr> {
        if let Some(expr) = self.pack_values.get(&pack).cloned() {
            return vec![expr];
        }
        let Some(pack) = self.function.packs.get(pack.0) else {
            self.diagnostics.push(ast_diagnostic(
                "pack use references missing MIR pack",
                Origin::unknown(),
            ));
            return vec![Expr::Opaque("missing pack".to_string())];
        };
        let mut values = pack
            .known_prefix
            .iter()
            .map(|value| self.expr_for_value(value))
            .collect::<Vec<_>>();
        if matches!(pack.producer, PackProducer::Vararg(_)) && pack.tail == PackTail::Open {
            values.push(Expr::Vararg);
        }
        values
    }

    fn constant_expr(&mut self, index: u32) -> Expr {
        match self.raw.constants.get(index as usize) {
            Some(Constant::Nil) => Expr::Nil,
            Some(Constant::Boolean(value)) => Expr::Bool(*value),
            Some(Constant::Integer(value)) => Expr::Integer(*value),
            Some(Constant::Int64(value)) => Expr::CDataInteger {
                value: *value as u64,
                unsigned: false,
            },
            Some(Constant::UInt64(value)) => Expr::CDataInteger {
                value: *value,
                unsigned: true,
            },
            Some(Constant::Number(value)) => Expr::Number(*value),
            Some(Constant::String(value)) => Expr::String(value.clone()),
            Some(Constant::ChildProto(proto)) => Expr::Function {
                proto: *proto,
                params: Vec::new(),
                is_vararg: false,
                body: Block::new(vec![Stmt::Opaque(format!(
                    "nested proto #{} body emitted separately",
                    proto.0
                ))]),
            },
            Some(Constant::Opaque { tag, .. }) => {
                self.diagnostics.push(ast_diagnostic(
                    format!("opaque constant tag {tag} cannot be rendered exactly"),
                    Origin::unknown(),
                ));
                Expr::Opaque(format!("opaque_constant_{tag}"))
            }
            None => {
                self.diagnostics.push(ast_diagnostic(
                    format!("constant K{index} is outside prototype constant table"),
                    Origin::unknown(),
                ));
                Expr::Opaque(format!("K{index}"))
            }
        }
    }

    fn global_expr(&mut self, index: u32, origin: Origin) -> Expr {
        match self.raw.constants.get(index as usize) {
            Some(Constant::String(bytes)) => match std::str::from_utf8(&bytes.0) {
                Ok(name) if is_lua_identifier(name) => Expr::Global(name.to_string()),
                Ok(name) => Expr::Opaque(format!("_G[{name:?}]")),
                Err(_) => {
                    self.diagnostics
                        .push(ast_diagnostic("global name constant is not UTF-8", origin));
                    Expr::Opaque(format!("global_K{index}"))
                }
            },
            _ => {
                self.diagnostics.push(ast_diagnostic(
                    format!("global name K{index} is not a string constant"),
                    origin,
                ));
                Expr::Opaque(format!("global_K{index}"))
            }
        }
    }

    fn symbol_for_slot(&self, slot: Slot) -> SymbolId {
        self.symbol_for_slot_at(slot, self.current_pc)
    }

    fn symbol_for_slot_at(&self, slot: Slot, pc: u32) -> SymbolId {
        self.symbols
            .symbol_for_slot_at(slot, pc)
            .unwrap_or(SymbolId(slot.0 as usize))
    }

    fn assignment_symbols_for_slots(&self, slots: &BTreeSet<Slot>) -> BTreeMap<Slot, SymbolId> {
        slots
            .iter()
            .map(|slot| (*slot, self.symbol_for_slot(*slot)))
            .collect()
    }

    fn block_entry_pc(&self, block_id: BlockId) -> u32 {
        let Some(block) = self.function.blocks.get(block_id.0) else {
            return self.current_pc;
        };
        block
            .origin
            .pc
            .map(|pc| pc.start.0)
            .or_else(|| {
                block
                    .instructions
                    .first()
                    .and_then(|inst| inst.origin.pc.map(|pc| pc.start.0))
            })
            .unwrap_or(self.current_pc)
    }

    fn region_entry_pc(&self, region: RegionId) -> Option<u32> {
        self.region_entry_block(region)
            .map(|block| self.block_entry_pc(block))
    }

    fn region_entry_block(&self, region: RegionId) -> Option<BlockId> {
        match self.regions.region(region) {
            Region::Sequence(items) => items
                .first()
                .and_then(|item| self.region_entry_block(*item)),
            Region::Basic(block) => Some(*block),
            Region::If {
                condition_block, ..
            } => Some(*condition_block),
            Region::Loop { header, .. }
            | Region::RepeatUntil { header, .. }
            | Region::NumericFor { header, .. }
            | Region::GenericFor { header, .. } => Some(*header),
            Region::BreakIf { from, .. } => Some(*from),
            Region::BreakWith { from, .. } => Some(*from),
            Region::Fallback { blocks, .. } => blocks.first().copied(),
        }
    }

    fn pack_result_slots(&self, pack: PackId) -> Vec<Slot> {
        self.function
            .packs
            .get(pack.0)
            .map(|pack| {
                pack.known_prefix
                    .iter()
                    .filter_map(|value| match value {
                        MirValue::Slot(slot) => Some(*slot),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn pack_tail(&self, pack: PackId) -> Option<PackTail> {
        self.function.packs.get(pack.0).map(|pack| pack.tail)
    }

    fn vararg_slots(&self, pack: PackId) -> Vec<Slot> {
        self.pack_result_slots(pack)
    }
}

fn ast_binary_op(op: MirBinaryOp) -> AstBinaryOp {
    match op {
        MirBinaryOp::Add => AstBinaryOp::Add,
        MirBinaryOp::Sub => AstBinaryOp::Sub,
        MirBinaryOp::Mul => AstBinaryOp::Mul,
        MirBinaryOp::Div => AstBinaryOp::Div,
        MirBinaryOp::Mod => AstBinaryOp::Mod,
        MirBinaryOp::Pow => AstBinaryOp::Pow,
    }
}

fn ast_compare_op(op: MirCompareOp) -> AstBinaryOp {
    match op {
        MirCompareOp::Eq => AstBinaryOp::Eq,
        MirCompareOp::NotEq => AstBinaryOp::NotEq,
        MirCompareOp::Lt => AstBinaryOp::Lt,
        MirCompareOp::Le => AstBinaryOp::Le,
        MirCompareOp::Gt => AstBinaryOp::Gt,
        MirCompareOp::Ge => AstBinaryOp::Ge,
    }
}

fn compare_expr(left: Expr, op: MirCompareOp, right: Expr) -> Expr {
    if prefers_right_as_left_operand(&left, &right) {
        Expr::Binary {
            left: Box::new(right),
            op: swapped_compare_op(op),
            right: Box::new(left),
        }
    } else {
        Expr::Binary {
            left: Box::new(left),
            op: ast_compare_op(op),
            right: Box::new(right),
        }
    }
}

fn prefers_right_as_left_operand(left: &Expr, right: &Expr) -> bool {
    is_simple_literal(left) && matches!(right, Expr::Local(_) | Expr::Global(_))
}

fn is_simple_literal(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Nil
            | Expr::Bool(_)
            | Expr::Integer(_)
            | Expr::CDataInteger { .. }
            | Expr::Number(_)
            | Expr::String(_)
    )
}

fn expr_can_be_reused_as_receiver(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Local(_)
            | Expr::ScopedLocal { .. }
            | Expr::Nil
            | Expr::Bool(_)
            | Expr::Integer(_)
            | Expr::CDataInteger { .. }
            | Expr::Number(_)
            | Expr::String(_)
    )
}

fn is_receiver_value(value: &MirValue, receiver_slot: Slot) -> bool {
    matches!(value, MirValue::Slot(slot) | MirValue::RkSlot(slot) if *slot == receiver_slot)
}

fn expr_can_be_function_assign_target(expr: &Expr) -> bool {
    match expr {
        Expr::Global(_) | Expr::Local(_) | Expr::ScopedLocal { .. } => true,
        Expr::Field { table, .. } => expr_can_be_function_assign_target(table),
        Expr::Nil
        | Expr::Bool(_)
        | Expr::Integer(_)
        | Expr::CDataInteger { .. }
        | Expr::Number(_)
        | Expr::String(_)
        | Expr::Vararg
        | Expr::Unary { .. }
        | Expr::Binary { .. }
        | Expr::Index { .. }
        | Expr::Call { .. }
        | Expr::MethodCall { .. }
        | Expr::Function { .. }
        | Expr::Table(_)
        | Expr::Opaque(_) => false,
    }
}

fn swapped_compare_op(op: MirCompareOp) -> AstBinaryOp {
    match op {
        MirCompareOp::Eq => AstBinaryOp::Eq,
        MirCompareOp::NotEq => AstBinaryOp::NotEq,
        MirCompareOp::Lt => AstBinaryOp::Gt,
        MirCompareOp::Le => AstBinaryOp::Ge,
        MirCompareOp::Gt => AstBinaryOp::Lt,
        MirCompareOp::Ge => AstBinaryOp::Le,
    }
}

fn negated_binary_op(op: AstBinaryOp) -> Option<AstBinaryOp> {
    match op {
        AstBinaryOp::Eq => Some(AstBinaryOp::NotEq),
        AstBinaryOp::NotEq => Some(AstBinaryOp::Eq),
        AstBinaryOp::Lt => Some(AstBinaryOp::Ge),
        AstBinaryOp::Le => Some(AstBinaryOp::Gt),
        AstBinaryOp::Gt => Some(AstBinaryOp::Le),
        AstBinaryOp::Ge => Some(AstBinaryOp::Lt),
        AstBinaryOp::Add
        | AstBinaryOp::Sub
        | AstBinaryOp::Mul
        | AstBinaryOp::Div
        | AstBinaryOp::Mod
        | AstBinaryOp::Pow
        | AstBinaryOp::Concat
        | AstBinaryOp::And
        | AstBinaryOp::Or => None,
    }
}

fn ast_unary_op(op: MirUnaryOp) -> AstUnaryOp {
    match op {
        MirUnaryOp::Negate => AstUnaryOp::Negate,
        MirUnaryOp::Not => AstUnaryOp::Not,
        MirUnaryOp::Len => AstUnaryOp::Len,
    }
}

fn read_slots_for_lift_op(op: &MirOp) -> Vec<Slot> {
    let mut slots = BTreeSet::new();
    match op {
        MirOp::Assign { value, .. } => collect_read_slots_from_value(value, &mut slots),
        MirOp::SetGlobal { src, .. } => collect_read_slots_from_value(src, &mut slots),
        MirOp::SetUpvalue { value, .. } => collect_read_slots_from_value(value, &mut slots),
        MirOp::GetTable { table, key, .. } => {
            collect_read_slots_from_value(table, &mut slots);
            collect_read_slots_from_value(key, &mut slots);
        }
        MirOp::SelfMethod { table, key, .. } => {
            collect_read_slots_from_value(table, &mut slots);
            collect_read_slots_from_value(key, &mut slots);
        }
        MirOp::SetTable {
            table, key, value, ..
        } => {
            collect_read_slots_from_value(table, &mut slots);
            collect_read_slots_from_value(key, &mut slots);
            collect_read_slots_from_value(value, &mut slots);
        }
        MirOp::Binary { left, right, .. } => {
            collect_read_slots_from_value(left, &mut slots);
            collect_read_slots_from_value(right, &mut slots);
        }
        MirOp::Unary { value, .. } => collect_read_slots_from_value(value, &mut slots),
        MirOp::Concat { values, .. } => {
            for value in values {
                collect_read_slots_from_value(value, &mut slots);
            }
        }
        MirOp::Call { callee, args, .. } => {
            collect_read_slots_from_value(callee, &mut slots);
            collect_read_slots_from_pack_use(args, &mut slots);
        }
        MirOp::SetList { table, values, .. } => {
            slots.insert(*table);
            collect_read_slots_from_pack_use(values, &mut slots);
        }
        MirOp::NumericForPrepare { base } | MirOp::NumericForStep { base } => {
            slots.insert(*base);
            slots.insert(Slot(base.0 + 1));
            slots.insert(Slot(base.0 + 2));
        }
        MirOp::GenericForStep { base, vars } => {
            slots.insert(*base);
            slots.insert(Slot(base.0 + 1));
            slots.insert(Slot(base.0 + 2));
            for offset in 0..*vars {
                slots.insert(Slot(base.0 + 3 + offset));
            }
        }
        MirOp::CloseUpvalues { from, .. } => {
            slots.insert(*from);
        }
        MirOp::Closure { captures, .. } => {
            for capture in captures {
                if let CaptureSource::ParentSlot(slot) = capture.source {
                    slots.insert(slot);
                }
            }
        }
        MirOp::LoadRangeNil { .. }
        | MirOp::GetGlobal { .. }
        | MirOp::GetUpvalue { .. }
        | MirOp::NewTable { .. }
        | MirOp::Vararg { .. }
        | MirOp::Unsupported { .. } => {}
    }
    slots.into_iter().collect()
}

fn read_slots_for_lift_terminator(terminator: &MirTerminator) -> Vec<Slot> {
    let mut slots = BTreeSet::new();
    match terminator {
        MirTerminator::Goto(edge) => collect_read_slots_from_edge(edge, &mut slots),
        MirTerminator::Branch {
            condition,
            then_edge,
            else_edge,
        } => {
            collect_read_slots_from_value(condition, &mut slots);
            collect_read_slots_from_edge(then_edge, &mut slots);
            collect_read_slots_from_edge(else_edge, &mut slots);
        }
        MirTerminator::Return { values } => collect_read_slots_from_pack_use(values, &mut slots),
        MirTerminator::UnknownControl { successors, .. } => {
            for edge in successors {
                collect_read_slots_from_edge(edge, &mut slots);
            }
        }
        MirTerminator::TailCall { .. } => {}
    }
    slots.into_iter().collect()
}

fn collect_read_slots_from_edge(edge: &luna_mir::MirEdge, slots: &mut BTreeSet<Slot>) {
    for assignment in &edge.assignments {
        collect_read_slots_from_value(&assignment.value, slots);
    }
}

fn collect_read_slots_from_pack_use(values: &PackUse, slots: &mut BTreeSet<Slot>) {
    match values {
        PackUse::Explicit(values) | PackUse::PrefixPack { prefix: values, .. } => {
            for value in values {
                collect_read_slots_from_value(value, slots);
            }
        }
        PackUse::RegisterRange { base, values } => match values {
            PackArity::Fixed(count) => {
                for offset in 0..*count {
                    slots.insert(Slot(base.0 + offset));
                }
            }
            PackArity::Open => {
                slots.insert(*base);
            }
        },
        PackUse::Pack(_) => {}
    }
}

fn collect_read_slots_from_value(value: &MirValue, slots: &mut BTreeSet<Slot>) {
    match value {
        MirValue::Slot(slot) | MirValue::RkSlot(slot) => {
            slots.insert(*slot);
        }
        MirValue::Compare { left, right, .. } => {
            collect_read_slots_from_value(left, slots);
            collect_read_slots_from_value(right, slots);
        }
        MirValue::NumericForCondition { base } => {
            slots.insert(*base);
            slots.insert(Slot(base.0 + 1));
            slots.insert(Slot(base.0 + 2));
        }
        MirValue::GenericForCondition { base, vars } => {
            slots.insert(*base);
            slots.insert(Slot(base.0 + 1));
            slots.insert(Slot(base.0 + 2));
            for offset in 0..*vars {
                slots.insert(Slot(base.0 + 3 + offset));
            }
        }
        MirValue::Constant(_)
        | MirValue::RkConstant(_)
        | MirValue::Upvalue(_)
        | MirValue::Primitive(_)
        | MirValue::Integer(_)
        | MirValue::FloatBits(_) => {}
    }
}

fn successors_for_lift_terminator(terminator: &MirTerminator) -> Vec<BlockId> {
    match terminator {
        MirTerminator::Goto(edge) => vec![edge.target],
        MirTerminator::Branch {
            then_edge,
            else_edge,
            ..
        } => vec![then_edge.target, else_edge.target],
        MirTerminator::UnknownControl { successors, .. } => {
            successors.iter().map(|edge| edge.target).collect()
        }
        MirTerminator::Return { .. } | MirTerminator::TailCall { .. } => Vec::new(),
    }
}

fn is_condition_prep_op(op: &MirOp) -> bool {
    match op {
        MirOp::Assign { .. }
        | MirOp::LoadRangeNil { .. }
        | MirOp::GetGlobal { .. }
        | MirOp::GetUpvalue { .. }
        | MirOp::GetTable { .. }
        | MirOp::SelfMethod { .. }
        | MirOp::Call { .. } => true,
        MirOp::Binary { effect, .. } | MirOp::Unary { effect, .. } => effect.is_none(),
        MirOp::SetGlobal { .. }
        | MirOp::SetUpvalue { .. }
        | MirOp::SetTable { .. }
        | MirOp::NewTable { .. }
        | MirOp::Concat { .. }
        | MirOp::Closure { .. }
        | MirOp::SetList { .. }
        | MirOp::NumericForPrepare { .. }
        | MirOp::NumericForStep { .. }
        | MirOp::GenericForStep { .. }
        | MirOp::CloseUpvalues { .. }
        | MirOp::Vararg { .. }
        | MirOp::Unsupported { .. } => false,
    }
}

fn written_slots_for_lift_op(op: &MirOp) -> Vec<Slot> {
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

fn ast_diagnostic(message: impl Into<String>, origin: Origin) -> Diagnostic {
    Diagnostic::builder(
        DiagnosticCode::UnsupportedFeature,
        DiagnosticSeverity::Warning,
        DiagnosticStage::Ast,
        origin,
        message,
    )
    .with_recovery(RecoveryAction::LocalFallback)
    .build()
}

fn origin_pc_after(origin: &Origin) -> u32 {
    origin
        .pc
        .map(|pc| pc.start.0.saturating_add(pc.len))
        .unwrap_or(0)
}

fn is_lua_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
        && !matches!(
            name,
            "and"
                | "break"
                | "do"
                | "else"
                | "elseif"
                | "end"
                | "false"
                | "for"
                | "function"
                | "if"
                | "in"
                | "local"
                | "nil"
                | "not"
                | "or"
                | "repeat"
                | "return"
                | "then"
                | "true"
                | "until"
                | "while"
        )
}

#[cfg(test)]
mod tests {
    use luna_ast::{BinaryOp as AstBinaryOp, Block, Expr, Stmt, UnaryOp as AstUnaryOp};
    use luna_base::ids::{ByteSpan, InstId, ProtoId};
    use luna_base::origin::Origin;
    use luna_bytecode::raw::{
        ByteString, ChunkMetadata, Constant, DebugInfo, DialectDescriptor, DialectFamily,
        DialectVersion, ProtoArena, RawChunk, RawInstruction, RawProto,
    };
    use luna_mir::{
        BlockId, CallId, MirBlock, MirFunction, MirInst, MirOp, MirTerminator, MirValue, PackId,
        PackProducer, PackTail, PackUse, Slot, ValuePack,
    };
    use luna_recover::{Region, RegionId, RegionNode, RegionProof, RegionProofKind, RegionTree};

    #[test]
    fn lifts_constant_return_into_ast_and_symbols() {
        let raw = raw_chunk_with_constant(Constant::Integer(42));
        let mir = mir_returning_constant_slot();
        let regions = single_block_region_tree();

        let lifted = super::lift_lua_chunk(&raw, &[mir], &[], &[regions])
            .into_parts()
            .expect("lift should produce a Lua AST")
            .0;

        let main = &lifted.chunk.functions[0];
        assert_eq!(
            main.block.statements,
            vec![Stmt::Return(vec![Expr::Integer(42)])]
        );
        assert_eq!(
            lifted
                .symbols
                .table(ProtoId(0))
                .unwrap()
                .name(luna_symbol::SymbolId(0)),
            Some("r0")
        );
    }

    #[test]
    fn lifts_fixed_call_result_into_return_expression_without_callee_as_arg() {
        let raw = raw_chunk_with_constant(Constant::String(ByteString(b"f".to_vec())));
        let mir = mir_returning_fixed_call_result();
        let regions = single_block_region_tree();

        let lifted = super::lift_lua_chunk(&raw, &[mir], &[], &[regions])
            .into_parts()
            .expect("lift should produce a Lua AST")
            .0;

        assert_eq!(
            lifted.chunk.functions[0].block.statements,
            vec![Stmt::Return(vec![Expr::Call {
                function: Box::new(Expr::Global("f".to_string())),
                args: vec![Expr::Integer(7)],
            }])]
        );
    }

    #[test]
    fn lifts_open_call_pack_return_as_call_expression() {
        let raw = raw_chunk_with_constant(Constant::String(ByteString(b"f".to_vec())));
        let mir = mir_returning_open_call_pack();
        let regions = single_block_region_tree();

        let lifted = super::lift_lua_chunk(&raw, &[mir], &[], &[regions])
            .into_parts()
            .expect("lift should produce a Lua AST")
            .0;

        assert_eq!(
            lifted.chunk.functions[0].block.statements,
            vec![Stmt::Return(vec![Expr::Call {
                function: Box::new(Expr::Global("f".to_string())),
                args: vec![Expr::Integer(7)],
            }])]
        );
    }

    #[test]
    fn lifts_identifier_string_index_to_field_expression() {
        let raw = raw_chunk_with_constants(vec![
            Constant::String(ByteString(b"io".to_vec())),
            Constant::String(ByteString(b"write".to_vec())),
        ]);
        let mir = mir_returning_global_field();
        let regions = single_block_region_tree();

        let lifted = super::lift_lua_chunk(&raw, &[mir], &[], &[regions])
            .into_parts()
            .expect("lift should produce a Lua AST")
            .0;

        assert_eq!(
            lifted.chunk.functions[0].block.statements,
            vec![Stmt::Return(vec![Expr::Field {
                table: Box::new(Expr::Global("io".to_string())),
                name: "write".to_string(),
            }])]
        );
    }

    #[test]
    fn lifts_closure_assignment_to_function_assign_statement() {
        let raw = raw_chunk_with_child_function();
        let main = mir_assigning_child_closure_to_global();
        let child = mir_child_returning_first_param();
        let regions = vec![
            single_block_region_tree_for(ProtoId(0)),
            single_block_region_tree_for(ProtoId(1)),
        ];

        let lifted = super::lift_lua_chunk(&raw, &[main, child], &[], &regions)
            .into_parts()
            .expect("lift should produce a Lua AST")
            .0;

        assert_eq!(
            lifted.chunk.functions[0].block.statements,
            vec![
                Stmt::FunctionAssign {
                    target: Expr::Global("f".to_string()),
                    proto: ProtoId(1),
                    params: vec![luna_symbol::SymbolId(0)],
                    is_vararg: false,
                    body: Block::new(vec![Stmt::Return(vec![Expr::Local(
                        luna_symbol::SymbolId(0)
                    )])]),
                },
                Stmt::Return(Vec::new())
            ]
        );
    }

    #[test]
    fn normalizes_local_declaration_followed_by_function_assign() {
        let mut symbols = luna_symbol::SymbolTables::new();
        let mut table = luna_symbol::SymbolTable::new(ProtoId(0));
        let symbol = table.define_debug_local(Slot(0), "recursive", 0..100);
        symbols.insert(table);
        let param = luna_symbol::SymbolId(1);
        let mut block = Block::new(vec![
            Stmt::LocalAssign {
                symbols: vec![symbol],
                values: Vec::new(),
            },
            Stmt::FunctionAssign {
                target: Expr::Local(symbol),
                proto: ProtoId(1),
                params: vec![param],
                is_vararg: false,
                body: Block::new(vec![Stmt::Return(vec![Expr::Local(param)])]),
            },
        ]);

        super::normalize_local_functions_in_block(&mut block, &symbols, ProtoId(0));

        assert_eq!(
            block.statements,
            vec![Stmt::LocalFunction {
                symbol,
                proto: ProtoId(1),
                params: vec![param],
                is_vararg: false,
                body: Block::new(vec![Stmt::Return(vec![Expr::Local(param)])]),
            }]
        );
    }

    #[test]
    fn normalizes_safe_local_function_assignment() {
        let mut symbols = luna_symbol::SymbolTables::new();
        let mut table = luna_symbol::SymbolTable::new(ProtoId(0));
        let symbol = table.define_debug_local(Slot(0), "make", 0..100);
        symbols.insert(table);

        let mut block = Block::new(vec![Stmt::LocalAssign {
            symbols: vec![symbol],
            values: vec![Expr::Function {
                proto: ProtoId(1),
                params: Vec::new(),
                is_vararg: false,
                body: Block::new(vec![Stmt::Return(vec![Expr::Integer(1)])]),
            }],
        }]);

        super::normalize_local_functions_in_block(&mut block, &symbols, ProtoId(0));

        assert!(matches!(
            block.statements.as_slice(),
            [Stmt::LocalFunction {
                symbol: found,
                proto: ProtoId(1),
                ..
            }] if *found == symbol
        ));
    }

    #[test]
    fn does_not_normalize_local_function_assignment_that_reads_same_global_name() {
        let mut symbols = luna_symbol::SymbolTables::new();
        let mut table = luna_symbol::SymbolTable::new(ProtoId(0));
        let symbol = table.define_debug_local(Slot(0), "f", 0..100);
        symbols.insert(table);

        let original = Stmt::LocalAssign {
            symbols: vec![symbol],
            values: vec![Expr::Function {
                proto: ProtoId(1),
                params: Vec::new(),
                is_vararg: false,
                body: Block::new(vec![Stmt::Return(vec![Expr::Global("f".to_string())])]),
            }],
        };
        let mut block = Block::new(vec![original.clone()]);

        super::normalize_local_functions_in_block(&mut block, &symbols, ProtoId(0));

        assert_eq!(block.statements, vec![original]);
    }

    #[test]
    fn folds_ordered_temporary_call_chain_into_condition() {
        let mut symbols = luna_symbol::SymbolTables::new();
        let mut table = luna_symbol::SymbolTable::new(ProtoId(0));
        let tmp_func = table.define_stripped_slot_web(Slot(0), 0..100);
        let tmp_arg = table.define_stripped_slot_web(Slot(1), 0..100);
        let value = table.define_debug_local(Slot(2), "v", 0..100);
        symbols.insert(table);

        let mut block = Block::new(vec![
            Stmt::Assign {
                targets: vec![Expr::Local(tmp_func)],
                values: vec![Expr::Global("type".to_string())],
            },
            Stmt::Assign {
                targets: vec![Expr::Local(tmp_arg)],
                values: vec![Expr::Local(value)],
            },
            Stmt::Assign {
                targets: vec![Expr::Local(tmp_func)],
                values: vec![Expr::Call {
                    function: Box::new(Expr::Local(tmp_func)),
                    args: vec![Expr::Local(tmp_arg)],
                }],
            },
            Stmt::IfElse {
                condition: Expr::Binary {
                    left: Box::new(Expr::Local(tmp_func)),
                    op: AstBinaryOp::Eq,
                    right: Box::new(Expr::String(ByteString(b"number".to_vec()))),
                },
                then_block: Block::default(),
                else_block: Block::default(),
            },
        ]);

        super::fold_temporary_slots_in_block(&mut block, &symbols, ProtoId(0));

        assert_eq!(
            block.statements,
            vec![Stmt::IfElse {
                condition: Expr::Binary {
                    left: Box::new(Expr::Call {
                        function: Box::new(Expr::Global("type".to_string())),
                        args: vec![Expr::Local(value)],
                    }),
                    op: AstBinaryOp::Eq,
                    right: Box::new(Expr::String(ByteString(b"number".to_vec()))),
                },
                then_block: Block::default(),
                else_block: Block::default(),
            }]
        );
    }

    #[test]
    fn folds_temporaries_in_assignment_target_and_value_in_evaluation_order() {
        let mut symbols = luna_symbol::SymbolTables::new();
        let mut table = luna_symbol::SymbolTable::new(ProtoId(0));
        let tmp_key = table.define_stripped_slot_web(Slot(0), 0..100);
        let tmp_value = table.define_stripped_slot_web(Slot(1), 0..100);
        let output = table.define_debug_local(Slot(2), "output", 0..100);
        let a = table.define_debug_local(Slot(3), "a", 0..100);
        let b = table.define_debug_local(Slot(4), "b", 0..100);
        symbols.insert(table);

        let key_expr = Expr::Binary {
            left: Box::new(Expr::Unary {
                op: AstUnaryOp::Len,
                expr: Box::new(Expr::Local(output)),
            }),
            op: AstBinaryOp::Add,
            right: Box::new(Expr::Integer(1)),
        };
        let value_expr = Expr::Binary {
            left: Box::new(Expr::Local(a)),
            op: AstBinaryOp::Mul,
            right: Box::new(Expr::Local(b)),
        };
        let mut block = Block::new(vec![
            Stmt::Assign {
                targets: vec![Expr::Local(tmp_key)],
                values: vec![key_expr.clone()],
            },
            Stmt::Assign {
                targets: vec![Expr::Local(tmp_value)],
                values: vec![value_expr.clone()],
            },
            Stmt::Assign {
                targets: vec![Expr::Index {
                    table: Box::new(Expr::Local(output)),
                    key: Box::new(Expr::Local(tmp_key)),
                }],
                values: vec![Expr::Local(tmp_value)],
            },
        ]);

        super::fold_temporary_slots_in_block(&mut block, &symbols, ProtoId(0));

        assert_eq!(
            block.statements,
            vec![Stmt::Assign {
                targets: vec![Expr::Index {
                    table: Box::new(Expr::Local(output)),
                    key: Box::new(key_expr),
                }],
                values: vec![value_expr],
            }]
        );
    }

    #[test]
    fn keeps_effectful_temporaries_when_use_order_would_change() {
        let mut symbols = luna_symbol::SymbolTables::new();
        let mut table = luna_symbol::SymbolTable::new(ProtoId(0));
        let first = table.define_stripped_slot_web(Slot(0), 0..100);
        let second = table.define_stripped_slot_web(Slot(1), 0..100);
        symbols.insert(table);

        let first_call = Expr::Call {
            function: Box::new(Expr::Global("f".to_string())),
            args: Vec::new(),
        };
        let second_call = Expr::Call {
            function: Box::new(Expr::Global("g".to_string())),
            args: Vec::new(),
        };
        let mut block = Block::new(vec![
            Stmt::Assign {
                targets: vec![Expr::Local(first)],
                values: vec![first_call.clone()],
            },
            Stmt::Assign {
                targets: vec![Expr::Local(second)],
                values: vec![second_call.clone()],
            },
            Stmt::Expr(Expr::Call {
                function: Box::new(Expr::Global("h".to_string())),
                args: vec![Expr::Local(second), Expr::Local(first)],
            }),
        ]);

        super::fold_temporary_slots_in_block(&mut block, &symbols, ProtoId(0));

        assert_eq!(
            block.statements,
            vec![
                Stmt::Assign {
                    targets: vec![Expr::Local(first)],
                    values: vec![first_call],
                },
                Stmt::Assign {
                    targets: vec![Expr::Local(second)],
                    values: vec![second_call],
                },
                Stmt::Expr(Expr::Call {
                    function: Box::new(Expr::Global("h".to_string())),
                    args: vec![Expr::Local(second), Expr::Local(first)],
                }),
            ]
        );
    }

    #[test]
    fn keeps_vararg_temporary_adjusted_to_one_value() {
        let mut symbols = luna_symbol::SymbolTables::new();
        let mut table = luna_symbol::SymbolTable::new(ProtoId(0));
        let temp = table.define_stripped_slot_web(Slot(0), 0..100);
        symbols.insert(table);

        let mut block = Block::new(vec![
            Stmt::LocalAssign {
                symbols: vec![temp],
                values: vec![Expr::Vararg],
            },
            Stmt::Return(vec![Expr::Local(temp)]),
        ]);

        super::fold_temporary_slots_in_block(&mut block, &symbols, ProtoId(0));

        assert_eq!(
            block.statements,
            vec![
                Stmt::LocalAssign {
                    symbols: vec![temp],
                    values: vec![Expr::Vararg],
                },
                Stmt::Return(vec![Expr::Local(temp)]),
            ]
        );
    }

    #[test]
    fn keeps_loop_carried_temporary_in_while_condition() {
        let mut symbols = luna_symbol::SymbolTables::new();
        let mut table = luna_symbol::SymbolTable::new(ProtoId(0));
        let temp = table.define_stripped_slot_web(Slot(0), 0..100);
        symbols.insert(table);

        let condition = Expr::Binary {
            left: Box::new(Expr::Local(temp)),
            op: AstBinaryOp::Lt,
            right: Box::new(Expr::Integer(3)),
        };
        let increment = Expr::Binary {
            left: Box::new(Expr::Local(temp)),
            op: AstBinaryOp::Add,
            right: Box::new(Expr::Integer(1)),
        };
        let mut block = Block::new(vec![
            Stmt::LocalAssign {
                symbols: vec![temp],
                values: vec![Expr::Integer(0)],
            },
            Stmt::While {
                condition: condition.clone(),
                body: Block::new(vec![Stmt::Assign {
                    targets: vec![Expr::Local(temp)],
                    values: vec![increment.clone()],
                }]),
            },
            Stmt::Return(vec![Expr::Local(temp)]),
        ]);

        super::fold_temporary_slots_in_block(&mut block, &symbols, ProtoId(0));

        assert_eq!(
            block.statements,
            vec![
                Stmt::LocalAssign {
                    symbols: vec![temp],
                    values: vec![Expr::Integer(0)],
                },
                Stmt::While {
                    condition,
                    body: Block::new(vec![Stmt::Assign {
                        targets: vec![Expr::Local(temp)],
                        values: vec![increment],
                    }]),
                },
                Stmt::Return(vec![Expr::Local(temp)]),
            ]
        );
    }

    fn raw_chunk_with_constant(constant: Constant) -> RawChunk {
        raw_chunk_with_constants(vec![constant])
    }

    fn raw_chunk_with_constants(constants: Vec<Constant>) -> RawChunk {
        let mut protos = ProtoArena::new();
        let main = protos.push(RawProto {
            parent: None,
            source_name: None,
            line_defined: None,
            last_line_defined: None,
            num_params: 0,
            is_vararg: false,
            vararg_flags: 0,
            max_stack: 1,
            raw_code: vec![RawInstruction {
                word: 0,
                offset: ByteSpan::new(0, 4),
            }],
            constants,
            number_constant_start: None,
            upvalues: Vec::new(),
            children: Vec::new(),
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

    fn raw_chunk_with_child_function() -> RawChunk {
        let mut protos = ProtoArena::new();
        let main = protos.push(RawProto {
            parent: None,
            source_name: None,
            line_defined: None,
            last_line_defined: None,
            num_params: 0,
            is_vararg: false,
            vararg_flags: 0,
            max_stack: 1,
            raw_code: vec![RawInstruction {
                word: 0,
                offset: ByteSpan::new(0, 4),
            }],
            constants: vec![Constant::String(ByteString(b"f".to_vec()))],
            number_constant_start: None,
            upvalues: Vec::new(),
            children: Vec::new(),
            debug: DebugInfo::default(),
            origin: ByteSpan::new(0, 4),
        });
        let child = protos.push(RawProto {
            parent: Some(main),
            source_name: None,
            line_defined: None,
            last_line_defined: None,
            num_params: 1,
            is_vararg: false,
            vararg_flags: 0,
            max_stack: 1,
            raw_code: vec![RawInstruction {
                word: 0,
                offset: ByteSpan::new(4, 4),
            }],
            constants: Vec::new(),
            number_constant_start: None,
            upvalues: Vec::new(),
            children: Vec::new(),
            debug: DebugInfo::default(),
            origin: ByteSpan::new(4, 4),
        });
        protos
            .get_mut(main)
            .expect("main proto exists")
            .children
            .push(child);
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

    fn mir_returning_constant_slot() -> MirFunction {
        MirFunction {
            proto: ProtoId(0),
            register_count: 1,
            entry: BlockId(0),
            normal_exit: BlockId(0),
            unknown_exit: None,
            params: Vec::new(),
            captures: Vec::new(),
            blocks: vec![MirBlock {
                id: BlockId(0),
                params: Vec::new(),
                instructions: vec![MirInst {
                    id: InstId(0),
                    origin: Origin::unknown(),
                    op: MirOp::Assign {
                        dst: Slot(0),
                        value: MirValue::Constant(0),
                    },
                }],
                terminator: Some(MirTerminator::Return {
                    values: PackUse::Explicit(vec![MirValue::Slot(Slot(0))]),
                }),
                origin: Origin::unknown(),
            }],
            packs: Vec::new(),
        }
    }

    fn mir_assigning_child_closure_to_global() -> MirFunction {
        MirFunction {
            proto: ProtoId(0),
            register_count: 1,
            entry: BlockId(0),
            normal_exit: BlockId(0),
            unknown_exit: None,
            params: Vec::new(),
            captures: Vec::new(),
            blocks: vec![MirBlock {
                id: BlockId(0),
                params: Vec::new(),
                instructions: vec![
                    MirInst {
                        id: InstId(0),
                        origin: Origin::unknown(),
                        op: MirOp::Closure {
                            dst: Slot(0),
                            proto: ProtoId(1),
                            captures: Vec::new(),
                            effect: luna_mir::EffectEdge {
                                input: None,
                                output: luna_mir::EffectId(0),
                            },
                        },
                    },
                    MirInst {
                        id: InstId(1),
                        origin: Origin::unknown(),
                        op: MirOp::SetGlobal {
                            src: MirValue::Slot(Slot(0)),
                            name_constant: 0,
                            effect: luna_mir::EffectEdge {
                                input: None,
                                output: luna_mir::EffectId(0),
                            },
                        },
                    },
                ],
                terminator: Some(MirTerminator::Return {
                    values: PackUse::Explicit(Vec::new()),
                }),
                origin: Origin::unknown(),
            }],
            packs: Vec::new(),
        }
    }

    fn mir_child_returning_first_param() -> MirFunction {
        MirFunction {
            proto: ProtoId(1),
            register_count: 1,
            entry: BlockId(0),
            normal_exit: BlockId(0),
            unknown_exit: None,
            params: Vec::new(),
            captures: Vec::new(),
            blocks: vec![MirBlock {
                id: BlockId(0),
                params: Vec::new(),
                instructions: Vec::new(),
                terminator: Some(MirTerminator::Return {
                    values: PackUse::Explicit(vec![MirValue::Slot(Slot(0))]),
                }),
                origin: Origin::unknown(),
            }],
            packs: Vec::new(),
        }
    }

    fn mir_returning_global_field() -> MirFunction {
        MirFunction {
            proto: ProtoId(0),
            register_count: 2,
            entry: BlockId(0),
            normal_exit: BlockId(0),
            unknown_exit: None,
            params: Vec::new(),
            captures: Vec::new(),
            blocks: vec![MirBlock {
                id: BlockId(0),
                params: Vec::new(),
                instructions: vec![
                    MirInst {
                        id: InstId(0),
                        origin: Origin::unknown(),
                        op: MirOp::GetGlobal {
                            dst: Slot(0),
                            name_constant: 0,
                            effect: luna_mir::EffectEdge {
                                input: None,
                                output: luna_mir::EffectId(0),
                            },
                        },
                    },
                    MirInst {
                        id: InstId(1),
                        origin: Origin::unknown(),
                        op: MirOp::GetTable {
                            dst: Slot(1),
                            table: MirValue::Slot(Slot(0)),
                            key: MirValue::Constant(1),
                            effect: luna_mir::EffectEdge {
                                input: Some(luna_mir::EffectId(0)),
                                output: luna_mir::EffectId(1),
                            },
                        },
                    },
                ],
                terminator: Some(MirTerminator::Return {
                    values: PackUse::Explicit(vec![MirValue::Slot(Slot(1))]),
                }),
                origin: Origin::unknown(),
            }],
            packs: Vec::new(),
        }
    }

    fn mir_returning_fixed_call_result() -> MirFunction {
        MirFunction {
            proto: ProtoId(0),
            register_count: 2,
            entry: BlockId(0),
            normal_exit: BlockId(0),
            unknown_exit: None,
            params: Vec::new(),
            captures: Vec::new(),
            blocks: vec![MirBlock {
                id: BlockId(0),
                params: Vec::new(),
                instructions: vec![
                    MirInst {
                        id: InstId(0),
                        origin: Origin::unknown(),
                        op: MirOp::GetGlobal {
                            dst: Slot(0),
                            name_constant: 0,
                            effect: luna_mir::EffectEdge {
                                input: None,
                                output: luna_mir::EffectId(0),
                            },
                        },
                    },
                    MirInst {
                        id: InstId(1),
                        origin: Origin::unknown(),
                        op: MirOp::Assign {
                            dst: Slot(1),
                            value: MirValue::Integer(7),
                        },
                    },
                    MirInst {
                        id: InstId(2),
                        origin: Origin::unknown(),
                        op: MirOp::Call {
                            id: CallId(0),
                            callee: MirValue::Slot(Slot(0)),
                            args: PackUse::Explicit(vec![MirValue::Slot(Slot(1))]),
                            result: PackId(0),
                            tail: false,
                            effect: luna_mir::EffectEdge {
                                input: Some(luna_mir::EffectId(0)),
                                output: luna_mir::EffectId(1),
                            },
                        },
                    },
                ],
                terminator: Some(MirTerminator::Return {
                    values: PackUse::RegisterRange {
                        base: Slot(0),
                        values: luna_mir::PackArity::Fixed(1),
                    },
                }),
                origin: Origin::unknown(),
            }],
            packs: vec![ValuePack {
                id: PackId(0),
                producer: PackProducer::Call(CallId(0)),
                known_prefix: vec![MirValue::Slot(Slot(0))],
                tail: PackTail::Closed,
            }],
        }
    }

    fn mir_returning_open_call_pack() -> MirFunction {
        let mut function = mir_returning_fixed_call_result();
        function.blocks[0].terminator = Some(MirTerminator::Return {
            values: PackUse::Pack(PackId(0)),
        });
        function.packs[0].known_prefix = Vec::new();
        function.packs[0].tail = PackTail::Open;
        function
    }

    fn single_block_region_tree() -> RegionTree {
        single_block_region_tree_for(ProtoId(0))
    }

    fn single_block_region_tree_for(proto: ProtoId) -> RegionTree {
        RegionTree {
            proto,
            root: RegionId(0),
            regions: vec![RegionNode {
                id: RegionId(0),
                kind: Region::Basic(BlockId(0)),
                proof: RegionProof {
                    kind: RegionProofKind::Graph,
                },
            }],
        }
    }
}
