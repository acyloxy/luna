use luna_ast::{BinaryOp, Block, Expr, LuaChunk, Stmt, TableField, UnaryOp};
use luna_base::ids::ProtoId;
use luna_bytecode::raw::{ByteString, FloatBits};
use luna_symbol::{SymbolId, SymbolTables};

pub fn render_lua(chunk: &LuaChunk, symbols: &SymbolTables) -> String {
    let mut output = String::new();
    for function in &chunk.functions {
        output.push_str(&format!("-- proto #{}\n", function.proto.0));
        render_block(&function.block, symbols, function.proto, &mut output, "");
    }
    output
}

fn render_block(
    block: &Block,
    symbols: &SymbolTables,
    proto: ProtoId,
    output: &mut String,
    indent: &str,
) {
    for statement in &block.statements {
        render_statement(statement, symbols, proto, output, indent);
        if is_terminal_statement(statement) {
            break;
        }
    }
}

fn is_terminal_statement(statement: &Stmt) -> bool {
    matches!(statement, Stmt::Return(_) | Stmt::Break)
}

fn render_statement(
    statement: &Stmt,
    symbols: &SymbolTables,
    proto: ProtoId,
    output: &mut String,
    indent: &str,
) {
    match statement {
        Stmt::LocalAssign {
            symbols: ids,
            values,
        } => {
            let names = ids
                .iter()
                .map(|symbol| render_symbol(proto, *symbol, symbols))
                .collect::<Vec<_>>()
                .join(", ");
            if values.is_empty() {
                output.push_str(&format!("{indent}local {names}\n"));
            } else {
                output.push_str(&format!(
                    "{indent}local {names} = {}\n",
                    render_expr_list_with_indent(values, symbols, proto, indent)
                ));
            }
        }
        Stmt::LocalFunction {
            symbol,
            proto: function_proto,
            params,
            is_vararg,
            body,
        } => {
            output.push_str(&format!(
                "{indent}local function {}({})\n",
                render_symbol(proto, *symbol, symbols),
                render_function_params(*function_proto, params, *is_vararg, symbols)
            ));
            render_block(
                body,
                symbols,
                *function_proto,
                output,
                &format!("{indent}  "),
            );
            output.push_str(&format!("{indent}end\n"));
        }
        Stmt::Assign { targets, values } => {
            output.push_str(&format!(
                "{indent}{} = {}\n",
                render_expr_list_with_indent(targets, symbols, proto, indent),
                render_expr_list_with_indent(values, symbols, proto, indent)
            ));
        }
        Stmt::FunctionAssign {
            target,
            proto: function_proto,
            params,
            is_vararg,
            body,
        } => {
            if let Some((name, skip_params)) =
                render_function_assign_name(target, symbols, proto, *function_proto, params)
            {
                output.push_str(&format!(
                    "{indent}function {name}({})\n",
                    render_function_params(
                        *function_proto,
                        &params[skip_params..],
                        *is_vararg,
                        symbols
                    )
                ));
                render_block(
                    body,
                    symbols,
                    *function_proto,
                    output,
                    &format!("{indent}  "),
                );
                output.push_str(&format!("{indent}end\n"));
            } else {
                output.push_str(&format!(
                    "{indent}{} = {}\n",
                    render_expr_with_indent(target, symbols, proto, indent),
                    render_function_expr(
                        *function_proto,
                        params,
                        *is_vararg,
                        body,
                        symbols,
                        indent
                    )
                ));
            }
        }
        Stmt::Return(values) => {
            if values.is_empty() {
                output.push_str(&format!("{indent}return\n"));
            } else {
                output.push_str(&format!(
                    "{indent}return {}\n",
                    render_expr_list_with_indent(values, symbols, proto, indent)
                ));
            }
        }
        Stmt::IfElse {
            condition,
            then_block,
            else_block,
        } => {
            render_if_else_statement(
                condition, then_block, else_block, symbols, proto, output, indent,
            );
        }
        Stmt::While { condition, body } => {
            output.push_str(&format!(
                "{indent}while {} do\n",
                render_expr(condition, symbols, proto)
            ));
            render_block(body, symbols, proto, output, &format!("{indent}  "));
            output.push_str(&format!("{indent}end\n"));
        }
        Stmt::RepeatUntil { body, condition } => {
            output.push_str(&format!("{indent}repeat\n"));
            render_block(body, symbols, proto, output, &format!("{indent}  "));
            output.push_str(&format!(
                "{indent}until {}\n",
                render_expr(condition, symbols, proto)
            ));
        }
        Stmt::NumericFor {
            symbol,
            start,
            end,
            step,
            body,
        } => {
            output.push_str(&format!(
                "{indent}for {} = {}, {}, {} do\n",
                render_symbol(proto, *symbol, symbols),
                render_expr(start, symbols, proto),
                render_expr(end, symbols, proto),
                render_expr(step, symbols, proto)
            ));
            render_block(body, symbols, proto, output, &format!("{indent}  "));
            output.push_str(&format!("{indent}end\n"));
        }
        Stmt::GenericFor {
            symbols: ids,
            iterator,
            body,
        } => {
            let names = ids
                .iter()
                .map(|symbol| render_symbol(proto, *symbol, symbols))
                .collect::<Vec<_>>()
                .join(", ");
            output.push_str(&format!(
                "{indent}for {names} in {} do\n",
                render_expr_list_with_indent(iterator, symbols, proto, indent)
            ));
            render_block(body, symbols, proto, output, &format!("{indent}  "));
            output.push_str(&format!("{indent}end\n"));
        }
        Stmt::Break => output.push_str(&format!("{indent}break\n")),
        Stmt::Expr(expr) => {
            output.push_str(&format!(
                "{indent}{}\n",
                render_expr_with_indent(expr, symbols, proto, indent)
            ));
        }
        Stmt::Opaque(message) => output.push_str(&format!("{indent}-- opaque: {message}\n")),
    }
}

fn render_if_else_statement(
    condition: &Expr,
    then_block: &Block,
    else_block: &Block,
    symbols: &SymbolTables,
    proto: ProtoId,
    output: &mut String,
    indent: &str,
) {
    output.push_str(&format!(
        "{indent}if {} then\n",
        render_expr(condition, symbols, proto)
    ));
    render_block(then_block, symbols, proto, output, &format!("{indent}  "));
    render_else_tail(else_block, symbols, proto, output, indent);
    output.push_str(&format!("{indent}end\n"));
}

fn render_else_tail(
    else_block: &Block,
    symbols: &SymbolTables,
    proto: ProtoId,
    output: &mut String,
    indent: &str,
) {
    if else_block.is_empty() {
        return;
    }

    if let [
        Stmt::IfElse {
            condition,
            then_block,
            else_block,
        },
    ] = else_block.statements.as_slice()
    {
        output.push_str(&format!(
            "{indent}elseif {} then\n",
            render_expr(condition, symbols, proto)
        ));
        render_block(then_block, symbols, proto, output, &format!("{indent}  "));
        render_else_tail(else_block, symbols, proto, output, indent);
        return;
    }

    output.push_str(&format!("{indent}else\n"));
    render_block(else_block, symbols, proto, output, &format!("{indent}  "));
}

fn render_expr_list_with_indent(
    expressions: &[Expr],
    symbols: &SymbolTables,
    proto: ProtoId,
    indent: &str,
) -> String {
    expressions
        .iter()
        .map(|expr| render_expr_with_indent(expr, symbols, proto, indent))
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_table_fields(fields: &[TableField], symbols: &SymbolTables, proto: ProtoId) -> String {
    fields
        .iter()
        .map(|field| match field {
            TableField::Value(value) => render_expr(value, symbols, proto),
            TableField::Named { name, value } => {
                format!("{name} = {}", render_expr(value, symbols, proto))
            }
            TableField::KeyValue { key, value } => {
                format!(
                    "[{}] = {}",
                    render_expr(key, symbols, proto),
                    render_expr(value, symbols, proto)
                )
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_expr(expr: &Expr, symbols: &SymbolTables, proto: ProtoId) -> String {
    render_expr_with_indent(expr, symbols, proto, "")
}

fn render_expr_with_indent(
    expr: &Expr,
    symbols: &SymbolTables,
    proto: ProtoId,
    indent: &str,
) -> String {
    render_expr_with_min_precedence(expr, symbols, proto, indent, 0)
}

fn render_expr_with_min_precedence(
    expr: &Expr,
    symbols: &SymbolTables,
    proto: ProtoId,
    indent: &str,
    min_precedence: u8,
) -> String {
    let rendered = match expr {
        Expr::Nil => "nil".to_string(),
        Expr::Bool(value) => value.to_string(),
        Expr::Integer(value) => value.to_string(),
        Expr::CDataInteger { value, unsigned } => {
            if *unsigned {
                format!("{value}ULL")
            } else {
                format!("{}LL", *value as i64)
            }
        }
        Expr::Number(bits) => format_lua_number(*bits),
        Expr::String(bytes) => render_lua_string(bytes),
        Expr::Local(symbol) => render_symbol(proto, *symbol, symbols),
        Expr::ScopedLocal {
            proto: symbol_proto,
            symbol,
        } => render_symbol(*symbol_proto, *symbol, symbols),
        Expr::Global(value) => value.clone(),
        Expr::Vararg => "...".to_string(),
        Expr::Unary { op, expr } => {
            let inner =
                render_expr_with_min_precedence(expr, symbols, proto, indent, unary_precedence());
            format!("{}{inner}", render_unary_op(*op))
        }
        Expr::Binary { left, op, right } => {
            let precedence = binary_precedence(*op);
            let right_associative = matches!(op, BinaryOp::Pow | BinaryOp::Concat);
            let left_min = if right_associative {
                precedence + 1
            } else {
                precedence
            };
            let right_min = if right_associative {
                precedence
            } else {
                precedence + 1
            };
            let left = render_expr_with_min_precedence(left, symbols, proto, indent, left_min);
            let right = render_expr_with_min_precedence(right, symbols, proto, indent, right_min);
            format!("{left} {} {right}", render_binary_op(*op))
        }
        Expr::Index { table, key } => {
            let table = render_postfix_base(table, symbols, proto, indent);
            format!("{table}[{}]", render_expr(key, symbols, proto))
        }
        Expr::Field { table, name } => {
            let table = render_postfix_base(table, symbols, proto, indent);
            format!("{table}.{name}")
        }
        Expr::Call { function, args } => {
            let function = render_postfix_base(function, symbols, proto, indent);
            format!(
                "{function}({})",
                render_expr_list_with_indent(args, symbols, proto, indent)
            )
        }
        Expr::MethodCall {
            receiver,
            method,
            args,
        } => {
            let receiver = render_postfix_base(receiver, symbols, proto, indent);
            format!(
                "{receiver}:{method}({})",
                render_expr_list_with_indent(args, symbols, proto, indent)
            )
        }
        Expr::Function {
            proto: function_proto,
            params,
            is_vararg,
            body,
        } => render_function_expr(*function_proto, params, *is_vararg, body, symbols, indent),
        Expr::Table(fields) => format!("{{{}}}", render_table_fields(fields, symbols, proto)),
        Expr::Opaque(value) => value.clone(),
    };

    if expr_precedence(expr) < min_precedence {
        format!("({rendered})")
    } else {
        rendered
    }
}

fn render_function_expr(
    function_proto: ProtoId,
    params: &[SymbolId],
    is_vararg: bool,
    body: &Block,
    symbols: &SymbolTables,
    indent: &str,
) -> String {
    let mut output = format!(
        "function({})\n",
        render_function_params(function_proto, params, is_vararg, symbols)
    );
    render_block(
        body,
        symbols,
        function_proto,
        &mut output,
        &format!("{indent}  "),
    );
    output.push_str(&format!("{indent}end"));
    output
}

fn render_function_params(
    proto: ProtoId,
    params: &[SymbolId],
    is_vararg: bool,
    symbols: &SymbolTables,
) -> String {
    let mut rendered = params
        .iter()
        .map(|symbol| render_symbol(proto, *symbol, symbols))
        .collect::<Vec<_>>();
    if is_vararg {
        rendered.push("...".to_string());
    }
    rendered.join(", ")
}

fn render_function_assign_name(
    target: &Expr,
    symbols: &SymbolTables,
    target_proto: ProtoId,
    function_proto: ProtoId,
    params: &[SymbolId],
) -> Option<(String, usize)> {
    match target {
        Expr::Field { table, name } if first_param_is_self(function_proto, params, symbols) => {
            let base = render_function_name_base(table, symbols, target_proto)?;
            Some((format!("{base}:{name}"), 1))
        }
        target => render_function_name_base(target, symbols, target_proto).map(|name| (name, 0)),
    }
}

fn first_param_is_self(proto: ProtoId, params: &[SymbolId], symbols: &SymbolTables) -> bool {
    params
        .first()
        .and_then(|symbol| symbols.display_name(proto, *symbol))
        .is_some_and(|name| name == "self")
}

fn render_function_name_base(
    expr: &Expr,
    symbols: &SymbolTables,
    proto: ProtoId,
) -> Option<String> {
    match expr {
        Expr::Global(name) => Some(name.clone()),
        Expr::Local(symbol) => Some(render_symbol(proto, *symbol, symbols)),
        Expr::ScopedLocal {
            proto: symbol_proto,
            symbol,
        } => Some(render_symbol(*symbol_proto, *symbol, symbols)),
        Expr::Field { table, name } => {
            let base = render_function_name_base(table, symbols, proto)?;
            Some(format!("{base}.{name}"))
        }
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
        | Expr::Opaque(_) => None,
    }
}

fn render_postfix_base(
    expr: &Expr,
    symbols: &SymbolTables,
    proto: ProtoId,
    indent: &str,
) -> String {
    let rendered = render_expr_with_min_precedence(expr, symbols, proto, indent, 0);
    if expr_can_be_postfix_base(expr) {
        rendered
    } else {
        format!("({rendered})")
    }
}

fn expr_can_be_postfix_base(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Local(_)
            | Expr::ScopedLocal { .. }
            | Expr::Global(_)
            | Expr::Index { .. }
            | Expr::Field { .. }
            | Expr::Call { .. }
            | Expr::MethodCall { .. }
    )
}

fn render_symbol(proto: ProtoId, symbol: SymbolId, symbols: &SymbolTables) -> String {
    symbols
        .display_name(proto, symbol)
        .unwrap_or_else(|| format!("sym{}", symbol.0))
}

fn expr_precedence(expr: &Expr) -> u8 {
    match expr {
        Expr::Binary { op, .. } => binary_precedence(*op),
        Expr::Unary { .. } => unary_precedence(),
        Expr::Index { .. } | Expr::Field { .. } | Expr::Call { .. } | Expr::MethodCall { .. } => {
            postfix_precedence()
        }
        Expr::Function { .. } => 0,
        _ => atom_precedence(),
    }
}

fn atom_precedence() -> u8 {
    100
}

fn postfix_precedence() -> u8 {
    90
}

fn unary_precedence() -> u8 {
    70
}

fn binary_precedence(op: BinaryOp) -> u8 {
    match op {
        BinaryOp::Pow => 80,
        BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => 60,
        BinaryOp::Add | BinaryOp::Sub => 50,
        BinaryOp::Concat => 40,
        BinaryOp::Eq
        | BinaryOp::NotEq
        | BinaryOp::Lt
        | BinaryOp::Le
        | BinaryOp::Gt
        | BinaryOp::Ge => 30,
        BinaryOp::And => 20,
        BinaryOp::Or => 10,
    }
}

fn render_binary_op(op: BinaryOp) -> &'static str {
    match op {
        BinaryOp::Add => "+",
        BinaryOp::Sub => "-",
        BinaryOp::Mul => "*",
        BinaryOp::Div => "/",
        BinaryOp::Mod => "%",
        BinaryOp::Pow => "^",
        BinaryOp::Concat => "..",
        BinaryOp::Eq => "==",
        BinaryOp::NotEq => "~=",
        BinaryOp::Lt => "<",
        BinaryOp::Le => "<=",
        BinaryOp::Gt => ">",
        BinaryOp::Ge => ">=",
        BinaryOp::And => "and",
        BinaryOp::Or => "or",
    }
}

fn render_unary_op(op: UnaryOp) -> &'static str {
    match op {
        UnaryOp::Negate => "-",
        UnaryOp::Not => "not ",
        UnaryOp::Len => "#",
    }
}

fn render_lua_string(bytes: &ByteString) -> String {
    let mut output = String::from("\"");
    for byte in &bytes.0 {
        match *byte {
            b'"' => output.push_str("\\\""),
            b'\\' => output.push_str("\\\\"),
            b'\n' => output.push_str("\\010"),
            b'\r' => output.push_str("\\013"),
            b'\t' => output.push_str("\\009"),
            0x20..=0x7e => output.push(char::from(*byte)),
            byte => output.push_str(&format!("\\{byte:03}")),
        }
    }
    output.push('"');
    output
}

fn format_lua_number(bits: FloatBits) -> String {
    let value = f64::from_bits(bits.0);
    if value.is_nan() {
        "(0/0)".to_string()
    } else if value == f64::INFINITY {
        "(1/0)".to_string()
    } else if value == f64::NEG_INFINITY {
        "(-1/0)".to_string()
    } else if value == 0.0 && value.is_sign_negative() {
        "-0".to_string()
    } else if value.is_finite() && value.fract() == 0.0 {
        format!("{value:.0}")
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::render_lua;
    use luna_ast::{
        BinaryOp, Block, Expr, LuaChunk, LuaFunction, Stmt, StructuredRegion, TableField,
    };
    use luna_base::ids::ProtoId;
    use luna_bytecode::raw::{ByteString, FloatBits};
    use luna_mir::Slot;
    use luna_symbol::{SymbolId, SymbolTable, SymbolTables};

    fn symbols(names: &[&str]) -> SymbolTables {
        let mut table = SymbolTable::new(ProtoId(0));
        for (index, name) in names.iter().enumerate() {
            table.define_debug_local(Slot(index as u16), *name, 0..100);
        }
        let mut tables = SymbolTables::new();
        tables.insert(table);
        tables
    }

    #[test]
    fn lua_string_rendering_preserves_non_utf8_bytes() {
        let chunk = LuaChunk::new(vec![LuaFunction::new(
            ProtoId(0),
            StructuredRegion::SingleBlock,
            Block::new(vec![Stmt::Return(vec![Expr::String(ByteString(vec![
                0xff, b'\n', b'1',
            ]))])]),
        )]);

        assert_eq!(
            render_lua(&chunk, &symbols(&[])),
            "-- proto #0\nreturn \"\\255\\0101\"\n"
        );
    }

    #[test]
    fn non_finite_numbers_render_as_valid_lua_expressions() {
        let chunk = LuaChunk::new(vec![LuaFunction::new(
            ProtoId(0),
            StructuredRegion::SingleBlock,
            Block::new(vec![Stmt::Return(vec![
                Expr::Number(FloatBits(f64::INFINITY.to_bits())),
                Expr::Number(FloatBits(f64::NEG_INFINITY.to_bits())),
                Expr::Number(FloatBits(f64::NAN.to_bits())),
                Expr::Number(FloatBits((-0.0f64).to_bits())),
            ])]),
        )]);

        assert_eq!(
            render_lua(&chunk, &symbols(&[])),
            "-- proto #0\nreturn (1/0), (-1/0), (0/0), -0\n"
        );
    }

    #[test]
    fn power_and_concat_are_right_associative() {
        let power = Expr::Binary {
            left: Box::new(Expr::Local(SymbolId(0))),
            op: BinaryOp::Pow,
            right: Box::new(Expr::Binary {
                left: Box::new(Expr::Local(SymbolId(1))),
                op: BinaryOp::Pow,
                right: Box::new(Expr::Local(SymbolId(2))),
            }),
        };
        let concat = Expr::Binary {
            left: Box::new(Expr::Local(SymbolId(0))),
            op: BinaryOp::Concat,
            right: Box::new(Expr::Binary {
                left: Box::new(Expr::Local(SymbolId(1))),
                op: BinaryOp::Concat,
                right: Box::new(Expr::Local(SymbolId(2))),
            }),
        };
        let chunk = LuaChunk::new(vec![LuaFunction::new(
            ProtoId(0),
            StructuredRegion::SingleBlock,
            Block::new(vec![Stmt::Return(vec![power, concat])]),
        )]);

        assert_eq!(
            render_lua(&chunk, &symbols(&["a", "b", "c"])),
            "-- proto #0\nreturn a ^ b ^ c, a .. b .. c\n"
        );
    }

    #[test]
    fn unary_power_requires_parentheses_when_meaning_changes() {
        let chunk = LuaChunk::new(vec![LuaFunction::new(
            ProtoId(0),
            StructuredRegion::SingleBlock,
            Block::new(vec![Stmt::Return(vec![Expr::Binary {
                left: Box::new(Expr::Unary {
                    op: luna_ast::UnaryOp::Negate,
                    expr: Box::new(Expr::Local(SymbolId(0))),
                }),
                op: BinaryOp::Pow,
                right: Box::new(Expr::Integer(2)),
            }])]),
        )]);

        assert_eq!(
            render_lua(&chunk, &symbols(&["x"])),
            "-- proto #0\nreturn (-x) ^ 2\n"
        );
    }

    #[test]
    fn function_expression_call_requires_parentheses() {
        let chunk = LuaChunk::new(vec![LuaFunction::new(
            ProtoId(0),
            StructuredRegion::SingleBlock,
            Block::new(vec![Stmt::Return(vec![Expr::Call {
                function: Box::new(Expr::Function {
                    proto: ProtoId(1),
                    params: Vec::new(),
                    is_vararg: false,
                    body: Block::new(vec![Stmt::Return(vec![Expr::Integer(1)])]),
                }),
                args: Vec::new(),
            }])]),
        )]);

        assert_eq!(
            render_lua(&chunk, &symbols(&[])),
            "-- proto #0\nreturn (function()\n  return 1\nend)()\n"
        );
    }

    #[test]
    fn method_call_renders_with_colon_syntax() {
        let chunk = LuaChunk::new(vec![LuaFunction::new(
            ProtoId(0),
            StructuredRegion::SingleBlock,
            Block::new(vec![Stmt::Return(vec![Expr::MethodCall {
                receiver: Box::new(Expr::Local(SymbolId(0))),
                method: "add".to_string(),
                args: vec![Expr::Local(SymbolId(1))],
            }])]),
        )]);

        assert_eq!(
            render_lua(&chunk, &symbols(&["root", "child"])),
            "-- proto #0\nreturn root:add(child)\n"
        );
    }

    #[test]
    fn field_access_and_named_table_fields_render_as_lua_syntax() {
        let chunk = LuaChunk::new(vec![LuaFunction::new(
            ProtoId(0),
            StructuredRegion::SingleBlock,
            Block::new(vec![
                Stmt::LocalAssign {
                    symbols: vec![SymbolId(0)],
                    values: vec![Expr::Table(vec![
                        TableField::Named {
                            name: "alpha".to_string(),
                            value: Expr::Integer(1),
                        },
                        TableField::KeyValue {
                            key: Expr::String(ByteString(b"not-valid-key".to_vec())),
                            value: Expr::Integer(2),
                        },
                    ])],
                },
                Stmt::Return(vec![Expr::Field {
                    table: Box::new(Expr::Local(SymbolId(0))),
                    name: "alpha".to_string(),
                }]),
            ]),
        )]);

        assert_eq!(
            render_lua(&chunk, &symbols(&["t"])),
            "-- proto #0\nlocal t = {alpha = 1, [\"not-valid-key\"] = 2}\nreturn t.alpha\n"
        );
    }

    #[test]
    fn postfix_base_literals_and_constructors_are_parenthesized() {
        let chunk = LuaChunk::new(vec![LuaFunction::new(
            ProtoId(0),
            StructuredRegion::SingleBlock,
            Block::new(vec![Stmt::Return(vec![
                Expr::Field {
                    table: Box::new(Expr::String(ByteString(b"abc".to_vec()))),
                    name: "len".to_string(),
                },
                Expr::Field {
                    table: Box::new(Expr::Table(vec![TableField::Named {
                        name: "alpha".to_string(),
                        value: Expr::Integer(1),
                    }])),
                    name: "alpha".to_string(),
                },
            ])]),
        )]);

        assert_eq!(
            render_lua(&chunk, &symbols(&[])),
            "-- proto #0\nreturn (\"abc\").len, ({alpha = 1}).alpha\n"
        );
    }

    #[test]
    fn function_assign_renders_method_definition_with_function_proto_params() {
        let mut parent = SymbolTable::new(ProtoId(0));
        let _object = parent.define_debug_local(Slot(0), "Object", 0..100);
        let mut child = SymbolTable::new(ProtoId(1));
        let self_symbol = child.define_debug_local(Slot(0), "self", 0..100);
        let name_symbol = child.define_debug_local(Slot(1), "name", 0..100);
        let mut tables = SymbolTables::new();
        tables.insert(parent);
        tables.insert(child);

        let chunk = LuaChunk::new(vec![LuaFunction::new(
            ProtoId(0),
            StructuredRegion::SingleBlock,
            Block::new(vec![Stmt::FunctionAssign {
                target: Expr::Field {
                    table: Box::new(Expr::Global("Object".to_string())),
                    name: "new".to_string(),
                },
                proto: ProtoId(1),
                params: vec![self_symbol, name_symbol],
                is_vararg: false,
                body: Block::new(vec![Stmt::Return(vec![Expr::Local(self_symbol)])]),
            }]),
        )]);

        assert_eq!(
            render_lua(&chunk, &tables),
            "-- proto #0\nfunction Object:new(name)\n  return self\nend\n"
        );
    }

    #[test]
    fn local_function_renders_with_function_proto_params() {
        let mut parent = SymbolTable::new(ProtoId(0));
        let function_symbol = parent.define_debug_local(Slot(0), "recursive", 0..100);
        let mut child = SymbolTable::new(ProtoId(1));
        let n_symbol = child.define_debug_local(Slot(0), "n", 0..100);
        let mut tables = SymbolTables::new();
        tables.insert(parent);
        tables.insert(child);

        let chunk = LuaChunk::new(vec![LuaFunction::new(
            ProtoId(0),
            StructuredRegion::SingleBlock,
            Block::new(vec![Stmt::LocalFunction {
                symbol: function_symbol,
                proto: ProtoId(1),
                params: vec![n_symbol],
                is_vararg: false,
                body: Block::new(vec![Stmt::Return(vec![Expr::Local(n_symbol)])]),
            }]),
        )]);

        assert_eq!(
            render_lua(&chunk, &tables),
            "-- proto #0\nlocal function recursive(n)\n  return n\nend\n"
        );
    }

    #[test]
    fn expression_statement_passes_indent_to_nested_function_expressions() {
        let mut parent = SymbolTable::new(ProtoId(0));
        let condition = parent.define_debug_local(Slot(0), "keep_going", 0..100);
        let mut child = SymbolTable::new(ProtoId(1));
        let item = child.define_debug_local(Slot(0), "item", 0..100);
        let mut tables = SymbolTables::new();
        tables.insert(parent);
        tables.insert(child);

        let chunk = LuaChunk::new(vec![LuaFunction::new(
            ProtoId(0),
            StructuredRegion::While,
            Block::new(vec![Stmt::While {
                condition: Expr::Local(condition),
                body: Block::new(vec![Stmt::Expr(Expr::Call {
                    function: Box::new(Expr::Global("visit".to_string())),
                    args: vec![Expr::Function {
                        proto: ProtoId(1),
                        params: vec![item],
                        is_vararg: false,
                        body: Block::new(vec![Stmt::Return(vec![Expr::Local(item)])]),
                    }],
                })]),
            }]),
        )]);

        assert_eq!(
            render_lua(&chunk, &tables),
            "-- proto #0\nwhile keep_going do\n  visit(function(item)\n    return item\n  end)\nend\n"
        );
    }

    #[test]
    fn renderer_stops_block_after_terminal_statement() {
        let chunk = LuaChunk::new(vec![LuaFunction::new(
            ProtoId(0),
            StructuredRegion::SingleBlock,
            Block::new(vec![
                Stmt::Return(vec![Expr::Integer(1)]),
                Stmt::Expr(Expr::Call {
                    function: Box::new(Expr::Global("side_effect".to_string())),
                    args: Vec::new(),
                }),
            ]),
        )]);

        assert_eq!(render_lua(&chunk, &symbols(&[])), "-- proto #0\nreturn 1\n");
    }

    #[test]
    fn renderer_compacts_nested_else_if_to_elseif() {
        let chunk = LuaChunk::new(vec![LuaFunction::new(
            ProtoId(0),
            StructuredRegion::SingleBlock,
            Block::new(vec![Stmt::IfElse {
                condition: Expr::Local(SymbolId(0)),
                then_block: Block::new(vec![Stmt::Return(vec![Expr::Integer(1)])]),
                else_block: Block::new(vec![Stmt::IfElse {
                    condition: Expr::Local(SymbolId(1)),
                    then_block: Block::new(vec![Stmt::Return(vec![Expr::Integer(2)])]),
                    else_block: Block::new(vec![Stmt::Return(vec![Expr::Integer(3)])]),
                }]),
            }]),
        )]);

        assert_eq!(
            render_lua(&chunk, &symbols(&["a", "b"])),
            "-- proto #0\nif a then\n  return 1\nelseif b then\n  return 2\nelse\n  return 3\nend\n"
        );
    }

    #[test]
    fn renderer_looks_up_symbols_by_function_proto() {
        let mut parent = SymbolTable::new(ProtoId(0));
        let parent_symbol = parent.define_debug_local(Slot(0), "parent", 0..10);
        let mut child = SymbolTable::new(ProtoId(1));
        let child_symbol = child.define_debug_local(Slot(0), "child", 0..10);
        let mut tables = SymbolTables::new();
        tables.insert(parent);
        tables.insert(child);
        let chunk = LuaChunk::new(vec![
            LuaFunction::new(
                ProtoId(0),
                StructuredRegion::SingleBlock,
                Block::new(vec![Stmt::Return(vec![Expr::Local(parent_symbol)])]),
            ),
            LuaFunction::new(
                ProtoId(1),
                StructuredRegion::SingleBlock,
                Block::new(vec![Stmt::Return(vec![Expr::Local(child_symbol)])]),
            ),
        ]);

        assert_eq!(
            render_lua(&chunk, &tables),
            "-- proto #0\nreturn parent\n-- proto #1\nreturn child\n"
        );
    }
}
