use luna_base::ids::ProtoId;
use luna_bytecode::raw::{ByteString, FloatBits};
use luna_symbol::SymbolId;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LuaChunk {
    pub functions: Vec<LuaFunction>,
}

impl LuaChunk {
    pub fn new(functions: Vec<LuaFunction>) -> Self {
        Self { functions }
    }

    pub fn is_empty(&self) -> bool {
        self.functions.is_empty()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LuaFunction {
    pub proto: ProtoId,
    pub region: StructuredRegion,
    pub block: Block,
}

impl LuaFunction {
    pub fn new(proto: ProtoId, region: StructuredRegion, block: Block) -> Self {
        Self {
            proto,
            region,
            block,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Block {
    pub statements: Vec<Stmt>,
}

impl Block {
    pub fn new(statements: Vec<Stmt>) -> Self {
        Self { statements }
    }

    pub fn is_empty(&self) -> bool {
        self.statements.is_empty()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Stmt {
    LocalAssign {
        symbols: Vec<SymbolId>,
        values: Vec<Expr>,
    },
    LocalFunction {
        symbol: SymbolId,
        proto: ProtoId,
        params: Vec<SymbolId>,
        is_vararg: bool,
        body: Block,
    },
    Assign {
        targets: Vec<Expr>,
        values: Vec<Expr>,
    },
    FunctionAssign {
        target: Expr,
        proto: ProtoId,
        params: Vec<SymbolId>,
        is_vararg: bool,
        body: Block,
    },
    Return(Vec<Expr>),
    IfElse {
        condition: Expr,
        then_block: Block,
        else_block: Block,
    },
    While {
        condition: Expr,
        body: Block,
    },
    RepeatUntil {
        body: Block,
        condition: Expr,
    },
    NumericFor {
        symbol: SymbolId,
        start: Expr,
        end: Expr,
        step: Expr,
        body: Block,
    },
    GenericFor {
        symbols: Vec<SymbolId>,
        iterator: Vec<Expr>,
        body: Block,
    },
    Break,
    Expr(Expr),
    Opaque(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Expr {
    Nil,
    Bool(bool),
    Integer(i64),
    CDataInteger {
        value: u64,
        unsigned: bool,
    },
    Number(FloatBits),
    String(ByteString),
    Local(SymbolId),
    ScopedLocal {
        proto: ProtoId,
        symbol: SymbolId,
    },
    Global(String),
    Vararg,
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        left: Box<Expr>,
        op: BinaryOp,
        right: Box<Expr>,
    },
    Index {
        table: Box<Expr>,
        key: Box<Expr>,
    },
    Field {
        table: Box<Expr>,
        name: String,
    },
    Call {
        function: Box<Expr>,
        args: Vec<Expr>,
    },
    MethodCall {
        receiver: Box<Expr>,
        method: String,
        args: Vec<Expr>,
    },
    Function {
        proto: ProtoId,
        params: Vec<SymbolId>,
        is_vararg: bool,
        body: Block,
    },
    Table(Vec<TableField>),
    Opaque(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TableField {
    Value(Expr),
    Named { name: String, value: Expr },
    KeyValue { key: Expr, value: Expr },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
    Concat,
    Eq,
    NotEq,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnaryOp {
    Negate,
    Not,
    Len,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StructuredRegion {
    SingleBlock,
    If,
    IfElse,
    NumericFor,
    GenericFor,
    While,
    RepeatUntil,
    Fallback,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ast_locals_use_symbol_ids_not_renderer_names() {
        let local = SymbolId(0);
        let chunk = LuaChunk::new(vec![LuaFunction::new(
            ProtoId(0),
            StructuredRegion::SingleBlock,
            Block::new(vec![Stmt::LocalAssign {
                symbols: vec![local],
                values: vec![Expr::Local(local)],
            }]),
        )]);

        assert_eq!(chunk.functions[0].block.statements.len(), 1);
        let forbidden = ["pub fn ", "render_lua"].concat();
        assert!(!include_str!("lib.rs").contains(&forbidden));
    }

    #[test]
    fn ast_model_represents_concat_separately_from_addition() {
        let expr = Expr::Binary {
            left: Box::new(Expr::Local(SymbolId(0))),
            op: BinaryOp::Concat,
            right: Box::new(Expr::Local(SymbolId(1))),
        };

        assert!(matches!(
            expr,
            Expr::Binary {
                op: BinaryOp::Concat,
                ..
            }
        ));
    }
}
