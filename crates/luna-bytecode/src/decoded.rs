use crate::raw::DialectId;
use luna_base::ids::{Pc, ProtoId};
use luna_base::origin::Origin;
use std::fmt;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedProto {
    pub proto: ProtoId,
    pub instructions: Vec<DecodedInst>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedInst {
    pub pc: Pc,
    pub raw: u32,
    pub opcode: OpcodeId,
    pub operands: Vec<Operand>,
    pub origin: Origin,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpcodeId {
    pub dialect: DialectId,
    pub code: u16,
    pub name: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operand {
    pub name: &'static str,
    pub value: OperandValue,
}

impl Operand {
    pub const fn new(name: &'static str, value: OperandValue) -> Self {
        Self { name, value }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OperandValue {
    Register(u16),
    Upvalue(u16),
    Constant(u32),
    RkRegister(u16),
    RkConstant(u32),
    Proto(u32),
    Pc(Pc),
    Signed(i32),
    Unsigned(u32),
    Bool(bool),
}

impl fmt::Display for Operand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}=", self.name)?;
        match self.value {
            OperandValue::Register(register) => write!(f, "R{register}"),
            OperandValue::Upvalue(upvalue) => write!(f, "U{upvalue}"),
            OperandValue::Constant(constant) => write!(f, "K{constant}"),
            OperandValue::RkRegister(register) => write!(f, "R{register}"),
            OperandValue::RkConstant(constant) => write!(f, "K{constant}"),
            OperandValue::Proto(proto) => write!(f, "P{proto}"),
            OperandValue::Pc(pc) => write!(f, "pc{}", pc.0),
            OperandValue::Signed(value) => write!(f, "{value}"),
            OperandValue::Unsigned(value) => write!(f, "{value}"),
            OperandValue::Bool(value) => write!(f, "{value}"),
        }
    }
}
