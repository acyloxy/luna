use luna_base::limits::Limits;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EmitTarget {
    Disasm,
    Json,
    Pseudo,
    Lua,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecompileOptions {
    pub target: EmitTarget,
    pub limits: Limits,
}

impl Default for DecompileOptions {
    fn default() -> Self {
        Self {
            target: EmitTarget::Disasm,
            limits: Limits::default(),
        }
    }
}
