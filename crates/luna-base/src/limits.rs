#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_input_bytes: usize,
    pub max_proto_count: usize,
    pub max_proto_depth: usize,
    pub max_instructions: usize,
    pub max_constants: usize,
    pub max_string_bytes: usize,
    pub max_cfg_blocks: usize,
    pub max_analysis_steps: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input_bytes: 16 * 1024 * 1024,
            max_proto_count: 16_384,
            max_proto_depth: 256,
            max_instructions: 1_000_000,
            max_constants: 1_000_000,
            max_string_bytes: 16 * 1024 * 1024,
            max_cfg_blocks: 1_000_000,
            max_analysis_steps: 10_000_000,
        }
    }
}
