pub mod dialect;
pub mod frontend;
pub mod probe;
pub mod traits;

#[cfg(test)]
mod contract_tests {
    #[test]
    fn instruction_contract_does_not_reference_legacy_semantic_or_vmir() {
        let traits = include_str!("traits.rs");
        let manifest = include_str!("../Cargo.toml");

        for forbidden in ["SemanticProto", "VmFunction", "luna-vmir", "luna_vmir"] {
            assert!(
                !traits.contains(forbidden),
                "dialect API traits must not reference {forbidden}"
            );
            assert!(
                !manifest.contains(forbidden),
                "dialect API crate must not depend on {forbidden}"
            );
        }
    }
}
