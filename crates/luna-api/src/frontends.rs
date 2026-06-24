use luna_dialect_api::frontend::FrontendRegistry;

#[cfg(any(feature = "lua51", feature = "luajit21"))]
pub fn default_frontend_registry() -> FrontendRegistry {
    use luna_dialect_api::frontend::DialectFrontend;

    let frontends: Vec<Box<dyn DialectFrontend>> = vec![
        #[cfg(feature = "lua51")]
        Box::new(luna_lua51::Lua51Frontend::new()),
        #[cfg(feature = "luajit21")]
        Box::new(luna_luajit21::LuaJit21Frontend::new()),
    ];

    FrontendRegistry::new(frontends)
}

#[cfg(not(any(feature = "lua51", feature = "luajit21")))]
pub fn default_frontend_registry() -> FrontendRegistry {
    FrontendRegistry::new(Vec::new())
}
