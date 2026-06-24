use luna_api::{DecompileOptions, EmitTarget, OutputArtifact, decompile};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn lua51_fixture(name: &str) -> &'static [u8] {
    match name {
        "branch_return" => include_bytes!("../../../tests/fixtures/lua-5.1.5/branch_return.luac"),
        "captured_local" => {
            include_bytes!("../../../tests/fixtures/lua-5.1.5/captured_local.luac")
        }
        "coroutine_resume_loop" => {
            include_bytes!("../../../tests/fixtures/lua-5.1.5/coroutine_resume_loop.luac")
        }
        "closure_return" => {
            include_bytes!("../../../tests/fixtures/lua-5.1.5/closure_return.luac")
        }
        "elseif_chain_loop" => {
            include_bytes!("../../../tests/fixtures/lua-5.1.5/elseif_chain_loop.luac")
        }
        "generic_for_sum" => {
            include_bytes!("../../../tests/fixtures/lua-5.1.5/generic_for_sum.luac")
        }
        "if_else_assign" => {
            include_bytes!("../../../tests/fixtures/lua-5.1.5/if_else_assign.luac")
        }
        "if_then_assign" => {
            include_bytes!("../../../tests/fixtures/lua-5.1.5/if_then_assign.luac")
        }
        "multi_return_assign" => {
            include_bytes!("../../../tests/fixtures/lua-5.1.5/multi_return_assign.luac")
        }
        "nested_call_args" => {
            include_bytes!("../../../tests/fixtures/lua-5.1.5/nested_call_args.luac")
        }
        "numeric_for_sum" => {
            include_bytes!("../../../tests/fixtures/lua-5.1.5/numeric_for_sum.luac")
        }
        "repeat_until" => include_bytes!("../../../tests/fixtures/lua-5.1.5/repeat_until.luac"),
        "short_circuit_expr" => {
            include_bytes!("../../../tests/fixtures/lua-5.1.5/short_circuit_expr.luac")
        }
        "stress" => include_bytes!("../../../tests/fixtures/lua-5.1.5/stress.luac"),
        "table_array_constructor" => {
            include_bytes!("../../../tests/fixtures/lua-5.1.5/table_array_constructor.luac")
        }
        "tail_call" => include_bytes!("../../../tests/fixtures/lua-5.1.5/tail_call.luac"),
        "while_break" => include_bytes!("../../../tests/fixtures/lua-5.1.5/while_break.luac"),
        "while_loop" => include_bytes!("../../../tests/fixtures/lua-5.1.5/while_loop.luac"),
        other => panic!("unknown Lua 5.1 fixture {other}"),
    }
}

fn luajit21_fixture(name: &str) -> &'static [u8] {
    match name {
        "branch_return" => include_bytes!("../../../tests/fixtures/luajit-2.1/branch_return.ljbc"),
        "cdata_literal" => {
            include_bytes!("../../../tests/fixtures/luajit-2.1/cdata_literal.ljbc")
        }
        "closure_return" => {
            include_bytes!("../../../tests/fixtures/luajit-2.1/closure_return.ljbc")
        }
        "generic_for_sum" => {
            include_bytes!("../../../tests/fixtures/luajit-2.1/generic_for_sum.ljbc")
        }
        "if_else_assign" => {
            include_bytes!("../../../tests/fixtures/luajit-2.1/if_else_assign.ljbc")
        }
        "if_then_assign" => {
            include_bytes!("../../../tests/fixtures/luajit-2.1/if_then_assign.ljbc")
        }
        "multi_return_assign" => {
            include_bytes!("../../../tests/fixtures/luajit-2.1/multi_return_assign.ljbc")
        }
        "numeric_for_sum" => {
            include_bytes!("../../../tests/fixtures/luajit-2.1/numeric_for_sum.ljbc")
        }
        "repeat_until" => include_bytes!("../../../tests/fixtures/luajit-2.1/repeat_until.ljbc"),
        "short_circuit_expr" => {
            include_bytes!("../../../tests/fixtures/luajit-2.1/short_circuit_expr.ljbc")
        }
        "tail_call" => include_bytes!("../../../tests/fixtures/luajit-2.1/tail_call.ljbc"),
        "while_break" => include_bytes!("../../../tests/fixtures/luajit-2.1/while_break.ljbc"),
        "while_loop" => include_bytes!("../../../tests/fixtures/luajit-2.1/while_loop.ljbc"),
        other => panic!("unknown LuaJIT 2.1 fixture {other}"),
    }
}

#[test]
fn lua51_table_array_constructor_keeps_table_slot_as_a_local() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("table_array_constructor"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("pseudo MIR fallback"), "{source}");
    assert!(!source.contains("{} ="), "{source}");
    assert!(source.contains("local a, b = ..."), "{source}");
    assert!(source.contains("local t = {a, b}"), "{source}");
    assert!(source.contains("return t[1], t[2]"), "{source}");
}

#[test]
fn lua51_branch_return_recovers_if_else_without_opaque_control() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("branch_return"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local flag = ..."), "{source}");
    assert!(source.contains("if flag then"), "{source}");
    assert!(source.contains("return 1"), "{source}");
    assert!(source.contains("else"), "{source}");
    assert!(source.contains("return 2"), "{source}");
}

#[test]
fn lua51_if_else_assignment_uses_joined_slot_state() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("if_else_assign"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local flag, value = ..."), "{source}");
    assert!(source.contains("if flag then"), "{source}");
    assert!(source.contains("value = value + 1"), "{source}");
    assert!(source.contains("else"), "{source}");
    assert!(source.contains("value = value - 1"), "{source}");
    assert!(source.contains("return value"), "{source}");
}

#[test]
fn lua51_if_then_assignment_keeps_join_return_after_if() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("if_then_assign"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local flag, value = ..."), "{source}");
    assert!(source.contains("if flag then"), "{source}");
    assert!(source.contains("value = value + 1"), "{source}");
    assert!(!source.contains("else"), "{source}");
    assert!(source.contains("end\nreturn value"), "{source}");
}

#[test]
fn lua51_short_circuit_expr_recovers_joined_values() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("short_circuit_expr"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local a, b = ..."), "{source}");
    assert!(source.contains("local c = a and b"), "{source}");
    assert!(source.contains("local d = a or b"), "{source}");
    assert!(source.contains("return a and b, d"), "{source}");
}

#[test]
fn lua51_multi_return_assignment_keeps_call_value_pack() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("multi_return_assign"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("return 1, 2"), "{source}");
    assert!(source.contains("local r1, r2 ="), "{source}");
    assert!(source.contains("return r1, r2"), "{source}");
    assert!(!source.contains("return r0(), r2"), "{source}");
    assert!(!source.contains("end(), r2"), "{source}");
}

#[test]
fn lua51_tailcall_lifts_to_return_call_without_opaque_control() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("tail_call"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local r0 = ..."), "{source}");
    assert!(source.contains("return r0(1, 2)"), "{source}");
}

#[test]
fn lua51_while_loop_recovers_loop_condition_and_body() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("while_loop"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local i = 0"), "{source}");
    assert!(source.contains("while i < 3 do"), "{source}");
    assert!(source.contains("i = i + 1"), "{source}");
    assert!(source.contains("return i"), "{source}");
}

#[test]
fn lua51_while_break_keeps_break_edge_inside_loop_body() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("while_break"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("while i < 5 do"), "{source}");
    assert!(source.contains("if i == 3 then"), "{source}");
    assert!(source.contains("break"), "{source}");
    assert!(source.contains("end\n  i = i + 1"), "{source}");
    assert!(source.contains("return i"), "{source}");
}

#[test]
fn lua51_numeric_for_sum_recovers_for_header_and_body() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("numeric_for_sum"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local sum = 0"), "{source}");
    assert!(source.contains("for i = 1, 3, 1 do"), "{source}");
    assert!(source.contains("sum = sum + i"), "{source}");
    assert!(source.contains("return sum"), "{source}");
}

#[test]
fn lua51_generic_for_sum_recovers_iterator_header_and_body() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("generic_for_sum"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local t = ..."), "{source}");
    assert!(source.contains("local sum = 0"), "{source}");
    assert!(source.contains("for k, v in pairs(t) do"), "{source}");
    assert!(source.contains("sum = sum + v"), "{source}");
    assert!(source.contains("return sum"), "{source}");
}

#[test]
fn lua51_repeat_until_recovers_post_test_loop() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("repeat_until"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local i = 0"), "{source}");
    assert!(
        source.contains("repeat\n  i = i + 1\nuntil i >= 3"),
        "{source}"
    );
    assert!(!source.contains("while"), "{source}");
    assert!(source.contains("return i"), "{source}");
}

#[test]
fn lua51_closure_return_inlines_child_function_body() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("closure_return"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local function f(a)"), "{source}");
    assert!(source.contains("  return a + 1\nend"), "{source}");
    assert!(source.contains("return f"), "{source}");
    assert!(!source.contains("-- proto #1"), "{source}");
}

#[test]
fn lua51_captured_local_upvalue_resolves_to_parent_symbol() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("captured_local"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(!source.contains("upvalue"), "{source}");
    assert!(source.contains("local x = 41"), "{source}");
    assert!(source.contains("local function bump()"), "{source}");
    assert!(source.contains("return x + 1"), "{source}");
    assert_lua51_parses(source);
}

#[test]
fn lua51_elseif_chain_inside_loop_recovers_without_opaque_control() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("elseif_chain_loop"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("for i = 1, #values, 1 do"), "{source}");
    assert!(source.contains("if type(v) == \"number\" then"), "{source}");
    assert!(source.contains("elseif v == nil then"), "{source}");
    assert!(source.contains("elseif v == false then"), "{source}");
    assert!(source.contains("total = total + v"), "{source}");
    assert_lua51_parses(source);
}

#[test]
fn lua51_coroutine_resume_loop_keeps_condition_and_resume_values() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("coroutine_resume_loop"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(
        source.contains("while coroutine.status(co) ~= \"dead\" do"),
        "{source}"
    );
    assert!(
        source.contains("r1, r2, key, total = coroutine.resume(co)"),
        "{source}"
    );
    assert!(
        source.contains("if not ok then\n    break\n  end"),
        "{source}"
    );
    assert!(source.contains("if kind ~= nil then"), "{source}");
    assert_lua51_parses(source);
}

#[test]
fn lua51_nested_call_arguments_keep_fixed_argument_values() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("nested_call_args"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(!source.contains("..."), "{source}");
    assert!(source.contains("local function describe(self)"), "{source}");
    assert!(
        source.contains("return string.format(\"<%s>\", tostring(self.name))"),
        "{source}"
    );
    assert!(source.contains("return describe"), "{source}");
}

#[test]
fn lua51_stress_fixture_decompiles_to_parseable_lua() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(lua51_fixture("stress"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(
        source.contains("function Object:new(name, value)"),
        "{source}"
    );
    assert!(
        source.contains("local function make_accumulator(seed)"),
        "{source}"
    );
    assert!(
        source.contains("local function recursive_mixed(n, memo)"),
        "{source}"
    );
    assert!(source.contains("Object:new(\"root\", 1)"), "{source}");
    assert!(source.contains("root:add(a:add(c))"), "{source}");
    assert!(source.contains("root:walk(function"), "{source}");
    assert_lua51_parses(source);
}

fn assert_lua51_parses(source: &str) {
    let luac = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lua/lua-5.1.5/bin/bin/luac");
    if !luac.exists() {
        return;
    }

    let mut child = Command::new(&luac)
        .args(["-p", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("local Lua 5.1 luac should start");
    child
        .stdin
        .as_mut()
        .expect("luac stdin should be piped")
        .write_all(source.as_bytes())
        .expect("decompiled source should write to luac stdin");
    let output = child
        .wait_with_output()
        .expect("local Lua 5.1 luac should finish");
    assert!(
        output.status.success(),
        "decompiled source did not parse: {}\n{source}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn luajit21_branch_return_recovers_if_else_without_opaque_control() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(luajit21_fixture("branch_return"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local r0 = ..."), "{source}");
    assert!(source.contains("if r0 then"), "{source}");
    assert!(source.contains("return 1"), "{source}");
    assert!(source.contains("else"), "{source}");
    assert!(source.contains("return 2"), "{source}");
}

#[test]
fn luajit21_closure_return_inlines_child_function_body() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(luajit21_fixture("closure_return"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(
        source.starts_with("-- proto #1\nreturn function(r0)"),
        "{source}"
    );
    assert!(source.contains("  return r0 + 1\nend"), "{source}");
    assert!(!source.contains("-- proto #0"), "{source}");
}

#[test]
fn luajit21_cdata_i64_literal_renders_luajit_suffix() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(luajit21_fixture("cdata_literal"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert_eq!(source, "-- proto #0\nreturn 1LL\n");
}

#[test]
fn luajit21_if_else_assignment_uses_joined_slot_state() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(luajit21_fixture("if_else_assign"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local r0, r1 = ..."), "{source}");
    assert!(source.contains("if r0 then"), "{source}");
    assert!(source.contains("r1 = r1 + 1"), "{source}");
    assert!(source.contains("else"), "{source}");
    assert!(source.contains("r1 = r1 - 1"), "{source}");
    assert!(source.contains("return r1"), "{source}");
}

#[test]
fn luajit21_if_then_assignment_keeps_join_return_after_if() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(luajit21_fixture("if_then_assign"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local r0, r1 = ..."), "{source}");
    assert!(source.contains("if r0 then"), "{source}");
    assert!(source.contains("r1 = r1 + 1"), "{source}");
    assert!(!source.contains("else"), "{source}");
    assert!(source.contains("end\nreturn r1"), "{source}");
}

#[test]
fn luajit21_short_circuit_expr_recovers_joined_values() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(luajit21_fixture("short_circuit_expr"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local r0, r1 = ..."), "{source}");
    assert!(source.contains("return r0 and r1, r0 or r1"), "{source}");
}

#[test]
fn luajit21_multi_return_assignment_keeps_call_value_pack() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(luajit21_fixture("multi_return_assign"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("return 1, 2"), "{source}");
    assert!(source.contains("local r1, r2 ="), "{source}");
    assert!(source.contains("return r1, r2"), "{source}");
    assert!(!source.contains("return r0(), r2"), "{source}");
    assert!(!source.contains("end(), r2"), "{source}");
}

#[test]
fn luajit21_tailcall_lifts_to_return_call_without_opaque_control() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(luajit21_fixture("tail_call"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local r0 = ..."), "{source}");
    assert!(source.contains("return r0(1, 2)"), "{source}");
}

#[test]
fn luajit21_while_loop_recovers_loop_condition_and_body() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(luajit21_fixture("while_loop"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local r0 = 0"), "{source}");
    assert!(source.contains("while r0 < 3 do"), "{source}");
    assert!(source.contains("r0 = r0 + 1"), "{source}");
    assert!(source.contains("return r0"), "{source}");
}

#[test]
fn luajit21_while_break_keeps_break_edge_inside_loop_body() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(luajit21_fixture("while_break"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("while r0 < 5 do"), "{source}");
    assert!(source.contains("if r0 == 3 then"), "{source}");
    assert!(source.contains("break"), "{source}");
    assert!(source.contains("end\n  r0 = r0 + 1"), "{source}");
    assert!(source.contains("return r0"), "{source}");
}

#[test]
fn luajit21_numeric_for_sum_recovers_for_header_and_body() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(luajit21_fixture("numeric_for_sum"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local r0 = 0"), "{source}");
    assert!(source.contains("for r4 = 1, 3, 1 do"), "{source}");
    assert!(source.contains("r0 = r0 + r4"), "{source}");
    assert!(source.contains("return r0"), "{source}");
}

#[test]
fn luajit21_generic_for_sum_recovers_iterator_header_and_body() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(luajit21_fixture("generic_for_sum"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local r0 = ..."), "{source}");
    assert!(source.contains("local r1 = 0"), "{source}");
    assert!(source.contains("for r5, r6 in pairs(r0) do"), "{source}");
    assert!(source.contains("r1 = r1 + r6"), "{source}");
    assert!(source.contains("return r1"), "{source}");
}

#[test]
fn luajit21_repeat_until_recovers_post_test_loop() {
    let options = DecompileOptions {
        target: EmitTarget::Lua,
        ..DecompileOptions::default()
    };

    let report = decompile(luajit21_fixture("repeat_until"), &options).unwrap();
    let source = report.source.as_deref().unwrap();

    assert!(matches!(report.output, OutputArtifact::Lua { .. }));
    assert!(!source.contains("opaque"), "{source}");
    assert!(source.contains("local r0 = 0"), "{source}");
    assert!(
        source.contains("repeat\n  r0 = r0 + 1\nuntil r0 >= 3"),
        "{source}"
    );
    assert!(!source.contains("while"), "{source}");
    assert!(source.contains("return r0"), "{source}");
}
