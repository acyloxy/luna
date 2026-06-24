use luna_api::{DecompileOptions, EmitTarget, FatalError, decompile};
use std::env;
use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(output) => match io::stdout().write_all(output.as_bytes()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("failed to write output: {error}");
                ExitCode::FAILURE
            }
        },
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<String, String> {
    run_with_args(env::args().skip(1))
}

fn run_with_args<I, S>(args: I) -> Result<String, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    match parse_args(args)? {
        CliAction::Help => Ok(format!("{}\n", usage())),
        CliAction::Run { target, path } => {
            let input =
                fs::read(&path).map_err(|error| format!("failed to read {path}: {error}"))?;
            let options = DecompileOptions {
                target,
                ..Default::default()
            };
            let report = decompile(&input, &options)
                .map_err(|error| format_decompile_error(&path, error))?;

            report
                .source
                .ok_or_else(|| "decompile did not produce source output".to_string())
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
enum CliAction {
    Help,
    Run { target: EmitTarget, path: String },
}

fn parse_args<I, S>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut target = EmitTarget::Disasm;
    let mut path = None;
    let mut args = args.into_iter().map(Into::into);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(CliAction::Help),
            "--" => {
                let terminated_path = args.next().ok_or_else(usage)?;
                set_path(&mut path, terminated_path)?;

                if let Some(extra) = args.next() {
                    return Err(format!("unexpected argument: {extra}"));
                }
            }
            "--target" => {
                let value = args
                    .next()
                    .ok_or_else(|| "missing value for --target".to_string())?;
                target = parse_target(&value)?;
            }
            _ if arg.starts_with('-') => return Err(format!("unsupported option: {arg}")),
            _ => {
                set_path(&mut path, arg)?;
            }
        }
    }

    let path = path.ok_or_else(usage)?;
    Ok(CliAction::Run { target, path })
}

fn parse_target(value: &str) -> Result<EmitTarget, String> {
    match value {
        "disasm" => Ok(EmitTarget::Disasm),
        "json" => Ok(EmitTarget::Json),
        "pseudo" => Ok(EmitTarget::Pseudo),
        "lua" => Ok(EmitTarget::Lua),
        _ => Err(format!("unsupported target: {value}")),
    }
}

fn set_path(path: &mut Option<String>, value: String) -> Result<(), String> {
    if path.is_some() {
        return Err(format!("unexpected argument: {value}"));
    }

    *path = Some(value);
    Ok(())
}

fn format_decompile_error(path: &str, error: FatalError) -> String {
    let diagnostic = error.diagnostic;
    let origin = diagnostic
        .origin
        .bytes
        .map(|span| {
            let start = span.start.0;
            match span.len {
                0 | 1 => format!(" at byte {start}"),
                len => format!(" at bytes {start}..{}", start + len),
            }
        })
        .unwrap_or_default();

    format!(
        "decompile failed for {path}: {:?}{origin}: {}",
        diagnostic.code, diagnostic.message
    )
}

fn usage() -> String {
    "usage: luna [--target disasm|json|pseudo|lua] <bytecode-file>".to_string()
}

#[cfg(test)]
mod tests {
    use super::{CliAction, parse_args, run_with_args, usage};
    use luna_api::EmitTarget;
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn help_short_circuits_to_usage() {
        assert_eq!(parse_args(["--help"]), Ok(CliAction::Help));
        assert_eq!(parse_args(["-h"]), Ok(CliAction::Help));
        assert_eq!(
            parse_args(["--target", "json", "--help", "chunk.luac"]),
            Ok(CliAction::Help)
        );
    }

    #[test]
    fn default_target_is_disasm() {
        assert_eq!(
            parse_args(["chunk.luac"]),
            Ok(CliAction::Run {
                target: EmitTarget::Disasm,
                path: "chunk.luac".to_string(),
            })
        );
    }

    #[test]
    fn target_selects_output_format() {
        assert_eq!(
            parse_args(["--target", "json", "chunk.luac"]),
            Ok(CliAction::Run {
                target: EmitTarget::Json,
                path: "chunk.luac".to_string(),
            })
        );
        assert_eq!(
            parse_args(["--target", "disasm", "chunk.luac"]),
            Ok(CliAction::Run {
                target: EmitTarget::Disasm,
                path: "chunk.luac".to_string(),
            })
        );
        assert_eq!(
            parse_args(["--target", "pseudo", "chunk.luac"]),
            Ok(CliAction::Run {
                target: EmitTarget::Pseudo,
                path: "chunk.luac".to_string(),
            })
        );
        assert_eq!(
            parse_args(["--target", "lua", "chunk.luac"]),
            Ok(CliAction::Run {
                target: EmitTarget::Lua,
                path: "chunk.luac".to_string(),
            })
        );
    }

    #[test]
    fn target_after_path_selects_output_format() {
        assert_eq!(
            parse_args(["chunk.luac", "--target", "json"]),
            Ok(CliAction::Run {
                target: EmitTarget::Json,
                path: "chunk.luac".to_string(),
            })
        );
    }

    #[test]
    fn missing_target_value_errors() {
        assert_eq!(
            parse_args(["--target"]),
            Err("missing value for --target".to_string())
        );
    }

    #[test]
    fn unsupported_target_errors() {
        assert_eq!(
            parse_args(["--target", "moon", "chunk.luac"]),
            Err("unsupported target: moon".to_string())
        );
        assert_eq!(
            parse_args(["--target", "--json", "chunk.luac"]),
            Err("unsupported target: --json".to_string())
        );
    }

    #[test]
    fn unsupported_option_errors() {
        assert_eq!(
            parse_args(["--verbose", "chunk.luac"]),
            Err("unsupported option: --verbose".to_string())
        );
    }

    #[test]
    fn option_terminator_allows_dash_prefixed_path() {
        assert_eq!(
            parse_args(["--", "--weird-file.luac"]),
            Ok(CliAction::Run {
                target: EmitTarget::Disasm,
                path: "--weird-file.luac".to_string(),
            })
        );
    }

    #[test]
    fn repeated_path_errors() {
        assert_eq!(
            parse_args(["first.luac", "second.luac"]),
            Err("unexpected argument: second.luac".to_string())
        );
        assert_eq!(
            parse_args(["--", "--weird-file.luac", "second.luac"]),
            Err("unexpected argument: second.luac".to_string())
        );
    }

    #[test]
    fn missing_input_path_returns_usage_error() {
        assert_eq!(parse_args(std::iter::empty::<&str>()), Err(usage()));
    }

    #[test]
    fn decompile_errors_include_path_kind_message_and_byte_origin() {
        let path = temp_path("malformed-lua51.luac");
        fs::write(
            &path,
            [
                0x1b, b'L', b'u', b'a', 0x51, 0x00, 0x01, 0x04, 0x08, 0x04, 0x08, 0x00,
            ],
        )
        .expect("write malformed fixture");

        let path_arg = path.to_string_lossy().into_owned();
        let error = run_with_args([path_arg.as_str()]).expect_err("malformed input should fail");

        assert!(error.contains(&path_arg), "{error}");
        assert!(error.contains("TruncatedInput"), "{error}");
        assert!(
            error.contains("needed 8 bytes but only 0 remain"),
            "{error}"
        );
        assert!(error.contains("at byte "), "{error}");

        fs::remove_file(path).expect("remove malformed fixture");
    }

    fn temp_path(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("luna-cli-test-{}-{name}", std::process::id()));
        path
    }

    #[test]
    fn lua_target_prints_rendered_lua_source() {
        let fixture = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/lua-5.1.5/simple_return.luac"
        );
        let output = run_with_args(["--target", "lua", fixture]).expect("lua target should render");

        assert_eq!(output, "-- proto #0\nlocal x = 41\nreturn x + 1\n");
    }
}
