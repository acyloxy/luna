## Project Overview

This is a Rust project. Agents should prioritize correctness, safety, readability, and maintainability when making changes.

Before modifying code, inspect the repository structure and existing conventions. Prefer following the style and patterns already present in the codebase over introducing new abstractions or dependencies.

## Common Commands

Use the following commands when applicable:

```bash
cargo fmt
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo build --all-features
```

If the project uses a workspace, prefer running commands from the workspace root.

For faster local checks during development, targeted commands are acceptable:

```bash
cargo test -p <crate-name>
cargo test <test_name>
cargo clippy -p <crate-name> --all-targets --all-features -- -D warnings
```

## Code Style

* Follow idiomatic Rust.
* Run `cargo fmt` before finalizing changes.
* Prefer clear, explicit code over clever or overly generic code.
* Use meaningful names for functions, types, variables, and modules.
* Keep functions small and focused where practical.
* Avoid unnecessary cloning or allocation.
* Prefer borrowing where ownership is not required.
* Use `Result` for recoverable errors and avoid panics in library code unless clearly justified.
* Do not suppress Clippy warnings without a strong reason.

## Error Handling

* Prefer structured error handling.
* Avoid `unwrap()` and `expect()` in production code unless failure is impossible or the panic message provides clear diagnostic value.
* In tests, `unwrap()` and `expect()` are acceptable when they improve readability.
* Preserve useful context when propagating errors.

## Dependencies

* Do not add new dependencies unless necessary.
* Prefer using the Rust standard library or existing project dependencies.
* If adding a dependency, choose a well-maintained crate with an appropriate license and minimal feature set.
* Avoid enabling broad default features unless required.

## Testing

When changing behavior, add or update tests.

Tests should cover:

* Normal expected behavior
* Edge cases
* Error paths where relevant
* Regression cases for bugs being fixed

Prefer unit tests for small isolated behavior and integration tests for public APIs or end-to-end behavior.

Before completing work, run:

```bash
cargo fmt
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

If some checks cannot be run, clearly state which checks were skipped and why.

## Documentation

Update documentation when changing public behavior, APIs, configuration, or command-line usage.

For public Rust APIs:

* Add or update rustdoc comments where helpful.
* Include examples when they clarify intended usage.
* Keep documentation accurate and concise.

## Repository Conventions

Before making changes, check for existing conventions in:

* `Cargo.toml`
* workspace configuration
* module organization
* test structure
* error types
* logging or tracing patterns
* feature flags
* CI configuration

Follow existing conventions unless there is a clear reason to change them.

## Feature Flags

When modifying feature-gated code:

* Ensure the default feature set still works.
* Test relevant feature combinations when practical.
* Avoid unintentionally enabling optional dependencies.
* Keep feature names clear and consistent.

## Unsafe Code

Avoid introducing `unsafe` code.

If `unsafe` is necessary:

* Keep it minimal and isolated.
* Document the safety invariants.
* Add tests covering the surrounding safe API.
* Prefer established safe abstractions where possible.

## Performance

Do not optimize prematurely.

When performance matters:

* Prefer simple, measurable improvements.
* Avoid unnecessary allocations in hot paths.
* Use iterators and borrowing appropriately.
* Consider benchmarks only when the project already uses them or the performance impact is significant.

## Concurrency and Async

When working with concurrent or async code:

* Avoid blocking operations inside async contexts.
* Use appropriate synchronization primitives.
* Be careful with lock ordering and potential deadlocks.
* Prefer clear ownership and cancellation behavior.
* Follow the async runtime already used by the project.

## Public API Changes

Be careful when changing public APIs.

For libraries:

* Avoid breaking changes unless explicitly requested.
* Preserve backwards compatibility where possible.
* Update examples, docs, and tests for API changes.

For binaries:

* Avoid changing CLI arguments, output formats, or configuration behavior without updating documentation and tests.

## Security

Do not introduce insecure behavior.

Pay special attention to:

* Input validation
* Path traversal
* Command execution
* Deserialization of untrusted input
* Cryptographic usage
* Secret handling
* Logging sensitive data

Never hard-code credentials, tokens, private keys, or secrets.

## Git Practices

Keep changes focused and minimal.

Do not modify unrelated files. Do not reformat large sections of code unless formatting is the purpose of the change.

When preparing a final response, summarize:

* What changed
* Why it changed
* What checks were run
* Any known limitations or follow-up work

## Agent Behavior

Agents should:

* Read relevant code before editing.
* Make the smallest reasonable change.
* Preserve existing behavior unless asked to change it.
* Ask for clarification when requirements are ambiguous and the ambiguity materially affects the solution.
* Prefer deterministic, testable implementations.
* Avoid speculative rewrites.
* Avoid introducing new architecture unless clearly warranted.

Agents should not:

* Add dependencies casually.
* Ignore failing tests.
* Remove tests without justification.
* Silence warnings without explanation.
* Commit generated files unless the project expects them.
* Change formatting conventions unnecessarily.

## Final Verification Checklist

Before finishing, verify:

* Code is formatted with `cargo fmt`.
* Lints pass with `cargo clippy` where practical.
* Tests pass with `cargo test`.
* Documentation is updated if behavior changed.
* No unrelated files were modified.
* No secrets or sensitive data were added.
