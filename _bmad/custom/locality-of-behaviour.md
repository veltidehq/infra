# Locality of Behaviour

The common structure rules of every Veltide product with code. Code that changes together stays together.
The base is the setup of Armoury. Each product adds its module map and its own rules in `AGENTS.md`, and
records the enforcement in `docs/agent-readiness.md`.

## Folders and modules

- Organise by capability, never by technical layer: no `models/`, `services/` or `repositories/`.
- No `utils/`, `helpers/` or `common/`. Shared code gets a folder that is named after what it does, and only at
  its third use.
- At most three layers: entrypoint (handler), coordinator (capability), implementation.
- A trait or interface needs a third use, a real second implementation, or a boundary that the architecture agrees.
- Tests are next to the code that they test. Tests of the whole program go in `tests/`.
- `main.rs` does all the wiring. Pass each dependency explicitly: no global state and no singletons.

## Files

- Each source file opens with one comment line that says what the file is for.
- Keep a file below 300 lines. Pi and the gate warn above 300, and the gate refuses more than 500.
- Split at a natural boundary, not at a line count: a module folder (`access/mod.rs`, `access/policy.rs`), Rust
  tests in `<module>/tests.rs`, test files by group of behaviour, and large tables of cases in fixture files.
- Never use a name such as `part2`, `misc` or `more`.
- Data shapes come before the code that uses them. A shape that crosses a process boundary comes from its
  contract, for example `api/openapi.yaml`. Never copy it by hand.
- Never edit generated code. Change its source and generate it again.
- No log file in `docs/`. Quote the lines that you need.
