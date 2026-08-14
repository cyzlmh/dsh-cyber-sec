# AGENTS.md

Development rules for `dsh-cyber-sec`, a pre-release DeepSeek Harness profile project.

## Environment

- The DSH source checkout defaults to the sibling `../deepseek-harness`; override it with `DSH_SOURCE`. Probes run against that checkout through the package scripts.
- DSH credentials normally live in `$DSH_HOME/.env`. Never print or commit credentials.
- DSH APIs are pre-release. After changing the tested DSH version, run the full release gate and update the compatibility statement in `README.md`.

## Verification

- Release gate: `pnpm run check:quality`.
- Packages: `pnpm run pack:bundle` creates three archives under `dist/`.
- Define a verifiable acceptance condition before changing behavior. The probe inventory lives in `probe/README.md`.

## Documentation

- Project documentation is concise English. `README.md` is the only user-facing guide; update it with every behavior or safety change.
- Document verified current behavior, not speculative designs or development history.
- Runtime skill files are model-facing product assets, not project documentation; edit them only when their behavior must change.

## Safety

- Operate only against targets covered by written authorization. Scope is a tool-level invariant, not a model decision.
- Unattended operation must not use an LLM as an approval classifier.
- Never commit credentials, target identities, or engagement evidence. `authorization.json` and `evidence/` are ignored.
- `bundle-redteam` has no mechanical authorization guard. It is limited to isolated ranges; the guarded assessment profile remains the default.
