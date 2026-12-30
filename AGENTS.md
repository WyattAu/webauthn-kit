# AGENTS.md: webauthn-kit

<!-- gen-agents-md v1 managed: begin (regenerate with scripts/gen-agents-md.py) -->
Generated 2026-12-09 from engineering-standards/estate.yml.

**What this is**: WebAuthn/FIDO2 verification; composed by estate-integration.

| Registry | |
|---|---|
| area | auth |
| status | support |
| crates.io | `webauthn-kit` |
| site | <https://webauthn-kit.wyattau.com/> |
| docs tier | k |

**Canon**: validation ladder and invariants live in engineering-standards/
AGENTS.md; fleet rules in ~/.config/opencode/instructions/; key pattern
in the estate-keys skill. Dogfood before writing: `gh search code --owner WyattAu`.
<!-- gen-agents-md v1 managed: end -->

<!-- hand-authored: preserved on regeneration -->
## Hard rules

- (repo-specific rules; what would break if an agent ignored them?)

## Known traps

- (lessons that cost real debugging time)
<!-- end hand-authored -->

## Where the truth lives

| Concern | File |
|---|---|
| Behavior requirements | `REQUIREMENTS.md` |
| Threat model | `THREAT-MODEL.md` |
| Security policy | `SECURITY.md` |
| Pattern adoption record | `PATTERN_ADOPTION.md` |
| Crate manifest | `Cargo.toml` |
| Implementation | `src/` |
| Fuzz harnesses | `fuzz/` |
| History | `CHANGELOG.md` |
