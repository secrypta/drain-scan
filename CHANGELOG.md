# Changelog

## Unreleased

- **GitHub Action** (`action.yml`, composite): `uses: secrypta/drain-scan@<ref>` with `path`, `root`,
  `exclude`, `remappings`, `fail-on`, `sarif`, `on-compile-error`; exit 0 / 1 / 2 contract; pinned
  official solc 0.8.x by sha256; SARIF upload to code scanning on request; self-test workflow.
- **Compile-path handling (remappings / include paths)**: `scan --root DIR` resolves imports via
  `foundry.toml` remappings, `remappings.txt`, an optional `--remappings FILE`, and `node_modules` /
  `lib` include paths, rejecting anything that leaves the root; `scan --exclude GLOB`. Detectors,
  rules and verdicts unchanged: `validate/all.sh` and `validate/zero_fp_probe.sh` output is
  byte-identical before and after, and without `--root` the solc command line is unchanged.
