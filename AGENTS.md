# Agent Instructions

## Completion Gate

- After every substantive repository change, run all tests with coverage and the race detector.
- In VS Code: use the dedicated test tool in coverage mode, never the terminal (the terminal sandbox cannot run the tests and prompts for permission every time); workspace settings already enable `-race`.
- In Claude Code (or any environment without a dedicated test tool): run `go test -race -cover -count=1 ./...` in the shell.
- After any change to non-test code, also run `go test -mod=mod -modfile=_yaegi/go.mod -overlay=_yaegi/overlay.json -count=1 -run TestServeHTTP .` from the repository root. It runs `TestServeHTTP` against the plugin interpreted by yaegi, as Traefik runs it, and must pass. It doesn't report useful coverage under yaegi.
- Coverage must remain at 100%. Add meaningful tests for every changed behavior; do not weaken or exclude coverage to satisfy the threshold.
- Do not report the work complete unless the tests pass.
- Do not create commits unless the user explicitly requests one.

## Identifiers

- Use complete English words; common initialisms (`JWT`, `TCP`, `JWKS`) are allowed. Contracted (`recv`, `sock`) and single-letter names are prohibited, except Go's ubiquitous `ctx` and `err`.
- Still keep identifiers as short as possible while remaining clear and unambiguous. Use multiple words if necessary to avoid ambiguity but prefer fewer words if possible.
