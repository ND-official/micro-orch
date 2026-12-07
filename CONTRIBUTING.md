# Contributing to Micro-Orch

Thank you for helping improve Micro-Orch!

## Workflow
1. **Fork** this repository to your GitHub account.
2. Create a new branch from `dev` (or `main` for hotfixes):
   ```bash
   git checkout -b fix/short-description
   ```
3. Make your changes and run the full test suite locally:
   ```bash
   go vet ./...
   go test -v -race ./...
   ```
4. Commit and push to your fork, then open a **Pull Request** targeting `dev` (or `main` for urgent security fixes).

## Guidelines
- Keep idle RAM impact near **0 MB** — avoid adding heavy runtime dependencies or background polling loops.
- All user-controlled file paths must remain confined inside Go's `os.Root`.
- Never log secrets or tokens in plaintext; ensure all new output paths pass through `RedactingWriter`.
- Add unit tests (race-free under `go test -race`) for every new feature or bug fix.
