# Repository Guidelines

## Project Structure & Module Organization
`src/lib.rs` contains the application logic: CLI parsing, dotenv parsing, encryption/decryption, and internal unit tests. `src/main.rs` is intentionally thin and only delegates to `keyencryptor::run()`. `tests/cli.rs` holds end-to-end CLI coverage with `assert_cmd`. Demo inputs such as `demo-api-keys.env` and `demo-api-keys.enc` are for local verification only. Build artifacts land in `target/` and should stay out of reviews.

## Build, Test, and Development Commands
Use Cargo for all routine work:

- `cargo run -- encrypt --input demo-api-keys.env --output demo-api-keys.enc`: exercise the encrypt flow locally.
- `cargo run -- decrypt --input demo-api-keys.enc --output restored.env`: verify decryption output.
- `cargo test`: run unit and CLI tests.
- `cargo fmt`: apply standard Rust formatting.
- `cargo clippy --all-targets --all-features`: catch lint issues before opening a PR.
- `cargo install --path .`: install the `keyenc` binary from the current checkout.

## Coding Style & Naming Conventions
This project uses Rust 2024 with default `rustfmt` conventions: 4-space indentation, trailing commas where rustfmt inserts them, and one responsibility per function. Keep executable startup logic in `src/main.rs` minimal and put reusable behavior in `src/lib.rs`. Follow Rust naming norms: `snake_case` for functions and tests, `PascalCase` for types, and `SCREAMING_SNAKE_CASE` for constants like format markers and crypto parameters.

## Testing Guidelines
Add unit tests near the implementation for parsing, header validation, and crypto edge cases. Put user-facing command behavior in `tests/cli.rs`. Prefer descriptive test names such as `decrypt_rejects_invalid_format_file`. Every change should cover both a success path and at least one failure path. Run `cargo test` before submitting changes.

## Commit & Pull Request Guidelines
Use short imperative conventional commits that describe behavior clearly, for example `feat: validate duplicate env keys` or `fix: reject empty passwords`. Keep each commit scoped to one logical change so test evidence and review remain easy to follow. PRs should include a concise summary, test evidence (`cargo test`, `cargo clippy`), and note any changes to the encrypted file format or CLI UX.

## Security & Configuration Tips
Do not commit real secrets, decrypted `.env` outputs, or reusable passwords. Keep examples sanitized and prefer the existing demo files for manual checks. Avoid printing plaintext key values in logs or error messages.
