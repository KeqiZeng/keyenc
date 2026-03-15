# keyenc

`keyenc` is a Rust CLI for encrypting dotenv-style API key files with a password and restoring them later.

## Installation

Install the binary from the project directory:

```bash
cargo install --path .
```

That installs the CLI as `keyenc` in Cargo's default bin directory, typically `~/.cargo/bin`.

To install it under `~/.local/bin` instead:

```bash
cargo install --path . --root ~/.local
```

Make sure `~/.local/bin` is in your `PATH`:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

## Supported input

The raw input file supports:

- `KEY=value`
- blank lines
- comment lines starting with `#`

Only the value is encrypted. Keys stay visible in the encrypted output.

## Usage

The CLI exposes a single command, `keyenc`, with two subcommands:

- `keyenc encrypt`
- `keyenc decrypt`

Top-level options:

- `keyenc --help`
- `keyenc --version`

```bash
keyenc encrypt --input api_keys.env --output api_keys.enc
keyenc decrypt --input api_keys.enc --output api_keys.dec.env
```

The CLI prompts for the password interactively. `encrypt` asks for confirmation. `decrypt` succeeds only with the same password used during encryption.

## Output format

Encrypted files contain a small plaintext header with version and KDF metadata, followed by lines like:

```text
KEY_1=<base64 nonce+ciphertext>
KEY_2=<base64 nonce+ciphertext>
```

Decrypted output is plain `KEY=value` text intended for env-file and shell workflows.
