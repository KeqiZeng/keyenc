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

The entire normalized file is encrypted. Keys, values, comments, and blank lines are all hidden in the encrypted output.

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

The CLI prompts for the password interactively. `encrypt` asks for confirmation and requires a password of at least 10 characters. `decrypt` succeeds only with the same password used during encryption.

## Output format

Encrypted files contain a small plaintext header with KDF metadata plus a single authenticated payload line:

```text
#!keyencryptor
#!kdf=argon2id
#!argon2_m_cost=65536
#!argon2_t_cost=3
#!argon2_p_cost=1
#!salt=<base64>
#!nonce=<base64>

<base64 ciphertext>
```

The decrypted output is normalized plain `KEY=value` text intended for env-file and shell workflows. New output files are written with owner-only permissions on Unix.
