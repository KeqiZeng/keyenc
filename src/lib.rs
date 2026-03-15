use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

use anyhow::{Context, Result, anyhow, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use clap::{Parser, Subcommand};
use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

const FORMAT_MARKER: &str = "#!keyencryptor:v1";
const KDF_MARKER: &str = "#!kdf=argon2id";
const ARGON2_M_COST: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;
const SALT_LEN: usize = 16;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;

#[derive(Debug, Parser)]
#[command(name = "keyenc", version, about = "Encrypt and decrypt API key files")]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Encrypt {
        #[arg(short, long)]
        input: std::path::PathBuf,
        #[arg(short, long)]
        output: std::path::PathBuf,
    },
    Decrypt {
        #[arg(short, long)]
        input: std::path::PathBuf,
        #[arg(short, long)]
        output: std::path::PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BodyLine {
    Blank(String),
    Comment(String),
    Entry { key: String, value: String },
}

#[derive(Debug, Clone)]
struct Header {
    salt: [u8; SALT_LEN],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Encrypt { input, output } => encrypt_file(&input, &output),
        Command::Decrypt { input, output } => decrypt_file(&input, &output),
    }
}

pub fn encrypt_file(input: &Path, output: &Path) -> Result<()> {
    let raw = fs::read_to_string(input)
        .with_context(|| format!("failed to read input file {}", input.display()))?;
    let password = prompt_password(true)?;
    let encrypted = encrypt_contents(&raw, password.as_str())?;
    fs::write(output, encrypted)
        .with_context(|| format!("failed to write output file {}", output.display()))?;
    Ok(())
}

pub fn decrypt_file(input: &Path, output: &Path) -> Result<()> {
    let encrypted = fs::read_to_string(input)
        .with_context(|| format!("failed to read input file {}", input.display()))?;
    let password = prompt_password(false)?;
    let raw = decrypt_contents(&encrypted, password.as_str())?;
    fs::write(output, raw)
        .with_context(|| format!("failed to write output file {}", output.display()))?;
    Ok(())
}

pub fn encrypt_contents(raw: &str, password: &str) -> Result<String> {
    ensure!(
        !password.is_empty(),
        "password must not be empty during encryption"
    );

    let lines = parse_body(raw).context("failed to parse raw key file")?;
    let header = Header::new();
    let cipher = cipher_from_password(password, &header)?;
    let mut rendered = render_header(&header);

    for line in lines {
        match line {
            BodyLine::Blank(line) | BodyLine::Comment(line) => {
                writeln!(rendered, "{line}")?;
            }
            BodyLine::Entry { key, value } => {
                let mut nonce = [0u8; NONCE_LEN];
                OsRng.fill_bytes(&mut nonce);
                let ciphertext = cipher
                    .encrypt(XNonce::from_slice(&nonce), value.as_bytes())
                    .context("encryption failed")?;

                let mut payload = Vec::with_capacity(NONCE_LEN + ciphertext.len());
                payload.extend_from_slice(&nonce);
                payload.extend_from_slice(&ciphertext);
                let encoded = STANDARD_NO_PAD.encode(payload);
                writeln!(rendered, "{key}={encoded}")?;
            }
        }
    }

    Ok(rendered)
}

pub fn decrypt_contents(encrypted: &str, password: &str) -> Result<String> {
    ensure!(
        !password.is_empty(),
        "password must not be empty during decryption"
    );

    let (header, lines) = parse_encrypted_file(encrypted)?;
    let cipher = cipher_from_password(password, &header)?;
    let mut output_lines = Vec::with_capacity(lines.len());

    for line in lines {
        match line {
            BodyLine::Blank(line) | BodyLine::Comment(line) => output_lines.push(line),
            BodyLine::Entry { key, value } => {
                let payload = STANDARD_NO_PAD
                    .decode(value.as_bytes())
                    .with_context(|| format!("invalid base64 payload for key {key}"))?;
                ensure!(
                    payload.len() >= NONCE_LEN,
                    "ciphertext payload too short for key {key}"
                );
                let (nonce_bytes, ciphertext) = payload.split_at(NONCE_LEN);
                let plaintext = cipher
                    .decrypt(XNonce::from_slice(nonce_bytes), ciphertext)
                    .map_err(|_| {
                        anyhow!("decryption failed; password is incorrect or data is tampered")
                    })?;
                let plaintext = String::from_utf8(plaintext)
                    .with_context(|| format!("decrypted value for key {key} is not valid UTF-8"))?;
                output_lines.push(format!("{key}={plaintext}"));
            }
        }
    }

    Ok(render_lines(&output_lines))
}

fn prompt_password(confirm: bool) -> Result<Zeroizing<String>> {
    let password = Zeroizing::new(read_password("Password: ")?);
    ensure!(!password.is_empty(), "password must not be empty");

    if confirm {
        let confirmation = Zeroizing::new(read_password("Confirm password: ")?);
        ensure!(
            password.as_str() == confirmation.as_str(),
            "passwords do not match"
        );
    }

    Ok(password)
}

fn read_password(prompt: &str) -> Result<String> {
    match rpassword::prompt_password(prompt) {
        Ok(password) => Ok(password),
        Err(error) if error.raw_os_error() == Some(6) => prompt_password_from_stdin(prompt),
        Err(error) => Err(error.into()),
    }
}

fn prompt_password_from_stdin(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr()
        .flush()
        .context("failed to flush password prompt")?;

    let mut buffer = String::new();
    io::stdin()
        .read_line(&mut buffer)
        .context("failed to read password from stdin")?;

    while matches!(buffer.chars().last(), Some('\n' | '\r')) {
        buffer.pop();
    }

    Ok(buffer)
}

fn parse_body(contents: &str) -> Result<Vec<BodyLine>> {
    let mut lines = Vec::new();
    let mut seen_keys = HashSet::new();

    for (index, raw_line) in normalized_lines(contents).iter().enumerate() {
        if raw_line.trim().is_empty() {
            lines.push(BodyLine::Blank(raw_line.clone()));
            continue;
        }

        if raw_line.starts_with('#') {
            lines.push(BodyLine::Comment(raw_line.clone()));
            continue;
        }

        let (key, value) = raw_line
            .split_once('=')
            .ok_or_else(|| anyhow!("line {} is not in KEY=value format", index + 1))?;
        validate_key(key, index + 1)?;
        ensure!(
            seen_keys.insert(key.to_owned()),
            "duplicate key {key} found on line {}",
            index + 1
        );

        lines.push(BodyLine::Entry {
            key: key.to_owned(),
            value: value.to_owned(),
        });
    }

    Ok(lines)
}

fn parse_encrypted_file(contents: &str) -> Result<(Header, Vec<BodyLine>)> {
    let lines = normalized_lines(contents);
    ensure!(
        lines.len() >= 7,
        "encrypted file is missing required header"
    );
    ensure!(
        lines[0] == FORMAT_MARKER,
        "unsupported encrypted file format"
    );
    ensure!(lines[1] == KDF_MARKER, "unsupported KDF configuration");

    let m_cost = parse_header_u32(&lines[2], "#!argon2_m_cost=")?;
    let t_cost = parse_header_u32(&lines[3], "#!argon2_t_cost=")?;
    let p_cost = parse_header_u32(&lines[4], "#!argon2_p_cost=")?;
    let salt = parse_salt(&lines[5])?;
    ensure!(
        lines[6].is_empty(),
        "encrypted file header must be followed by a blank line"
    );

    let header = Header {
        salt,
        m_cost,
        t_cost,
        p_cost,
    };

    let body = render_lines(&lines[7..]);
    let parsed_body = parse_body(&body).context("failed to parse encrypted file body")?;
    Ok((header, parsed_body))
}

fn parse_header_u32(line: &str, prefix: &str) -> Result<u32> {
    let value = line
        .strip_prefix(prefix)
        .ok_or_else(|| anyhow!("missing header field {prefix}"))?;
    value
        .parse::<u32>()
        .with_context(|| format!("invalid numeric header value for {prefix}"))
}

fn parse_salt(line: &str) -> Result<[u8; SALT_LEN]> {
    let encoded = line
        .strip_prefix("#!salt=")
        .ok_or_else(|| anyhow!("missing header field #!salt"))?;
    let decoded = STANDARD_NO_PAD
        .decode(encoded.as_bytes())
        .context("invalid base64 salt")?;
    ensure!(decoded.len() == SALT_LEN, "salt has invalid length");

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&decoded);
    Ok(salt)
}

fn validate_key(key: &str, line_number: usize) -> Result<()> {
    ensure!(!key.is_empty(), "line {line_number} has an empty key");

    let mut chars = key.chars();
    let first = chars.next().expect("validated non-empty key");
    ensure!(
        first == '_' || first.is_ascii_alphabetic(),
        "line {line_number} has an invalid key {key}"
    );
    ensure!(
        chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric()),
        "line {line_number} has an invalid key {key}"
    );

    Ok(())
}

fn normalized_lines(contents: &str) -> Vec<String> {
    contents
        .lines()
        .map(|line| line.trim_end_matches('\r').to_owned())
        .collect()
}

fn render_lines(lines: &[String]) -> String {
    if lines.is_empty() {
        return String::new();
    }

    let mut rendered = lines.join("\n");
    rendered.push('\n');
    rendered
}

fn render_header(header: &Header) -> String {
    let salt = STANDARD_NO_PAD.encode(header.salt);
    format!(
        "{FORMAT_MARKER}\n{KDF_MARKER}\n#!argon2_m_cost={}\n#!argon2_t_cost={}\n#!argon2_p_cost={}\n#!salt={salt}\n\n",
        header.m_cost, header.t_cost, header.p_cost
    )
}

fn cipher_from_password(password: &str, header: &Header) -> Result<XChaCha20Poly1305> {
    let params = Params::new(header.m_cost, header.t_cost, header.p_cost, Some(KEY_LEN))
        .map_err(|error| anyhow!("invalid Argon2 parameters: {error}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), &header.salt, &mut *key)
        .map_err(|error| anyhow!("failed to derive encryption key: {error}"))?;

    XChaCha20Poly1305::new_from_slice(&*key).context("failed to initialize cipher")
}

impl Header {
    fn new() -> Self {
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        Self {
            salt,
            m_cost: ARGON2_M_COST,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{FORMAT_MARKER, decrypt_contents, encrypt_contents};

    #[test]
    fn round_trips_supported_files() {
        let raw = "# comment\nKEY_1=VAL_1\n\nKEY_2=value=with=equals\n";
        let encrypted = encrypt_contents(raw, "correct horse battery staple").unwrap();
        assert!(encrypted.starts_with(FORMAT_MARKER));

        let decrypted = decrypt_contents(&encrypted, "correct horse battery staple").unwrap();
        assert_eq!(decrypted, raw);
    }

    #[test]
    fn rejects_duplicate_keys() {
        let raw = "KEY=value\nKEY=other\n";
        let error = encrypt_contents(raw, "password").unwrap_err();
        assert!(format!("{error:#}").contains("duplicate key KEY"));
    }

    #[test]
    fn rejects_invalid_keys() {
        let raw = "1KEY=value\n";
        let error = encrypt_contents(raw, "password").unwrap_err();
        assert!(format!("{error:#}").contains("invalid key"));
    }

    #[test]
    fn wrong_password_fails() {
        let encrypted = encrypt_contents("KEY=value\n", "password").unwrap();
        let error = decrypt_contents(&encrypted, "wrong-password").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("password is incorrect or data is tampered")
        );
    }

    #[test]
    fn tampering_is_detected() {
        let encrypted = encrypt_contents("KEY=value\n", "password").unwrap();
        let mut lines = encrypted.lines().map(str::to_owned).collect::<Vec<_>>();
        let entry = lines
            .iter_mut()
            .find(|line| line.starts_with("KEY="))
            .expect("encrypted payload line");
        let last_index = entry.len() - 1;
        let replacement = if entry.as_bytes()[last_index] == b'A' {
            "B"
        } else {
            "A"
        };
        entry.replace_range(last_index.., replacement);
        let tampered = format!("{}\n", lines.join("\n"));
        let error = decrypt_contents(&tampered, "password").unwrap_err();
        assert!(!error.to_string().is_empty());
    }
}
