use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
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

const FORMAT_MARKER: &str = "#!keyencryptor";
const KDF_MARKER: &str = "#!kdf=argon2id";
const ARGON2_M_COST: u32 = 65_536;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;
const MAX_ARGON2_M_COST: u32 = 262_144;
const MAX_ARGON2_T_COST: u32 = 10;
const MAX_ARGON2_P_COST: u32 = 4;
const MIN_PASSWORD_LEN: usize = 10;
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
    nonce: [u8; NONCE_LEN],
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Encrypt { input, output } => encrypt_file(&input, &output),
        Command::Decrypt { input, output } => decrypt_file(&input, &output),
    }
}

pub fn encrypt_file(input: &Path, output: &Path) -> Result<()> {
    let raw = Zeroizing::new(
        fs::read_to_string(input)
            .with_context(|| format!("failed to read input file {}", input.display()))?,
    );
    let password = prompt_password(true)?;
    let encrypted = encrypt_contents(&raw, password.as_str())?;
    write_output_file(output, encrypted.as_bytes())
        .with_context(|| format!("failed to write output file {}", output.display()))?;
    Ok(())
}

pub fn decrypt_file(input: &Path, output: &Path) -> Result<()> {
    let encrypted = fs::read_to_string(input)
        .with_context(|| format!("failed to read input file {}", input.display()))?;
    let password = prompt_password(false)?;
    let raw = Zeroizing::new(decrypt_contents(&encrypted, password.as_str())?);
    write_output_file(output, raw.as_bytes())
        .with_context(|| format!("failed to write output file {}", output.display()))?;
    Ok(())
}

pub fn encrypt_contents(raw: &str, password: &str) -> Result<String> {
    validate_encryption_password(password)?;
    let lines = parse_body(raw).context("failed to parse raw key file")?;
    let normalized = render_body(&lines);
    let header = Header::new();
    let cipher = cipher_from_password(password, &header)?;
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&header.nonce), normalized.as_bytes())
        .context("encryption failed")?;
    let encoded = STANDARD_NO_PAD.encode(ciphertext);
    let mut rendered = render_header(&header);
    writeln!(rendered, "{encoded}")?;

    Ok(rendered)
}

pub fn decrypt_contents(encrypted: &str, password: &str) -> Result<String> {
    ensure!(
        !password.is_empty(),
        "password must not be empty during decryption"
    );

    let (header, payload) = parse_encrypted_file(encrypted)?;
    decrypt_payload(&payload, password, &header)
}

fn prompt_password(confirm: bool) -> Result<Zeroizing<String>> {
    let password = Zeroizing::new(read_password("Password: ")?);
    if confirm {
        let confirmation = Zeroizing::new(read_password("Confirm password: ")?);
        validate_encryption_password(password.as_str())?;
        ensure!(
            password.as_str() == confirmation.as_str(),
            "passwords do not match"
        );
    } else {
        validate_password(password.as_str())?;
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

fn parse_encrypted_file(contents: &str) -> Result<(Header, String)> {
    let lines = normalized_lines(contents);
    ensure!(
        !lines.is_empty(),
        "encrypted file is missing required header"
    );
    ensure!(
        lines[0] == FORMAT_MARKER,
        "unsupported encrypted file format"
    );
    ensure!(
        lines.len() >= 9,
        "encrypted file is missing required header"
    );
    ensure!(lines[1] == KDF_MARKER, "unsupported KDF configuration");

    let m_cost = parse_header_u32(&lines[2], "#!argon2_m_cost=")?;
    let t_cost = parse_header_u32(&lines[3], "#!argon2_t_cost=")?;
    let p_cost = parse_header_u32(&lines[4], "#!argon2_p_cost=")?;
    validate_argon2_header(m_cost, t_cost, p_cost)?;
    let salt = parse_salt(&lines[5])?;
    let nonce = parse_nonce(&lines[6])?;
    ensure!(
        lines[7].is_empty(),
        "encrypted file header must be followed by a blank line"
    );
    ensure!(
        lines.len() == 9,
        "encrypted payload must contain exactly one line"
    );
    ensure!(!lines[8].is_empty(), "encrypted payload is empty");

    Ok((
        Header {
            salt,
            m_cost,
            t_cost,
            p_cost,
            nonce,
        },
        lines[8].clone(),
    ))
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
    parse_fixed_header_bytes(line, "#!salt=", SALT_LEN, "salt")
}

fn parse_nonce(line: &str) -> Result<[u8; NONCE_LEN]> {
    parse_fixed_header_bytes(line, "#!nonce=", NONCE_LEN, "nonce")
}

fn parse_fixed_header_bytes<const N: usize>(
    line: &str,
    prefix: &str,
    expected_len: usize,
    field_name: &str,
) -> Result<[u8; N]> {
    let encoded = line
        .strip_prefix(prefix)
        .ok_or_else(|| anyhow!("missing header field {prefix}"))?;
    let decoded = STANDARD_NO_PAD
        .decode(encoded.as_bytes())
        .with_context(|| format!("invalid base64 {field_name}"))?;
    ensure!(
        decoded.len() == expected_len,
        "{field_name} has invalid length"
    );

    let mut bytes = [0u8; N];
    bytes.copy_from_slice(&decoded);
    Ok(bytes)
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

fn render_body(lines: &[BodyLine]) -> String {
    let mut rendered_lines = Vec::with_capacity(lines.len());
    for line in lines {
        match line {
            BodyLine::Blank(line) | BodyLine::Comment(line) => rendered_lines.push(line.clone()),
            BodyLine::Entry { key, value } => rendered_lines.push(format!("{key}={value}")),
        }
    }

    render_lines(&rendered_lines)
}

fn render_header(header: &Header) -> String {
    let salt = STANDARD_NO_PAD.encode(header.salt);
    let nonce = STANDARD_NO_PAD.encode(header.nonce);
    format!(
        "{FORMAT_MARKER}\n{KDF_MARKER}\n#!argon2_m_cost={}\n#!argon2_t_cost={}\n#!argon2_p_cost={}\n#!salt={salt}\n#!nonce={nonce}\n\n",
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
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        Self {
            salt,
            m_cost: ARGON2_M_COST,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
            nonce,
        }
    }
}

fn decrypt_payload(payload: &str, password: &str, header: &Header) -> Result<String> {
    let cipher = cipher_from_password(password, header)?;
    let payload = STANDARD_NO_PAD
        .decode(payload.as_bytes())
        .context("invalid base64 payload")?;
    let plaintext = cipher
        .decrypt(XNonce::from_slice(&header.nonce), payload.as_ref())
        .map_err(|_| anyhow!("decryption failed; password is incorrect or data is tampered"))?;
    let plaintext = String::from_utf8(plaintext).context("decrypted payload is not valid UTF-8")?;
    let lines = parse_body(&plaintext).context("decrypted payload is not a valid key file")?;
    Ok(render_body(&lines))
}

fn validate_password(password: &str) -> Result<()> {
    ensure!(!password.is_empty(), "password must not be empty");
    Ok(())
}

fn validate_encryption_password(password: &str) -> Result<()> {
    validate_password(password)?;
    ensure!(
        password.chars().count() >= MIN_PASSWORD_LEN,
        "password must be at least {MIN_PASSWORD_LEN} characters"
    );
    Ok(())
}

fn validate_argon2_header(m_cost: u32, t_cost: u32, p_cost: u32) -> Result<()> {
    ensure!(
        m_cost <= MAX_ARGON2_M_COST,
        "argon2 memory cost exceeds supported limit"
    );
    ensure!(
        t_cost <= MAX_ARGON2_T_COST,
        "argon2 time cost exceeds supported limit"
    );
    ensure!(
        (1..=MAX_ARGON2_P_COST).contains(&p_cost),
        "argon2 parallelism exceeds supported limit"
    );
    Ok(())
}

fn write_output_file(path: &Path, contents: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    file.write_all(contents)?;

    #[cfg(unix)]
    {
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(path, Permissions::from_mode(0o600))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{ARGON2_P_COST, ARGON2_T_COST, FORMAT_MARKER, decrypt_contents, encrypt_contents};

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
        let error = encrypt_contents(raw, "correct horse battery staple").unwrap_err();
        assert!(format!("{error:#}").contains("duplicate key KEY"));
    }

    #[test]
    fn rejects_invalid_keys() {
        let raw = "1KEY=value\n";
        let error = encrypt_contents(raw, "correct horse battery staple").unwrap_err();
        assert!(format!("{error:#}").contains("invalid key"));
    }

    #[test]
    fn wrong_password_fails() {
        let encrypted = encrypt_contents("KEY=value\n", "correct horse battery staple").unwrap();
        let error = decrypt_contents(&encrypted, "wrong-password").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("password is incorrect or data is tampered")
        );
    }

    #[test]
    fn tampering_is_detected() {
        let encrypted = encrypt_contents("KEY=value\n", "correct horse battery staple").unwrap();
        let mut lines = encrypted.lines().map(str::to_owned).collect::<Vec<_>>();
        let payload = lines.last_mut().expect("encrypted payload line");
        let last_index = payload.len() - 1;
        let replacement = if payload.as_bytes()[last_index] == b'A' {
            "B"
        } else {
            "A"
        };
        payload.replace_range(last_index.., replacement);
        let tampered = format!("{}\n", lines.join("\n"));
        let error = decrypt_contents(&tampered, "password").unwrap_err();
        assert!(!error.to_string().is_empty());
    }

    #[test]
    fn encrypted_output_hides_plaintext_metadata() {
        let raw = "# comment\nAPI_TOKEN=secret\n";
        let encrypted = encrypt_contents(raw, "correct horse battery staple").unwrap();
        assert!(!encrypted.contains("API_TOKEN"));
        assert!(!encrypted.contains("secret"));
        assert!(!encrypted.contains("# comment"));
    }

    #[test]
    fn rejects_short_passwords() {
        let error = encrypt_contents("KEY=value\n", "too-short").unwrap_err();
        assert!(error.to_string().contains("at least"));
    }

    #[test]
    fn rejects_excessive_kdf_parameters() {
        let encrypted = format!(
            "{FORMAT_MARKER}\n#!kdf=argon2id\n#!argon2_m_cost=999999999\n#!argon2_t_cost={ARGON2_T_COST}\n#!argon2_p_cost={ARGON2_P_COST}\n#!salt=AAAAAAAAAAAAAAAAAAAAAA\n#!nonce=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\nAAAA\n"
        );
        let error = decrypt_contents(&encrypted, "correct horse battery staple").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("memory cost exceeds supported limit")
        );
    }
}
