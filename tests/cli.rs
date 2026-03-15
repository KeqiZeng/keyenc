use std::fs;

use assert_cmd::Command;
use predicates::prelude::PredicateBooleanExt;
use predicates::str::contains;
use tempfile::tempdir;

#[test]
fn help_mentions_encrypt_and_decrypt() {
    Command::cargo_bin("keyenc")
        .unwrap()
        .arg("--help")
        .assert()
        .success()
        .stdout(contains("encrypt"))
        .stdout(contains("decrypt"));
}

#[test]
fn decrypt_rejects_invalid_format_file() {
    let temp_dir = tempdir().unwrap();
    let encrypted_path = temp_dir.path().join("keys.enc");
    let output_path = temp_dir.path().join("keys.env");
    fs::write(&encrypted_path, "not-a-valid-file\n").unwrap();

    Command::cargo_bin("keyenc")
        .unwrap()
        .args([
            "decrypt",
            "--input",
            encrypted_path.to_str().unwrap(),
            "--output",
            output_path.to_str().unwrap(),
        ])
        .write_stdin("password\n")
        .assert()
        .failure()
        .stderr(
            contains("missing required header").or(contains("unsupported encrypted file format")),
        );
}
