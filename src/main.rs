fn main() {
    if let Err(error) = keyencryptor::run() {
        eprintln!("Error: {error:#}");
        std::process::exit(1);
    }
}
