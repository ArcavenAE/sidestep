//! A test that starts the program any other way than `common::sidestep()` would
//! read the developer's own keyring.

#[test]
fn every_test_starts_the_program_through_the_shared_helper() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut offenders = Vec::new();
    for entry in std::fs::read_dir(dir).expect("tests dir") {
        let path = entry.expect("entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !name.ends_with(".rs") || name == "test_helper_guard.rs" {
            continue;
        }
        let body = std::fs::read_to_string(&path).expect("read");
        if body.contains("cargo_bin") || body.contains("CARGO_BIN_EXE") {
            offenders.push(name.to_string());
        }
    }
    offenders.sort();
    assert!(
        offenders.is_empty(),
        "start the program with common::sidestep() in: {offenders:?}"
    );
}
