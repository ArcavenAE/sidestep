//! With the keyring switched off, say so where it changes what the user sees.

mod common;

#[test]
fn status_names_the_switch() {
    let out = common::sidestep()
        .args(["auth", "status"])
        .env_remove("SIDESTEP_API_TOKEN")
        .env("SIDESTEP_CONFIG", "/nonexistent/sidestep.toml")
        .output()
        .expect("run");
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(shown.contains("SIDESTEP_KEYRING=off"), "{shown}");
}
