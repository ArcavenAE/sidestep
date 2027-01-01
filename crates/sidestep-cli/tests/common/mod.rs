// Each test file compiles this module on its own and uses one of the two.
#![allow(dead_code)]

use assert_cmd::cargo::CommandCargoExt;

/// The only ways a test starts the program: with the keyring switched off, so a
/// test never reads the developer's own.
pub fn sidestep_std() -> std::process::Command {
    let mut c = std::process::Command::cargo_bin("sidestep").expect("sidestep binary");
    c.env("SIDESTEP_KEYRING", "off");
    c
}

pub fn sidestep() -> assert_cmd::Command {
    assert_cmd::Command::from_std(sidestep_std())
}
