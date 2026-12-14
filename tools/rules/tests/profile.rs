/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use anti_ad_core::{MAX_LIST_BYTES, PROFILE_FILTER_FILE};
use sha2::{Digest, Sha256};

fn command(operation: &str, profile: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ad-filter-rules"));
    cmd.arg(operation).arg(profile);
    cmd
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn pinned_local_install_checks_exact_bytes_before_updating_either_copy() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path();
    let source = profile.join("rules.txt");
    let first = b"||first.example^\n";
    let second = b"\xef\xbb\xbf||second.example^\r\n";
    fs::write(&source, first).unwrap();
    success(command("install", profile).arg(&source).output().unwrap());
    let install = |digest: &str| {
        command("install", profile)
            .arg(&source)
            .args(["--sha256", digest])
            .output()
            .unwrap()
    };
    fs::write(&source, second).unwrap();
    let digest = hex::encode_upper(Sha256::digest(second));
    let accepted = success(install(&digest));
    assert!(accepted.contains(&digest.to_ascii_lowercase()));
    for input in [second.as_slice(), b"||third.example^\n"] {
        fs::write(&source, input).unwrap();
        for invalid in ["", "00", &"x".repeat(64), &"0".repeat(64)] {
            assert!(!install(invalid).status.success());
            assert_eq!(fs::read(profile.join(PROFILE_FILTER_FILE)).unwrap(), second);
            assert_eq!(
                fs::read(profile.join("ad-filters.previous.txt")).unwrap(),
                first
            );
        }
    }
    assert!(!install(&digest).status.success());
    assert_eq!(
        success(command("status", profile).output().unwrap()),
        accepted
    );
    success(command("rollback", profile).output().unwrap());
    assert_eq!(fs::read(profile.join(PROFILE_FILTER_FILE)).unwrap(), first);
}

#[test]
fn invalid_update_and_repeat_install_preserve_both_versions() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path();
    let active = profile.join(PROFILE_FILTER_FILE);
    let source = profile.join("input.txt");
    let install = || command("install", profile).arg(&source).output().unwrap();
    let status = || command("status", profile).output().unwrap();
    assert_eq!(success(status()), "disabled\n");
    assert!(
        !command("rollback", profile)
            .output()
            .unwrap()
            .status
            .success()
    );
    fs::write(&source, "||one.example^$image").unwrap();
    let first = success(install());
    assert!(first.starts_with("sha256=") && first.contains(" accepted=1 "));
    fs::write(&source, "||two.example^$script").unwrap();
    let second = success(install());
    assert_ne!(first, second);
    assert_eq!(success(install()), second);
    fs::write(&source, "!#include invalid").unwrap();
    assert!(!install().status.success());
    assert_eq!(success(status()), second);
    assert_eq!(
        success(command("rollback", profile).output().unwrap()),
        first
    );
    assert_eq!(fs::read_to_string(active).unwrap(), "||one.example^$image");
    assert_eq!(
        success(command("rollback", profile).output().unwrap()),
        first
    );
}

#[test]
fn invalid_or_oversized_files_are_never_published_as_a_backup() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path();
    let source = profile.join("input");
    let active = profile.join(PROFILE_FILTER_FILE);
    let install = || command("install", profile).arg(&source).output().unwrap();
    let rollback = || command("rollback", profile).output().unwrap();
    for rule in ["||one.example^", "||two.example^"] {
        fs::write(&source, rule).unwrap();
        success(install());
    }
    fs::write(&active, [0xff]).unwrap();
    assert!(
        !command("status", profile)
            .output()
            .unwrap()
            .status
            .success()
    );
    fs::write(&source, "||three.example^").unwrap();
    success(install());
    fs::File::create(&source)
        .unwrap()
        .set_len(MAX_LIST_BYTES as u64 + 1)
        .unwrap();
    assert!(!install().status.success());
    assert_eq!(fs::read_to_string(&active).unwrap(), "||three.example^");
    success(rollback());
    assert_eq!(fs::read_to_string(&active).unwrap(), "||one.example^");
    fs::write(profile.join("ad-filters.previous.txt"), "!#include bad").unwrap();
    assert!(!rollback().status.success());
    assert_eq!(fs::read_to_string(&active).unwrap(), "||one.example^");
}

#[test]
fn concurrent_installers_leave_two_complete_distinct_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path();
    let inputs = ["||first.example^", "||second.example^"];
    let children: Vec<_> = inputs
        .iter()
        .enumerate()
        .map(|(i, text)| {
            let input = profile.join(i.to_string());
            fs::write(&input, text).unwrap();
            command("install", profile)
                .arg(input)
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    for mut child in children {
        assert!(child.wait().unwrap().success());
    }
    let active = fs::read_to_string(profile.join(PROFILE_FILTER_FILE)).unwrap();
    let previous = fs::read_to_string(profile.join("ad-filters.previous.txt")).unwrap();
    assert_ne!(active, previous);
    assert!(inputs.contains(&active.as_str()) && inputs.contains(&previous.as_str()));
}

#[test]
fn backup_write_failure_preserves_the_active_file() {
    let dir = tempfile::tempdir().unwrap();
    let profile = dir.path();
    let path = profile.join(PROFILE_FILTER_FILE);
    fs::write(&path, "||first.example^").unwrap();
    fs::create_dir(profile.join("ad-filters.previous.txt")).unwrap();
    let source = profile.join("new.txt");
    fs::write(&source, "||second.example^").unwrap();
    assert!(
        !command("install", profile)
            .arg(source)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(path).unwrap(), "||first.example^");
}

#[test]
fn exception_updates_and_rollbacks_stay_within_their_profile() {
    let tmp = tempfile::tempdir().unwrap();
    let first = tmp.path().join("first");
    let second = tmp.path().join("second");
    fs::create_dir(&first).unwrap();
    fs::create_dir(&second).unwrap();
    let source = tmp.path().join("rules.txt");
    let blocking = "||ads.example^\n";
    let exception = "@@||ads.example^$script,domain=shop.example\n";
    let neighbor = "||separate.example^\n";
    for (profile, text) in [(&second, neighbor), (&first, blocking), (&first, exception)] {
        fs::write(&source, text).unwrap();
        success(command("install", profile).arg(&source).output().unwrap());
    }
    let neighbor_status = success(command("status", &second).output().unwrap());
    assert_eq!(
        fs::read_to_string(first.join(PROFILE_FILTER_FILE)).unwrap(),
        exception
    );
    success(command("rollback", &first).output().unwrap());
    assert_eq!(
        fs::read_to_string(first.join(PROFILE_FILTER_FILE)).unwrap(),
        blocking
    );
    assert_eq!(
        fs::read_to_string(second.join(PROFILE_FILTER_FILE)).unwrap(),
        neighbor
    );
    assert_eq!(
        success(command("status", &second).output().unwrap()),
        neighbor_status
    );
}
