/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use anti_ad_core::{AdCore, PROFILE_FILTER_FILE, RuleStats, read_filter_file};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

const PREVIOUS: &str = "ad-filters.previous.txt";

struct Snapshot {
    text: String,
    stats: RuleStats,
    digest: [u8; 32],
}

impl Snapshot {
    fn read(path: &Path) -> io::Result<Self> {
        let text = read_filter_file(path)?;
        let rules = AdCore::from_filter_text(&text)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}")))?;
        Ok(Self {
            digest: Sha256::digest(text.as_bytes()).into(),
            stats: rules.rule_stats(),
            text,
        })
    }

    fn describe(&self) {
        println!(
            "sha256={} accepted={} unsupported={} unparsed={}",
            hex::encode(self.digest),
            self.stats.accepted,
            self.stats.unsupported,
            self.stats.unparsed
        );
    }
}

fn writer_lock(profile: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let lock = options.open(profile.join("ad-filters.lock"))?;
    if !lock.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    lock.lock()?;
    Ok(lock)
}

fn replace_snapshot(profile: &Path, name: &str, snapshot: &Snapshot) -> io::Result<()> {
    let mut staged = NamedTempFile::new_in(profile)?;
    staged.write_all(snapshot.text.as_bytes())?;
    staged.as_file().sync_all()?;
    staged.persist(profile.join(name))?;
    #[cfg(unix)]
    File::open(profile)?.sync_all()?;
    Ok(())
}

fn install(profile: &Path, source: &Path, expected: Option<[u8; 32]>) -> io::Result<()> {
    let _lock = writer_lock(profile)?;
    let next = Snapshot::read(source)?;
    if expected.is_some_and(|digest| digest != next.digest) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot SHA-256 does not match the expected digest",
        ));
    }
    match Snapshot::read(&profile.join(PROFILE_FILTER_FILE)) {
        Ok(current) if current.text == next.text => {
            next.describe();
            return Ok(());
        }
        Ok(current) => replace_snapshot(profile, PREVIOUS, &current)?,
        // An absent or invalid installation must never overwrite the verified backup.
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData
            ) => {}
        Err(error) => return Err(error),
    }
    replace_snapshot(profile, PROFILE_FILTER_FILE, &next)?;
    next.describe();
    Ok(())
}

fn run() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [cmd, profile, source] if cmd == "install" => {
            install(Path::new(profile), Path::new(source), None)
        }
        [cmd, profile, source, flag, digest] if cmd == "install" && flag == "--sha256" => {
            let mut expected = [0; 32];
            hex::decode_to_slice(digest.as_encoded_bytes(), &mut expected).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected 64 hexadecimal digits",
                )
            })?;
            install(Path::new(profile), Path::new(source), Some(expected))
        }
        [cmd, profile] if cmd == "rollback" => {
            let profile = Path::new(profile);
            let _lock = writer_lock(profile)?;
            let previous = Snapshot::read(&profile.join(PREVIOUS))?;
            replace_snapshot(profile, PROFILE_FILTER_FILE, &previous)?;
            previous.describe();
            Ok(())
        }
        [cmd, profile] if cmd == "status" => {
            let profile = Path::new(profile);
            if !std::fs::metadata(profile)?.is_dir() {
                return Err(io::ErrorKind::NotADirectory.into());
            }
            match Snapshot::read(&profile.join(PROFILE_FILTER_FILE)) {
                Ok(current) => current.describe(),
                Err(error) if error.kind() == io::ErrorKind::NotFound => println!("disabled"),
                Err(error) => return Err(error),
            }
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            concat!(
                "usage: ",
                env!("CARGO_BIN_NAME"),
                " install PROFILE SOURCE [--sha256 HEX] | rollback PROFILE | status PROFILE"
            ),
        )),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}: {error}", env!("CARGO_BIN_NAME"));
            ExitCode::FAILURE
        }
    }
}
