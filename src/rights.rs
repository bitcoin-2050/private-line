// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Whether other people of this computer can read a file.
//!
//! The mode of a file says it all on Linux. macOS and Windows keep a list of rights beside it, that a new file takes from
//! its folder, and the standard library does not show it. A tool that comes with each of these systems does: it is
//! asked when a secret file is made and before a key signs, so once or twice a day.

use std::fs::Metadata;
use std::io;
use std::path::Path;

/// Whether the mode of a file lets others read it. Windows has none.
#[cfg(unix)]
pub(crate) fn mode_lets_others_in(metadata: &Metadata) -> bool {
    const RIGHTS_OF_OTHERS: u32 = 0o077;
    std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & RIGHTS_OF_OTHERS != 0
}

#[cfg(not(unix))]
pub(crate) fn mode_lets_others_in(_metadata: &Metadata) -> bool {
    false
}

/// The same, with the list of rights that the system keeps beside.
pub(crate) fn others_can_read(path: &Path) -> io::Result<bool> {
    Ok(mode_lets_others_in(&std::fs::metadata(path)?) || list_lets_others_in(path)?)
}

/// POSIX lists of rights show in the mode: the rights of the group are the most that anybody in the list has.
#[cfg(not(any(target_os = "macos", windows)))]
#[expect(clippy::unnecessary_wraps, reason = "the other systems have to ask")]
fn list_lets_others_in(_path: &Path) -> io::Result<bool> {
    Ok(false)
}

#[cfg(target_os = "macos")]
fn list_lets_others_in(path: &Path) -> io::Result<bool> {
    let shown = run(std::process::Command::new("/bin/ls")
        .args(["-lde", "--"])
        .arg(path))?;
    Ok(ls_shows_a_right(&String::from_utf8_lossy(&shown)))
}

/// The tool writes the list in a file, in the language of the system for rights (SDDL), where people and groups are the
/// same in every language.
#[cfg(windows)]
fn list_lets_others_in(path: &Path) -> io::Result<bool> {
    let windows = std::env::var_os("SystemRoot").ok_or(io::ErrorKind::NotFound)?;
    let tool = Path::new(&windows).join("System32").join("icacls.exe");
    let digits = crate::secrets::random_digits()?;
    let list = std::env::temp_dir().join(format!("private-line-rights-{digits}"));
    let ran = run(std::process::Command::new(tool)
        .arg(path)
        .arg("/save")
        .arg(&list));
    let saved = std::fs::read(&list);
    std::fs::remove_file(&list).ok(); // it holds no secret
    ran?;
    // In UTF-16: the letters of this language are those of ASCII, with a zero after each.
    let letters = saved?.into_iter().filter(|byte| *byte != 0);
    Ok(sddl_lets_others_in(
        &letters.map(char::from).collect::<String>(),
    ))
}

/// What the tool prints, when it says that all went well.
#[cfg(any(target_os = "macos", windows))]
fn run(command: &mut std::process::Command) -> io::Result<Vec<u8>> {
    let output = command.stdin(std::process::Stdio::null()).output()?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    }
}

/// Under the line of the file, ` 0: group:everyone inherited allow read` for each entry of its list.
#[cfg(any(target_os = "macos", test))]
fn ls_shows_a_right(shown: &str) -> bool {
    shown.lines().skip(1).any(|line| line.contains(" allow "))
}

/// Whether a list of rights opens the file to somebody else than one person, the system and its administrators, who
/// read every file anyway. `D:AI(A;ID;FA;;;SY)(A;ID;0x1200a9;;;BU)` opens it to all the users of the computer. A list
/// that is not there opens it to everybody.
#[cfg(any(windows, test))]
fn sddl_lets_others_in(sddl: &str) -> bool {
    const THE_SYSTEM_AND_THE_OWNER: [&str; 4] = ["SY", "BA", "OW", "CO"];
    const A_PERSON: &str = "S-1-5-21-";
    const THE_ADMINISTRATOR: &str = "LA";
    let mut persons = std::collections::HashSet::new();
    let mut entry_count = 0;
    for entry in sddl.split('(').skip(1) {
        let fields: Vec<&str> = entry
            .split(')')
            .next()
            .unwrap_or_default()
            .split(';')
            .collect();
        let (Some(kind), Some(who)) = (fields.first(), fields.get(5)) else {
            return true; // a language that we do not know
        };
        entry_count += 1;
        let takes_a_right_away = kind.ends_with('D');
        if takes_a_right_away || THE_SYSTEM_AND_THE_OWNER.contains(who) {
            continue;
        }
        if !who.starts_with(A_PERSON) && *who != THE_ADMINISTRATOR {
            return true;
        }
        persons.insert(*who);
    }
    entry_count == 0 || persons.len() > 1
}

#[cfg(test)]
mod tests {
    use super::{ls_shows_a_right, sddl_lets_others_in};

    #[test]
    fn passing_a_file_of_one_person_is_theirs_alone() {
        for theirs in [
            "ana.secret\r\nD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;S-1-5-21-1-2-3-1001)\r\n",
            "ana.secret\r\nD:PAI(A;;FA;;;OW)\r\n",
            "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;LA)",
            "D:(D;;FR;;;WD)(A;;FA;;;S-1-5-21-1-2-3-1001)",
        ] {
            assert!(!sddl_lets_others_in(theirs), "{theirs}");
        }
        assert!(!ls_shows_a_right(
            "-rw-------  1 ana  staff  164 Jan  1 00:00 ana.secret\n"
        ));
        assert!(!ls_shows_a_right(
            "-rw-------@ 1 ana  staff  164 Jan  1 00:00 they allow that.secret\n"
        ));
    }

    /// Users, everybody, whoever has a session, another person, no list at all, and what makes no sense.
    #[test]
    fn breaking_a_right_of_somebody_else_is_seen() {
        for of_others in [
            "D:AI(A;ID;FA;;;SY)(A;ID;0x1200a9;;;BU)",
            "D:(A;;FR;;;WD)",
            "D:AI(A;ID;FA;;;BA)(A;ID;0x1301bf;;;AU)",
            "D:(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FR;;;S-1-5-21-1-2-3-1002)",
            "D:(XA;;FR;;;S-1-5-32-545;(WIN://NOALLAPPPKG))",
            "D:NO_ACCESS_CONTROL",
            "",
            "D:(A;;FA)",
        ] {
            assert!(sddl_lets_others_in(of_others), "{of_others}");
        }
        assert!(ls_shows_a_right(
            "-rw-------+ 1 ana  staff  164 Jan  1 00:00 ana.secret\n 0: group:everyone inherited allow read\n"
        ));
    }
}
