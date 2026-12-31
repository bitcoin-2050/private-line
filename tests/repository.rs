// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What the repository promises beyond its code: every source file names its author and its
//! license, and the fuzz targets, a Cargo workspace of their own, follow the same rules as
//! the crate.

use std::fs;
use std::path::{Path, PathBuf};

use bitcoin2050_private_line::{
    BYTES_OF_AN_EXCHANGE, MOST_BYTES, MOST_CALLS, MOST_STRANGERS, MOST_WORD_BYTES,
};

/// The first two lines of every source file.
const SOURCE_HEADER: &str = "\
// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0
";

/// Where the sources are; what a build writes is elsewhere.
const SOURCE_DIRECTORIES: [&str; 6] = [
    "src",
    "tests",
    "examples",
    "fuzz/fuzz_targets",
    "fuzz/support",
    "comparison/src",
];

fn crate_path(relative_path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative_path)
}

fn crate_file(relative_path: &str) -> String {
    fs::read_to_string(crate_path(relative_path)).unwrap()
}

/// Every `.rs` file under `directory`, however deep; none when it does not exist.
fn rust_files_under(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if !directory.exists() {
        return files;
    }
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(rust_files_under(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    files
}

/// The lines of one `[section]` of a TOML file, comments and blank lines left out.
fn toml_section_lines(toml_text: &str, section_header: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut is_inside_section = false;
    for line in toml_text.lines() {
        let trimmed = line.trim();
        let is_section_header = trimmed.starts_with('[') && trimmed.ends_with(']');
        if is_section_header {
            is_inside_section = trimmed == section_header;
            continue;
        }
        let is_meaningful = !trimmed.is_empty() && !trimmed.starts_with('#');
        if is_inside_section && is_meaningful {
            lines.push(trimmed.to_owned());
        }
    }
    lines
}

/// A library that asks for one exact version of another stops whoever needs a later one. `ml-kem` alone is held: it
/// is young, and each version is read before it is taken. The tests, the fuzz targets and the comparison take the
/// same one.
#[test]
fn derived_ml_kem_alone_is_held_at_one_version() {
    let mut held = Vec::new();
    for manifest in ["Cargo.toml", "fuzz/Cargo.toml", "comparison/Cargo.toml"] {
        for dependency in toml_section_lines(&crate_file(manifest), "[dependencies]") {
            if dependency.contains("\"=") {
                held.push(dependency);
            }
        }
    }
    held.dedup();
    assert_eq!(held.len(), 1, "{held:?}");
    assert!(
        held[0].starts_with("ml-kem = { version = \"=0.3.8\""),
        "{held:?}"
    );
}

/// On Windows, a read that the timeout of its socket ends may take what comes at that moment, and lose it: a call ends there. So
/// `bitcoin2050-timed-stream` alone waits for a socket. Only tests, on their own end of a line, may do otherwise.
#[test]
fn derived_no_line_waits_with_the_timeout_of_its_socket() {
    let is_a_test = |path: &Path| path.to_string_lossy().ends_with("_tests.rs");
    let sources = rust_files_under(&crate_path("src"));
    let of_the_crate: Vec<_> = sources.iter().filter(|path| !is_a_test(path)).collect();
    assert!(of_the_crate.len() > 20, "{of_the_crate:?}");
    for path in of_the_crate {
        let source = fs::read_to_string(path).unwrap();
        assert!(!source.contains("set_read_timeout("), "{}", path.display());
    }
    assert!(crate_file("src/timed_stream.rs").contains(".read_unless_left("));
}

/// The numbers of the README are those of the code.
#[test]
fn derived_the_readme_says_the_true_numbers() {
    let readme = crate_file("README.md");
    for said in [
        "18,853 bytes".to_owned(),
        format!("{MOST_CALLS} calls"),
        format!("{MOST_CALLS} people"),
        format!("{MOST_STRANGERS} strangers"),
        format!("{MOST_WORD_BYTES} bytes"),
    ] {
        assert!(readme.contains(&said), "{said}");
    }
    assert_eq!((BYTES_OF_AN_EXCHANGE, MOST_BYTES), (18_853, 1 << 20));
    assert!(readme.contains("one mebibyte"));
}

#[test]
fn derived_every_source_file_names_its_author_and_its_license() {
    let mut file_count = 0;
    for directory in SOURCE_DIRECTORIES {
        for path in rust_files_under(&crate_path(directory)) {
            let source = fs::read_to_string(&path).unwrap();
            assert!(source.starts_with(SOURCE_HEADER), "{}", path.display());
            file_count += 1;
        }
    }
    assert_ne!(file_count, 0);
}

#[test]
fn derived_the_other_workspaces_are_under_the_lints_of_the_crate() {
    let crate_manifest = crate_file("Cargo.toml");
    for manifest in ["fuzz/Cargo.toml", "comparison/Cargo.toml"] {
        for section_header in ["[lints.rust]", "[lints.clippy]"] {
            let crate_lints = toml_section_lines(&crate_manifest, section_header);
            assert_ne!(crate_lints.len(), 0, "{section_header}");
            let theirs = toml_section_lines(&crate_file(manifest), section_header);
            assert_eq!(theirs, crate_lints, "{manifest}: {section_header}");
        }
    }
}

/// `cargo deny check` runs in each workspace, with the policy beside its manifest.
#[test]
fn derived_the_other_workspaces_have_the_dependency_policy_of_the_crate() {
    for policy in ["fuzz/deny.toml", "comparison/deny.toml"] {
        compare_policies(&crate_file("deny.toml"), &crate_file(policy));
    }
}

fn compare_policies(crate_policy: &str, other_policy: &str) {
    for section_header in ["[graph]", "[advisories]", "[sources]"] {
        let crate_rules = toml_section_lines(crate_policy, section_header);
        assert_ne!(crate_rules.len(), 0, "{section_header}");
        assert_eq!(
            toml_section_lines(other_policy, section_header),
            crate_rules,
            "{section_header}"
        );
    }
    // What one of the two meets twice is allowed there only: the rules are compared.
    let denials = |policy: &str| {
        let mut lines = toml_section_lines(policy, "[bans]");
        lines.retain(|line| line.ends_with("\"deny\""));
        lines
    };
    assert_ne!(denials(crate_policy).len(), 0);
    assert_eq!(denials(other_policy), denials(crate_policy));
}

/// A target its manifest does not declare is never built, and nothing says so.
#[test]
fn derived_every_fuzz_target_is_declared() {
    let manifest = crate_file("fuzz/Cargo.toml");
    for target in rust_files_under(&crate_path("fuzz/fuzz_targets")) {
        let file_name = target.file_name().unwrap().to_str().unwrap();
        let declaration = format!("path = \"fuzz_targets/{file_name}\"");
        assert!(manifest.contains(&declaration), "{file_name}");
    }
}
