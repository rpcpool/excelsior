use std::{fs, path::Path};

use super::{FILES, INCLUDE_DIR};

/// Collects every `.proto` file below `dir`, relative to [`INCLUDE_DIR`].
fn proto_files(dir: &Path, found: &mut Vec<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            proto_files(&path, found);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "proto")
        {
            let relative = path.strip_prefix(INCLUDE_DIR).unwrap();
            found.push(relative.to_str().unwrap().to_owned());
        }
    }
}

/// Each of `FILES` is a file below the include root.
#[test]
fn every_listed_file_is_below_the_include_root() {
    for file in FILES {
        assert!(
            Path::new(INCLUDE_DIR).join(file).is_file(),
            "{file} is not below {INCLUDE_DIR}"
        );
    }
}

/// `FILES` lists every `.proto` file below the include root, so none is left uncompiled.
#[test]
fn every_proto_file_is_listed() {
    let mut found = Vec::new();
    proto_files(Path::new(INCLUDE_DIR), &mut found);
    found.sort_unstable();
    let mut listed = FILES.map(str::to_owned).to_vec();
    listed.sort_unstable();
    assert_eq!(found, listed);
}

/// The specification sits beside the schema.
#[test]
fn the_specification_is_beside_the_schema() {
    assert!(
        Path::new(INCLUDE_DIR)
            .join("excelsior/v1/PROTOCOL.md")
            .is_file()
    );
}
