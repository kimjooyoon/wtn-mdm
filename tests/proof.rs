use std::{path::Path, process::Command};

/// tests/policy.smt2: eight violations are unsat, four witnesses are sat, three bound/witness pairs.
#[test]
fn policy_model() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let pinned = root.join(".tools/z3");
    let z3 = match std::env::var_os("Z3") {
        Some(path) => path.into(),
        None if pinned.exists() => pinned,
        None => "z3".into(),
    };
    let out = Command::new(&z3)
        .arg("-T:10")
        .arg(root.join("tests/policy.smt2"))
        .output()
        .unwrap_or_else(|e| panic!("z3 {}: {e}; set Z3 or cargo formal setup", z3.display()));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "z3: {} {text}", out.status);
    let answers: Vec<_> = text
        .lines()
        .filter(|s| matches!(*s, "sat" | "unsat" | "unknown" | "timeout"))
        .collect();
    let mut expected = [["unsat"; 8].as_slice(), &["sat"; 4]].concat();
    expected.extend(["unsat", "sat"].repeat(3));
    assert_eq!(answers, expected);
}
