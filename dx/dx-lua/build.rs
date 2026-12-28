//! Gives `dx-lua --version` the commit that it is built from (DX_LUA_COMMIT), with "+modified" if `dx/` isn't as that
//! commit has it, or "unknown" where git can't tell.

use std::path::PathBuf;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok().filter(|output| output.status.success())?;
    let text = String::from_utf8(output.stdout).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

fn main() {
    // On Windows with MSVC, LuaJIT is built with the static C runtime, and so must dx-lua be: the options of
    // dx/.cargo/config.toml apply only to a build run from dx/, and RUSTFLAGS replaces them.
    let target = std::env::var("TARGET").unwrap_or_default();
    let features = std::env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default();
    if target.ends_with("windows-msvc") && !features.split(',').any(|feature| feature == "crt-static") {
        panic!(
            "dx-lua is built with the static C runtime on Windows: build it from dx/ (where .cargo/config.toml sets it), \
             or add -C target-feature=+crt-static to RUSTFLAGS"
        );
    }
    // The repository must be the one with this crate: unpacked inside another one, git would give that one's commit.
    let tracked = Command::new("git").args(["ls-files", "--error-unmatch", "Cargo.toml"]).output();
    let commit = match tracked {
        Ok(output) if output.status.success() => git(&["rev-parse", "--short=12", "HEAD"]),
        _ => None,
    };
    let commit = match commit {
        // A file of dx/ changed, added or removed since the commit
        Some(commit) if git(&["status", "--porcelain", "--", ".."]).is_some() => format!("{commit}+modified"),
        Some(commit) => commit,
        None => "unknown".to_string(),
    };
    println!("cargo:rustc-env=DX_LUA_COMMIT={commit}");
    // Run again when what is built changes
    for path in
        ["build.rs", "src", "Cargo.toml", "../dx-core/src", "../dx-core/Cargo.toml", "../Cargo.toml", "../Cargo.lock"]
    {
        println!("cargo:rerun-if-changed={path}");
    }
    // And when HEAD moves: HEAD itself, and the file of the branch that it names
    if let Some(git_dir) = git(&["rev-parse", "--git-dir"]).map(PathBuf::from) {
        println!("cargo:rerun-if-changed={}", git_dir.join("HEAD").display());
        if let Ok(head) = std::fs::read_to_string(git_dir.join("HEAD")) {
            if let Some(reference) = head.trim().strip_prefix("ref: ") {
                println!("cargo:rerun-if-changed={}", git_dir.join(reference).display());
            }
        }
    }
}
