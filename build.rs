use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    emit_rerun_directives();

    let build_time = env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0)
        });
    println!("cargo:rustc-env=MERINO_BUILD_TIME={build_time}");

    let commit = env::var("MERINO_BUILD_COMMIT")
        .or_else(|_| env::var("GIT_COMMIT"))
        .ok()
        .and_then(|value| short_commit(&value))
        .or_else(git_commit)
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=MERINO_COMMIT={commit}");
}

fn emit_rerun_directives() {
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo:rerun-if-env-changed=MERINO_BUILD_COMMIT");
    println!("cargo:rerun-if-env-changed=GIT_COMMIT");

    for path in [
        "build.rs",
        "src",
        "Cargo.toml",
        "Cargo.lock",
        ".git/HEAD",
        ".git/packed-refs",
        ".git/logs/HEAD",
    ] {
        if Path::new(path).exists() {
            println!("cargo:rerun-if-changed={path}");
        }
    }

    if let Ok(head) = fs::read_to_string(".git/HEAD")
        && let Some(reference) = head.trim().strip_prefix("ref: ")
    {
        let path = format!(".git/{reference}");
        if Path::new(&path).exists() {
            println!("cargo:rerun-if-changed={path}");
        }
    }
}

fn short_commit(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(value.chars().take(7).collect())
    } else {
        Some(value.to_string())
    }
}

fn git_commit() -> Option<String> {
    let output = Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let commit = String::from_utf8(output.stdout).ok()?;
    short_commit(&commit)
}
