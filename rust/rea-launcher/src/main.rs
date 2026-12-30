//! Portable bundle launcher: runs the bundled Node with the bundled script.
//! winget portable packages need a real .exe; `rea-plus.exe` and
//! `rea-plus-cli.exe` are two copies of this binary.
use std::env;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

fn script_for(stem: &str) -> &'static str {
    if stem.ends_with("-cli") {
        "dist/cli/index.js"
    } else {
        "dist/server.js"
    }
}

/// `canonicalize` returns `\\?\C:\...` on Windows, which Node cannot load.
fn plain(path: PathBuf) -> PathBuf {
    match path.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(rest) if !rest.starts_with("UNC\\") => PathBuf::from(rest),
        _ => path,
    }
}

fn main() {
    // winget may start us through a symlink, so resolve it before looking around.
    let exe = env::current_exe()
        .and_then(|p| p.canonicalize())
        .map(plain)
        .unwrap_or_else(|e| {
            eprintln!("rea-plus: cannot locate launcher: {e}");
            exit(1)
        });
    let dir = exe.parent().unwrap_or_else(|| Path::new("."));
    let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let node = dir.join(if cfg!(windows) { "node.exe" } else { "node" });
    match Command::new(node)
        .arg(dir.join(script_for(stem)))
        .args(env::args_os().skip(1))
        .status()
    {
        Ok(status) => exit(status.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("rea-plus: cannot start bundled node: {e}");
            exit(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_script_from_name() {
        assert_eq!(script_for("rea-plus"), "dist/server.js");
        assert_eq!(script_for("rea-plus-cli"), "dist/cli/index.js");
    }

    #[test]
    fn strips_verbatim_prefix_only_for_drive_paths() {
        assert_eq!(plain(PathBuf::from(r"\\?\C:\a")), PathBuf::from(r"C:\a"));
        assert_eq!(plain(PathBuf::from(r"\\?\UNC\h\s")), PathBuf::from(r"\\?\UNC\h\s"));
    }
}
