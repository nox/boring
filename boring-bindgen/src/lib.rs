pub mod artifacts;
pub mod inventory;

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("boring-bindgen is in the workspace")
        .to_owned()
}

pub(crate) fn check_requested() -> bool {
    std::env::args().skip(1).any(|arg| arg == "--check")
}

pub(crate) fn write_or_check(path: &Path, contents: &str, check: bool) -> Result<()> {
    let root = workspace_root();
    let relative = path.strip_prefix(&root).unwrap_or(path);
    if check {
        if fs::read_to_string(path).ok().as_deref() != Some(contents) {
            bail!("{} is stale", relative.display());
        }
    } else {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("could not create {}", parent.display()))?;
        }
        fs::write(path, contents).with_context(|| format!("could not write {}", path.display()))?;
        println!("wrote {}", relative.display());
    }
    Ok(())
}
