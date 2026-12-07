//! "Open in Preview": writes the PDF the site sent to a private temporary
//! file and hands it to macOS Preview, which runs no PDF JavaScript. The
//! file lives as long as the [`PreviewFile`]; dropping it deletes the
//! directory.

use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

/// A PDF in a fresh directory (mode 0700) under the temporary folder, named
/// `<random>.pdf`. Removed, directory and all, when dropped.
pub struct PreviewFile {
    // Field order matters: the file goes before its directory.
    file: tempfile::NamedTempFile,
    _dir: tempfile::TempDir,
}

impl PreviewFile {
    pub fn path(&self) -> &Path {
        self.file.path()
    }

    /// Shows the file in Preview again (the button was pressed twice).
    pub fn show(&self) -> io::Result<()> {
        launch(self.path())
    }
}

/// Writes `bytes` and opens them in Preview.
pub fn open(bytes: &[u8]) -> io::Result<PreviewFile> {
    let dir = tempfile::Builder::new()
        .prefix("ovnp-preview-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let mut file = tempfile::Builder::new()
        .prefix("")
        .suffix(".pdf")
        .tempfile_in(dir.path())?;
    file.write_all(bytes)?;
    file.flush()?;
    let preview = PreviewFile { file, _dir: dir };
    preview.show()?;
    Ok(preview)
}

/// `open -a Preview <path>`: the path is one argument, never a shell string.
#[cfg(not(test))]
fn launch(path: &Path) -> io::Result<()> {
    let status = Command::new("open")
        .arg("-a")
        .arg("Preview")
        .arg(path)
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("open exited with {status}")))
    }
}

#[cfg(test)]
thread_local! {
    /// Tests never start Preview: the paths it would have been given.
    pub(crate) static LAUNCHED: std::cell::RefCell<Vec<std::path::PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn launch(path: &Path) -> io::Result<()> {
    // Keep the real command's shape type-checked without running it.
    let _ = Command::new("open").arg("-a").arg("Preview").arg(path);
    LAUNCHED.with(|l| l.borrow_mut().push(path.to_path_buf()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_file_removed_on_drop() {
        LAUNCHED.with(|l| l.borrow_mut().clear());
        let p = open(b"%PDF-1.7\n%made up").unwrap();
        let path = p.path().to_path_buf();
        let dir = path.parent().unwrap().to_path_buf();
        assert_eq!(path.extension().unwrap(), "pdf");
        assert_eq!(std::fs::read(&path).unwrap(), b"%PDF-1.7\n%made up");
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert_eq!(LAUNCHED.with(|l| l.borrow().clone()), vec![path.clone()]);
        p.show().unwrap();
        assert_eq!(LAUNCHED.with(|l| l.borrow().len()), 2);
        drop(p);
        assert!(!path.exists());
        assert!(!dir.exists());
    }

    #[test]
    fn file_names_are_random() {
        let a = open(b"a").unwrap();
        let b = open(b"b").unwrap();
        assert_ne!(a.path(), b.path());
        assert_ne!(a.path().parent(), b.path().parent());
    }
}
