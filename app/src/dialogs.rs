//! File dialogs that never block the UI pass. The dialog is created on the
//! UI thread (macOS wants its panels made there), awaited on a helper thread,
//! and its result comes back through a channel with a repaint.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::task::{Context, Poll, Wake};

/// What a finished dialog produced.
#[derive(Debug)]
pub enum DialogResult {
    /// A save dialog wrote its file (or failed to).
    Saved {
        what: SaveKind,
        result: Result<(), String>,
    },
    /// The user picked a PKCS#11 library.
    Library(PathBuf),
    /// The user closed the dialog without choosing.
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveKind {
    Certificate,
    Csv,
}

pub struct Dialogs {
    tx: Sender<DialogResult>,
    rx: Receiver<DialogResult>,
    ctx: egui::Context,
    /// A dialog is open; a second one is not started meanwhile.
    open: bool,
}

/// Runs a future to completion on the current thread.
fn block_on<F: Future>(fut: F) -> F::Output {
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Arc::new(Unpark(std::thread::current())).into();
    let mut cx = Context::from_waker(&waker);
    let mut fut = std::pin::pin!(fut);
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::park();
    }
}

impl Dialogs {
    pub fn new(ctx: egui::Context) -> Self {
        let (tx, rx) = channel();
        Dialogs {
            tx,
            rx,
            ctx,
            open: false,
        }
    }

    /// For tests: delivers a result as if a dialog had produced it.
    #[cfg(test)]
    pub fn sender(&self) -> Sender<DialogResult> {
        self.tx.clone()
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    /// Results that arrived since the last call.
    pub fn take_results(&mut self) -> Vec<DialogResult> {
        let results: Vec<_> = self.rx.try_iter().collect();
        if !results.is_empty() {
            self.open = false;
        }
        results
    }

    fn run<F>(&mut self, fut: F, finish: impl FnOnce(F::Output) -> DialogResult + Send + 'static)
    where
        F: Future + Send + 'static,
    {
        self.open = true;
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("ovnp-file-dialog".into())
            .spawn(move || {
                let _ = tx.send(finish(block_on(fut)));
                ctx.request_repaint();
            });
        if let Err(e) = spawned {
            eprintln!("ovnp: cannot start the file dialog thread: {e}");
            self.open = false;
        }
    }

    /// Asks where to save `bytes`, then writes them there.
    pub fn save(
        &mut self,
        what: SaveKind,
        file_name: String,
        filter: (String, &[&str]),
        bytes: Vec<u8>,
    ) {
        if self.open {
            return;
        }
        let fut = rfd::AsyncFileDialog::new()
            .set_file_name(file_name)
            .add_filter(filter.0, filter.1)
            .save_file();
        self.run(fut, move |handle| match handle {
            Some(h) => DialogResult::Saved {
                what,
                result: std::fs::write(h.path(), &bytes).map_err(|e| e.to_string()),
            },
            None => DialogResult::Cancelled,
        });
    }

    /// Asks for a PKCS#11 library file.
    pub fn pick_library(&mut self, filter_name: String) {
        if self.open {
            return;
        }
        let fut = rfd::AsyncFileDialog::new()
            .add_filter(filter_name, &["so", "dylib", "dll"])
            .pick_file();
        self.run(fut, |handle| match handle {
            Some(h) => DialogResult::Library(h.path().to_path_buf()),
            None => DialogResult::Cancelled,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_on_waits_for_a_future_woken_from_another_thread() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            tx.send(7).unwrap();
        });
        assert_eq!(block_on(rx), Ok(7));
    }
}
