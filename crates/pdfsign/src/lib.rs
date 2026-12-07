//! Reading PDFs, refusing what OVNP cannot sign safely, and PAdES incremental updates.

pub mod appearance;
mod decode;
pub mod font;
pub mod geometry;
mod inspect;
mod objects;
mod sign;
mod update;
pub mod xref;

#[cfg(any(test, feature = "testpdf"))]
pub mod testpdf;

pub use appearance::BoxText;
pub use geometry::{Placement, ViewedBox};
pub use inspect::{Inspected, inspect};
pub use sign::{PdfWarning, Prepared, SignOptions, prepare};

/// Cap on any one decompressed object or xref stream while loading.
pub(crate) const MAX_DECOMPRESSED: usize = 64 * 1024 * 1024;

/// How the file's last cross-reference section is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XrefKind {
    Table,
    Stream,
    /// A table whose trailer has `/XRefStm`.
    Hybrid,
}

/// Why a PDF was refused. All but `BadBox`, `UnsupportedChar` and `Internal`
/// are `bad_document` to the caller.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PdfError {
    #[error("not a PDF 1.x or 2.x file")]
    NotPdf,
    #[error("the PDF cannot be parsed")]
    Unreadable,
    #[error("the cross-reference chain is broken")]
    BrokenXref,
    #[error("the PDF is encrypted")]
    Encrypted,
    #[error("the PDF has an XFA form")]
    Xfa,
    #[error("the PDF is certified (DocMDP /P {0}) and allows no new signature")]
    Certified(u8),
    #[error("the PDF has too many pages or objects")]
    TooBig,
    #[error("the signer text has a character the font lacks: {0:?}")]
    UnsupportedChar(char),
    #[error("bad page box: {0}")]
    BadBox(&'static str),
    #[error("internal error: {0}")]
    Internal(String),
}
