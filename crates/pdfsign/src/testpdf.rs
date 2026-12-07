//! Generated PDF fixtures. Nothing here is a real document.
//!
//! Layout: object 1 is the catalog, 2 the page tree, 3.. the pages, then the
//! extra objects of a fixture, then (for Stream and Hybrid) the xref stream.

use std::fmt::Write as _;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layout {
    Table,
    Stream,
    Hybrid,
}

/// What a fixture adds to the plain document.
#[derive(Default)]
pub(crate) struct Opts {
    pub pages: u32,
    pub catalog_extra: String,
    pub page_extra: String,
    pub trailer_extra: String,
    /// Bodies of extra objects, numbered after the pages.
    pub extra_objects: Vec<Vec<u8>>,
}

impl Opts {
    pub fn pages(pages: u32) -> Self {
        Opts {
            pages,
            ..Default::default()
        }
    }

    /// Object number the first extra object will get.
    pub fn first_extra(&self) -> u32 {
        3 + self.pages
    }
}

pub(crate) fn build(o: &Opts, layout: Layout) -> Vec<u8> {
    let mut objs: Vec<Vec<u8>> = Vec::new();
    objs.push(format!("<< /Type /Catalog /Pages 2 0 R{} >>", o.catalog_extra).into_bytes());
    let kids: String = (0..o.pages).fold(String::new(), |mut s, i| {
        let _ = write!(s, "{} 0 R ", 3 + i);
        s
    });
    objs.push(format!("<< /Type /Pages /Kids [{kids}] /Count {} >>", o.pages).into_bytes());
    for _ in 0..o.pages {
        objs.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842]{} >>",
                o.page_extra
            )
            .into_bytes(),
        );
    }
    objs.extend(o.extra_objects.iter().cloned());
    finish(
        b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec(),
        objs,
        &o.trailer_extra,
        layout,
    )
}

/// Appends the objects and the xref section to `out`.
pub(crate) fn finish(
    mut out: Vec<u8>,
    objs: Vec<Vec<u8>>,
    trailer_extra: &str,
    layout: Layout,
) -> Vec<u8> {
    let mut offsets = Vec::new();
    for (i, body) in objs.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let n = objs.len() as u32;
    let stm_num = n + 1;
    let stm_off = out.len();
    if layout != Layout::Table {
        // Entries 0..=n+1 for a pure stream; just the stream itself for a hybrid.
        let (first, entries): (u32, Vec<(u8, usize, u16)>) = if layout == Layout::Stream {
            let mut e = vec![(0u8, 0usize, 65535u16)];
            e.extend(offsets.iter().map(|o| (1u8, *o, 0u16)));
            e.push((1, stm_off, 0));
            (0, e)
        } else {
            (stm_num, vec![(1, stm_off, 0)])
        };
        let mut data = Vec::new();
        for (t, o, g) in &entries {
            data.push(*t);
            data.extend_from_slice(&(*o as u32).to_be_bytes());
            data.extend_from_slice(&g.to_be_bytes());
        }
        let index = if layout == Layout::Hybrid {
            format!(" /Index [{first} 1]")
        } else {
            String::new()
        };
        let head = format!(
            "{stm_num} 0 obj\n<< /Type /XRef /Size {} /W [1 4 2]{index} /Root 1 0 R{} /Length {} >>\nstream\n",
            stm_num + 1,
            if layout == Layout::Stream {
                trailer_extra
            } else {
                ""
            },
            data.len()
        );
        if layout == Layout::Stream {
            out.extend_from_slice(head.as_bytes());
            out.extend_from_slice(&data);
            out.extend_from_slice(b"\nendstream\nendobj\n");
            out.extend_from_slice(format!("startxref\n{stm_off}\n%%EOF\n").as_bytes());
            return out;
        }
        // Hybrid: the stream object comes first, then the table that points to it.
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(&data);
        out.extend_from_slice(b"\nendstream\nendobj\n");
    }
    let xref_off = out.len();
    let total = if layout == Layout::Hybrid {
        n + 2
    } else {
        n + 1
    };
    let mut t = format!("xref\n0 {total}\n0000000000 65535 f \n");
    for o in &offsets {
        let _ = writeln!(t, "{o:010} 00000 n ");
    }
    if layout == Layout::Hybrid {
        let _ = writeln!(t, "{stm_off:010} 00000 n ");
    }
    let xrefstm = if layout == Layout::Hybrid {
        format!(" /XRefStm {stm_off}")
    } else {
        String::new()
    };
    let _ = write!(
        t,
        "trailer\n<< /Size {total} /Root 1 0 R{xrefstm}{trailer_extra} >>\nstartxref\n{xref_off}\n%%EOF\n"
    );
    out.extend_from_slice(t.as_bytes());
    out
}

fn utf16be_hex(s: &str) -> String {
    let mut h = String::from("FEFF");
    for u in s.encode_utf16() {
        let _ = write!(h, "{u:04X}");
    }
    h
}

/// A plain document with `pages` blank A4 pages and a classic xref table.
pub fn simple(pages: u32) -> Vec<u8> {
    build(&Opts::pages(pages), Layout::Table)
}

pub fn with_xref_stream() -> Vec<u8> {
    build(&Opts::pages(1), Layout::Stream)
}

pub fn hybrid() -> Vec<u8> {
    build(&Opts::pages(1), Layout::Hybrid)
}

/// Has an `/Encrypt` entry in the trailer (the dictionary is not usable).
pub fn encrypted() -> Vec<u8> {
    let mut o = Opts::pages(1);
    let n = o.first_extra();
    o.trailer_extra = format!(
        " /Encrypt {n} 0 R /ID [<00112233445566778899AABBCCDDEEFF> <00112233445566778899AABBCCDDEEFF>]"
    );
    o.extra_objects.push(
        b"<< /Filter /Standard /V 1 /R 2 /P -4 /O (01234567890123456789012345678901) /U (01234567890123456789012345678901) >>"
            .to_vec(),
    );
    build(&o, Layout::Table)
}

pub fn xfa() -> Vec<u8> {
    let mut o = Opts::pages(1);
    o.catalog_extra = " /AcroForm << /Fields [] /XFA [(template) (<xdp/>)] >>".into();
    build(&o, Layout::Table)
}

/// A document with an (unsigned-content) DocMDP certification of level `p`.
pub fn certified(p: u8) -> Vec<u8> {
    let mut o = Opts::pages(1);
    let sig = o.first_extra();
    let field = sig + 1;
    o.catalog_extra = format!(
        " /Perms << /DocMDP {sig} 0 R >> /AcroForm << /Fields [{field} 0 R] /SigFlags 3 >>"
    );
    o.extra_objects.push(
        format!(
            "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /ByteRange [0 0 0 0] /Contents <00> \
             /Reference [<< /Type /SigRef /TransformMethod /DocMDP /TransformParams << /Type /TransformParams /P {p} /V /1.2 >> >>] >>"
        )
        .into_bytes(),
    );
    o.extra_objects.push(
        format!("<< /FT /Sig /T (Signature1) /V {sig} 0 R /Type /Annot /Subtype /Widget /Rect [0 0 0 0] /P 3 0 R >>")
            .into_bytes(),
    );
    build(&o, Layout::Table)
}

pub fn rotated(rotate: i64, cropbox: [f32; 4]) -> Vec<u8> {
    let mut o = Opts::pages(1);
    o.page_extra = format!(
        " /Rotate {rotate} /CropBox [{} {} {} {}]",
        cropbox[0], cropbox[1], cropbox[2], cropbox[3]
    );
    build(&o, Layout::Table)
}

/// `/Info /Title` stored as UTF-16BE with a BOM.
pub fn titled(title_utf16: &str) -> Vec<u8> {
    let mut o = Opts::pages(1);
    let n = o.first_extra();
    o.trailer_extra = format!(" /Info {n} 0 R");
    o.extra_objects
        .push(format!("<< /Title <{}> >>", utf16be_hex(title_utf16)).into_bytes());
    build(&o, Layout::Table)
}

/// The trailer's `/Prev` points outside the file.
pub fn broken_prev() -> Vec<u8> {
    let mut o = Opts::pages(1);
    o.trailer_extra = " /Prev 99999999".into();
    build(&o, Layout::Table)
}
