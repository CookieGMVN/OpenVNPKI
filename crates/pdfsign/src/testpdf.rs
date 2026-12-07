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

/// A DocMDP signature dictionary that `/Perms` points to, with `sig_body` as its body.
pub fn docmdp_raw(sig_body: &str) -> Vec<u8> {
    let mut o = Opts::pages(1);
    let sig = o.first_extra();
    o.catalog_extra = format!(" /Perms << /DocMDP {sig} 0 R >>");
    o.extra_objects.push(sig_body.as_bytes().to_vec());
    build(&o, Layout::Table)
}

/// A document whose trailer carries `trailer_extra` verbatim.
pub fn with_trailer(trailer_extra: &str) -> Vec<u8> {
    let mut o = Opts::pages(1);
    o.trailer_extra = format!(" {trailer_extra}");
    build(&o, Layout::Table)
}

/// `simple(1)` plus an update whose empty xref section has this trailer text.
pub fn with_update_trailer(trailer_extra: &str) -> Vec<u8> {
    let mut pdf = simple(1);
    let off = pdf.len();
    let size = if trailer_extra.contains("/Size") {
        ""
    } else {
        "/Size 4"
    };
    pdf.extend_from_slice(
        format!(
            "xref\n0 0\ntrailer\n<< {size} /Root 1 0 R {trailer_extra} >>\nstartxref\n{off}\n%%EOF\n"
        )
        .as_bytes(),
    );
    pdf
}

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) % 256;
        s.swap(i, j);
    }
    let (mut i, mut j) = (0usize, 0usize);
    data.iter()
        .map(|b| {
            i = (i + 1) % 256;
            j = (j + s[i] as usize) % 256;
            s.swap(i, j);
            b ^ s[(s[i] as usize + s[j] as usize) % 256]
        })
        .collect()
}

fn hex_of(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02X}");
        s
    })
}

/// Really encrypted (RC4 40-bit, standard handler) with an empty user password,
/// which lopdf opens by itself. `name` is how the trailer spells `/Encrypt`;
/// `before` is extra trailer text in front of it.
pub fn encrypted_empty_password(before: &str, name: &str) -> Vec<u8> {
    use md5::{Digest, Md5};
    const PAD: [u8; 32] = [
        0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01,
        0x08, 0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53,
        0x69, 0x7A,
    ];
    let id: Vec<u8> = (0..16).collect();
    let p: i32 = -4;
    let o = rc4(&Md5::digest(PAD)[..5], &PAD);
    let mut k = PAD.to_vec();
    k.extend_from_slice(&o);
    k.extend_from_slice(&p.to_le_bytes());
    k.extend_from_slice(&id);
    let key = &Md5::digest(&k)[..5];
    let u = rc4(key, &PAD);
    let mut op = Opts::pages(1);
    let n = op.first_extra();
    let idh = hex_of(&id);
    op.trailer_extra = format!(" /ID [<{idh}> <{idh}>] {before} {name} {n} 0 R");
    op.extra_objects.push(
        format!(
            "<< /Filter /Standard /V 1 /R 2 /P -4 /O <{}> /U <{}> >>",
            hex_of(&o),
            hex_of(&u)
        )
        .into_bytes(),
    );
    build(&op, Layout::Table)
}

/// An xref-stream file with a made-up `/Index` (and a tiny stream).
pub fn xref_stream_index(index: &str) -> Vec<u8> {
    xref_stream_with("/W [1 2 0]", index)
}

pub fn xref_stream_with(w: &str, index: &str) -> Vec<u8> {
    let mut out = simple(1);
    out.truncate(out.windows(4).position(|x| x == b"xref").unwrap());
    let off = out.len();
    let data = [0u8; 8];
    out.extend_from_slice(
        format!(
            "9 0 obj\n<< /Type /XRef /Size 5 {w} /Index {index} /Root 1 0 R /Length {} >>\nstream\n",
            data.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&data);
    out.extend_from_slice(format!("\nendstream\nendobj\nstartxref\n{off}\n%%EOF\n").as_bytes());
    out
}

fn zlib(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).expect("in memory");
    e.finish().expect("in memory")
}

/// Raw file parts after the header, and a classic table whose entries are
/// (object number, part, byte offset inside the part), so an entry can point
/// anywhere. Headers are written by the caller, so they can be spelt oddly.
pub(crate) fn assemble(parts: &[Vec<u8>], entries: &[(u32, usize, usize)]) -> Vec<u8> {
    let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut starts = Vec::new();
    for p in parts {
        starts.push(out.len());
        out.extend_from_slice(p);
    }
    let x = out.len();
    let mut sorted = entries.to_vec();
    sorted.sort_unstable();
    let mut t = String::from("xref\n0 1\n0000000000 65535 f \n");
    for (n, p, shift) in &sorted {
        let _ = write!(t, "{n} 1\n{:010} 00000 n \n", starts[*p] + shift);
    }
    let size = sorted.last().map_or(1, |e| e.0 + 1);
    let _ = write!(
        t,
        "trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{x}\n%%EOF\n"
    );
    out.extend_from_slice(t.as_bytes());
    out
}

/// Catalog, page tree and one page (objects 1 to 3), as parts for `assemble`.
/// Table entries for `assemble`: (object number, part, offset in the part).
type Entries = Vec<(u32, usize, usize)>;

fn base_parts(page_extra: &str) -> (Vec<Vec<u8>>, Entries) {
    let parts = vec![
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_vec(),
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_vec(),
        format!(
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842]{page_extra} >>\nendobj\n"
        )
        .into_bytes(),
    ];
    (parts, vec![(1, 0, 0), (2, 1, 0), (3, 2, 0)])
}

/// A stream object, `N 0 obj << dict /Length .. >> stream .. endstream endobj`.
fn stream_obj(header: &str, dict: &str, data: &[u8]) -> Vec<u8> {
    let mut o = format!("{header}\n<< {dict} /Length {} >>\nstream\n", data.len()).into_bytes();
    o.extend_from_slice(data);
    o.extend_from_slice(b"\nendstream\nendobj\n");
    o
}

/// One page whose content stream is `content`.
pub fn with_content(content: &[u8]) -> Vec<u8> {
    let (mut parts, mut entries) = base_parts(" /Contents 4 0 R");
    parts.push(stream_obj("4 0 obj", "", content));
    entries.push((4, 3, 0));
    assemble(&parts, &entries)
}

/// `simple(1)` plus object 4 with this body (not referenced).
pub fn with_object(body: &[u8]) -> Vec<u8> {
    let mut o = Opts::pages(1);
    o.extra_objects.push(body.to_vec());
    build(&o, Layout::Table)
}

/// Object 4 is a Flate object stream whose header is spelt `header`, whose
/// dictionary says `/N n_declared`, and whose index lists `pairs` members
/// (all number 10 at offset 0, so the stream stays small).
pub fn objstm_bomb(header: &str, pairs: usize, n_declared: usize) -> Vec<u8> {
    let index = b"10 0 ".repeat(pairs);
    let mut content = index.clone();
    content.extend_from_slice(b"0 ");
    let dict = format!(
        "/Type /ObjStm /N {n_declared} /First {} /Filter /FlateDecode",
        index.len()
    );
    let (mut parts, mut entries) = base_parts("");
    parts.push(stream_obj(header, &dict, &zlib(&content)));
    entries.push((4, 3, 0));
    assemble(&parts, &entries)
}

/// A content stream of `1 0 obj <</A <` repeated to about `bytes`: PDF syntax
/// that a scan of the whole file would start parsing at every repeat.
pub fn quadratic_content(bytes: usize) -> Vec<u8> {
    let unit = b"1 0 obj <</A <";
    let mut c = unit.repeat(bytes / unit.len());
    c.extend_from_slice(b">>>");
    with_content(&c)
}

/// `k` objects whose headers sit in comment lines, each one's array running to
/// the same `]` at the end, so each parse covers all the following lines.
pub fn overlapping_objects(k: u32) -> Vec<u8> {
    let (mut parts, mut entries) = base_parts("");
    let mut p = Vec::new();
    for n in 4..4 + k {
        entries.push((n, 3, p.len() + 2));
        p.extend_from_slice(format!("% {n} 0 obj << /A [\n").as_bytes());
    }
    p.extend_from_slice(b"] >>\n");
    parts.push(p);
    assemble(&parts, &entries)
}

/// `k` streams whose data all end at the same `endstream`, after `filler` bytes,
/// so lopdf would copy about `k * filler` bytes.
pub fn overlapping_streams(k: u32, filler: usize) -> Vec<u8> {
    let (mut parts, mut entries) = base_parts("");
    let heads: Vec<String> = (0..k)
        .map(|i| format!("{} 0 obj\n<< /Length {:08} >>\nstream\n", 4 + i, 0))
        .collect();
    let total: usize = heads.iter().map(String::len).sum();
    let mut p = Vec::new();
    let mut at = 0;
    for (i, h) in heads.iter().enumerate() {
        at += h.len();
        // Data runs from here over the later headers and the filler.
        let len = total - at + filler;
        p.extend_from_slice(
            h.replace(&format!("{:08}", 0), &format!("{len:08}"))
                .as_bytes(),
        );
        entries.push((4 + i as u32, 3, at - h.len()));
    }
    p.extend(std::iter::repeat_n(b'x', filler));
    p.extend_from_slice(b"\nendstream\nendobj\n");
    parts.push(p);
    assemble(&parts, &entries)
}

/// An object stream with `k` members that each start inside a comment line at
/// `[`, so each member's array runs over all later lines (about `pad` bytes).
pub fn overlapping_members(k: usize, pad: usize) -> Vec<u8> {
    let mut body = Vec::new();
    let mut index = String::new();
    for i in 0..k {
        let _ = write!(index, "{} {} ", 10 + i, body.len() + 2);
        body.extend_from_slice(b"% [\n");
    }
    while body.len() < pad {
        body.extend_from_slice(b"%xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n");
    }
    body.extend_from_slice(b"]\n");
    let mut content = index.clone().into_bytes();
    content.extend_from_slice(&body);
    let dict = format!(
        "/Type /ObjStm /N {k} /First {} /Filter /FlateDecode",
        index.len()
    );
    let (mut parts, mut entries) = base_parts("");
    parts.push(stream_obj("4 0 obj", &dict, &zlib(&content)));
    entries.push((4, 3, 0));
    assemble(&parts, &entries)
}

/// Like real files: the catalog, page tree and page live in an object stream,
/// listed by a Flate xref stream with a PNG Up predictor (`/Columns 4`).
pub fn object_streams() -> Vec<u8> {
    let members = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>",
    ];
    let mut index = String::new();
    let mut body = String::new();
    for (i, m) in members.iter().enumerate() {
        let _ = write!(index, "{} {} ", i + 1, body.len());
        body.push_str(m);
        body.push('\n');
    }
    let content = format!("{index}{body}");
    let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let stm_off = out.len();
    out.extend_from_slice(&stream_obj(
        "4 0 obj",
        &format!(
            "/Type /ObjStm /N 3 /First {} /Filter /FlateDecode",
            index.len()
        ),
        &zlib(content.as_bytes()),
    ));
    let x_off = out.len();
    // Entries 0..=5 with /W [1 2 1]: free, three in object 4, then 4 and 5.
    let rows: [[u8; 4]; 6] = [
        [0, 0, 0, 255],
        [2, 0, 4, 0],
        [2, 0, 4, 1],
        [2, 0, 4, 2],
        [1, (stm_off >> 8) as u8, stm_off as u8, 0],
        [1, (x_off >> 8) as u8, x_off as u8, 0],
    ];
    // PNG Up: each byte minus the one above it.
    let mut pred = Vec::new();
    let mut prev = [0u8; 4];
    for r in rows {
        pred.push(2);
        pred.extend(r.iter().zip(prev).map(|(a, b)| a.wrapping_sub(b)));
        prev = r;
    }
    out.extend_from_slice(&stream_obj(
        "5 0 obj",
        "/Type /XRef /Size 6 /W [1 2 1] /Root 1 0 R /Filter /FlateDecode /DecodeParms << /Columns 4 /Predictor 12 >>",
        &zlib(&pred),
    ));
    out.extend_from_slice(format!("startxref\n{x_off}\n%%EOF\n").as_bytes());
    out
}

/// Object 4 is a stream whose `/Length` is object 5, itself a stream.
pub fn length_is_a_stream() -> Vec<u8> {
    let (mut parts, mut entries) = base_parts("");
    let mut p = b"4 0 obj\n<< /Length 5 0 R >>\nstream\nabc\nendstream\nendobj\n".to_vec();
    p.extend_from_slice(&stream_obj("5 0 obj", "", b"3"));
    parts.push(p);
    entries.push((4, 3, 0));
    let at = parts[3]
        .windows(7)
        .position(|w| w == b"5 0 obj")
        .expect("there");
    entries.push((5, 3, at));
    assemble(&parts, &entries)
}

/// The last xref stream lists objects 1 to 3 and points with `/XRefStm` at
/// another xref stream, which alone lists object 4: an object stream whose
/// index has `pairs` members.
pub fn objstm_behind_xrefstm(pairs: usize) -> Vec<u8> {
    let (parts, _) = base_parts("");
    let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offs = Vec::new();
    for p in &parts {
        offs.push(out.len());
        out.extend_from_slice(p);
    }
    let index = b"10 0 ".repeat(pairs);
    let mut content = index.clone();
    content.extend_from_slice(b"0 ");
    offs.push(out.len());
    out.extend_from_slice(&stream_obj(
        "4 0 obj",
        &format!(
            "/Type /ObjStm /N {pairs} /First {} /Filter /FlateDecode",
            index.len()
        ),
        &zlib(&content),
    ));
    let row = |t: u8, o: usize| [t, (o >> 16) as u8, (o >> 8) as u8, o as u8];
    let hidden = out.len();
    let data: Vec<u8> = row(1, offs[3]).to_vec();
    out.extend_from_slice(&stream_obj(
        "5 0 obj",
        "/Type /XRef /Size 7 /W [1 3 0] /Index [4 1]",
        &data,
    ));
    let main = out.len();
    let mut data = row(0, 0).to_vec();
    for o in &offs[..3] {
        data.extend_from_slice(&row(1, *o));
    }
    data.extend_from_slice(&row(1, main));
    out.extend_from_slice(&stream_obj(
        "6 0 obj",
        &format!("/Type /XRef /Size 7 /W [1 3 0] /Index [0 4 6 1] /Root 1 0 R /XRefStm {hidden}"),
        &data,
    ));
    out.extend_from_slice(format!("startxref\n{main}\n%%EOF\n").as_bytes());
    out
}

/// An object stream placed before the first listed object and listed nowhere;
/// lopdf still parses it, looking for a linearization dictionary.
pub fn unlisted_first_object(pairs: usize) -> Vec<u8> {
    let index = b"10 0 ".repeat(pairs);
    let mut content = index.clone();
    content.extend_from_slice(b"0 ");
    let first = stream_obj(
        "9 0 obj",
        &format!(
            "/Type /ObjStm /N 1 /First {} /Filter /FlateDecode",
            index.len()
        ),
        &zlib(&content),
    );
    let (mut parts, mut entries) = base_parts("");
    parts.insert(0, first);
    for e in &mut entries {
        e.1 += 1;
    }
    assemble(&parts, &entries)
}

/// `k` table sections whose headers sit in comment lines, each trailer
/// dictionary running over every later line and `filler` bytes of comments.
pub fn overlapping_trailers(k: usize, filler: usize) -> Vec<u8> {
    let mut out = simple(1);
    out.truncate(out.windows(4).position(|x| x == b"xref").expect("table"));
    let mut prev: Option<usize> = None;
    for _ in 0..k {
        let at = out.len() + 2;
        let p = prev.map_or(String::new(), |p| format!(" /Prev {p}"));
        out.extend_from_slice(format!("% xref trailer << /Size 1 /Root 1 0 R{p}\n").as_bytes());
        prev = Some(at);
    }
    while out.len() < filler {
        out.extend_from_slice(b"%xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n");
    }
    let last = prev.expect("k > 0");
    out.extend_from_slice(format!(">>\nstartxref\n{last}\n%%EOF\n").as_bytes());
    out
}

/// Object 4 is a Flate object stream with a PNG predictor (`/Predictor 12`,
/// `/Columns 64`, rows of type None) and `pairs` index entries. `length` is how its `/Length`
/// is written: `Direct`, `Ref` (object 5 holds it), or `Short` (direct, but
/// the last predictor row is cut).
pub fn objstm_predicted(pairs: usize, length: LengthKind) -> Vec<u8> {
    const COLS: usize = 64;
    let index = b"10 0 ".repeat(pairs);
    let mut content = index.clone();
    content.extend_from_slice(b"0 ");
    content.resize(content.len().div_ceil(COLS) * COLS, b' ');
    let mut rows = Vec::new();
    for r in content.chunks(COLS) {
        rows.push(0);
        rows.extend_from_slice(r);
    }
    if length == LengthKind::Short {
        rows.truncate(rows.len() - 3);
    }
    let data = zlib(&rows);
    let len = match length {
        LengthKind::Ref => "5 0 R".to_string(),
        _ => data.len().to_string(),
    };
    let mut o = format!(
        "4 0 obj\n<< /Type /ObjStm /N {pairs} /First {} /Filter /FlateDecode \
         /DecodeParms << /Predictor 12 /Columns {COLS} >> /Length {len} >>\nstream\n",
        index.len()
    )
    .into_bytes();
    o.extend_from_slice(&data);
    o.extend_from_slice(b"\nendstream\nendobj\n");
    let (mut parts, mut entries) = base_parts("");
    parts.push(o);
    entries.push((4, 3, 0));
    parts.push(format!("5 0 obj\n{}\nendobj\n", data.len()).into_bytes());
    entries.push((5, 4, 0));
    assemble(&parts, &entries)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LengthKind {
    Direct,
    Ref,
    Short,
}

/// A stream whose `/Length` is `9 0 R`; object 9 is `10 0 R` when `chain`,
/// else the integer 1, and object 10 is 1.
pub fn length_chain(chain: bool) -> Vec<u8> {
    let (mut parts, mut entries) = base_parts("");
    parts.push(b"4 0 obj\n<< /Length 9 0 R >>\nstream\nx\nendstream\nendobj\n".to_vec());
    entries.push((4, 3, 0));
    let nine: &[u8] = if chain {
        b"9 0 obj\n10 0 R\nendobj\n"
    } else {
        b"9 0 obj\n1\nendobj\n"
    };
    parts.push(nine.to_vec());
    entries.push((9, 4, 0));
    parts.push(b"10 0 obj\n1\nendobj\n".to_vec());
    entries.push((10, 5, 0));
    assemble(&parts, &entries)
}

/// An object stream with `n` members that all have number 7, each a different
/// integer: as many `/Length` candidates for one number.
pub fn objstm_same_number(n: usize) -> Vec<u8> {
    let mut index = String::new();
    let mut body = String::new();
    for i in 0..n {
        let _ = write!(index, "7 {} ", body.len());
        let _ = write!(body, "{} ", 10_000_000 + i);
    }
    let content = format!("{index}{body}");
    let dict = format!(
        "/Type /ObjStm /N {n} /First {} /Filter /FlateDecode",
        index.len()
    );
    let (mut parts, mut entries) = base_parts("");
    parts.push(stream_obj("4 0 obj", &dict, &zlib(content.as_bytes())));
    entries.push((4, 3, 0));
    assemble(&parts, &entries)
}

/// Catalog, page tree and page inside an object stream (see `object_streams`).
pub fn with_object_streams() -> Vec<u8> {
    object_streams()
}

/// An indirect AcroForm with `/DA`, `/DR` and an indirect `/Fields` array whose
/// field has a kid named `OVNP Signature 1`; the page's `/Annots` is an
/// indirect array.
pub fn acroform_indirect() -> Vec<u8> {
    let mut o = Opts::pages(1);
    o.catalog_extra = " /AcroForm 4 0 R".into();
    o.page_extra = " /Annots 8 0 R".into();
    for body in [
        "<< /Fields 5 0 R /DA (/Helv 0 Tf 0 g) /DR << /Font << /Helv 9 0 R >> >> >>",
        "[6 0 R]",
        "<< /FT /Tx /T (Group) /Kids [7 0 R] >>",
        "<< /T (OVNP Signature 1) /Parent 6 0 R /Type /Annot /Subtype /Widget /Rect [10 10 100 30] /P 3 0 R >>",
        "[7 0 R]",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ] {
        o.extra_objects.push(body.as_bytes().to_vec());
    }
    build(&o, Layout::Table)
}

/// The page inherits `/Rotate 90`, `/MediaBox` and `/CropBox` from the page tree.
pub fn inherited_boxes() -> Vec<u8> {
    let parts = vec![
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_vec(),
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 /Rotate 90 /MediaBox [0 0 600 800] /CropBox [10 20 590 780] >>\nendobj\n".to_vec(),
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\n".to_vec(),
    ];
    assemble(&parts, &[(1, 0, 0), (2, 1, 0), (3, 2, 0)])
}
