//! The visible signature box: its text, layout and form XObject content.
//!
//! On the left, a green check mark. On the right, "Signature valid" in
//! SemiBold, then the signer, organisation and time in Regular.

use lopdf::{Object, ObjectId, Stream, dictionary};
use time::OffsetDateTime;

use crate::PdfError;
use crate::font::{FontObjects, Measure, Weight};
use crate::geometry::Placement;

/// Inner margin, in points.
pub(crate) const PADDING: f32 = 4.0;
/// Line spacing as a multiple of the font size.
pub(crate) const LEADING: f32 = 1.2;
const START_SIZE: f32 = 10.0;
const MIN_SIZE: f32 = 4.0;
const STEP: f32 = 0.5;

/// The bold first line of the text column.
pub const HEADLINE: &str = "Signature valid";
/// The check mark is a square no wider than this share of the inner width,
const MARK_SHARE: f32 = 0.22;
/// no larger than this, in points, and no taller than the inner height.
const MARK_MAX: f32 = 36.0;
/// Space between the check mark and the text, in points.
const GAP: f32 = 4.0;
/// The check mark's colour, #1E9E3E.
const GREEN: &str = "0.118 0.62 0.243";

/// What the box says.
#[derive(Debug, Clone)]
pub struct BoxText {
    /// The certificate's common name.
    pub signer: String,
    /// The certificate's organisation, when it has one.
    pub org: Option<String>,
    /// Signing time, carrying the offset to show (the caller passes local time).
    pub when: OffsetDateTime,
}

/// The box's text lines, with the exact Vietnamese copy.
pub fn lines(t: &BoxText) -> Vec<String> {
    let mut v = vec![format!("Ký bởi: {}", t.signer)];
    if let Some(o) = &t.org {
        v.push(format!("Tổ chức: {o}"));
    }
    let w = t.when;
    let off = w.offset();
    let (h, m, _) = off.as_hms();
    let sign = if off.is_negative() { '-' } else { '+' };
    v.push(format!(
        "Ngày ký: {:02}/{:02}/{:04} {:02}:{:02} (UTC{sign}{:02}:{:02})",
        w.day(),
        u8::from(w.month()),
        w.year(),
        w.hour(),
        w.minute(),
        h.abs(),
        m.abs()
    ));
    v
}

/// Every line of the text column, with its face: the headline, then [`lines`].
pub(crate) fn column(t: &BoxText) -> Vec<(String, Weight)> {
    let mut v = vec![(HEADLINE.to_string(), Weight::SemiBold)];
    v.extend(lines(t).into_iter().map(|l| (l, Weight::Regular)));
    v
}

/// How a `w` × `h` box is split between the check mark and the text.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Columns {
    /// Side of the check mark's square, at x = PADDING, centred vertically.
    pub mark: f32,
    /// Left edge of the text column.
    pub text_x: f32,
    /// Width of the text column.
    pub text_w: f32,
}

pub(crate) fn columns(w: f32, h: f32) -> Columns {
    let mark = (h - 2.0 * PADDING)
        .min((w - 2.0 * PADDING) * MARK_SHARE)
        .min(MARK_MAX);
    let text_x = PADDING + mark + GAP;
    Columns {
        mark,
        text_x,
        text_w: w - text_x - PADDING,
    }
}

/// The lines as drawn: wrapped, at a size that fits.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Layout {
    pub size: f32,
    pub lines: Vec<(String, Weight)>,
}

struct Measures {
    regular: Measure,
    bold: Measure,
}

impl Measures {
    fn new() -> Self {
        Self {
            regular: Measure::of(Weight::Regular),
            bold: Measure::of(Weight::SemiBold),
        }
    }

    fn of(&self, w: Weight) -> &Measure {
        match w {
            Weight::Regular => &self.regular,
            Weight::SemiBold => &self.bold,
        }
    }
}

/// Wrap `text` at spaces to `max` em; a word wider than a line is broken
/// between characters.
fn wrap(m: &Measure, text: &str, max: f32) -> Result<Vec<String>, PdfError> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    for word in text.split(' ') {
        let cand = if cur.is_empty() {
            word.to_string()
        } else {
            format!("{cur} {word}")
        };
        if m.width(&cand)? <= max {
            cur = cand;
            continue;
        }
        if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        // The word alone, broken by characters if it still does not fit.
        for c in word.chars() {
            let cand = format!("{cur}{c}");
            if m.width(&cand)? > max && !cur.is_empty() {
                out.push(std::mem::replace(&mut cur, c.to_string()));
            } else {
                cur = cand;
            }
        }
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn wrap_all(
    m: &Measures,
    src: &[(String, Weight)],
    size: f32,
    w: f32,
) -> Result<Vec<(String, Weight)>, PdfError> {
    let max = w / size;
    let mut all = Vec::new();
    for (l, weight) in src {
        all.extend(
            wrap(m.of(*weight), l, max)?
                .into_iter()
                .map(|s| (s, *weight)),
        );
    }
    Ok(all)
}

/// Lay `src` out in a column `w` wide and `room` tall: start at 10 pt, shrink
/// by 0.5 pt until it fits; at the 4 pt floor, cut the last line that fits
/// with an ellipsis.
pub(crate) fn layout(src: &[(String, Weight)], w: f32, room: f32) -> Result<Layout, PdfError> {
    let m = Measures::new();
    let mut size = START_SIZE;
    loop {
        let wrapped = wrap_all(&m, src, size, w)?;
        if wrapped.len() as f32 * size * LEADING <= room {
            return Ok(Layout {
                size,
                lines: wrapped,
            });
        }
        if size - STEP < MIN_SIZE {
            break;
        }
        size -= STEP;
    }
    let size = MIN_SIZE;
    let mut wrapped = wrap_all(&m, src, size, w)?;
    let keep = ((room / (size * LEADING)).floor() as usize)
        .max(1)
        .min(wrapped.len());
    wrapped.truncate(keep);
    let max = w / size;
    let (last, weight) = wrapped.last_mut().expect("at least one line");
    let lm = m.of(*weight);
    while !last.is_empty() && lm.width(&format!("{last}…"))? > max {
        last.pop();
    }
    last.push('…');
    Ok(Layout {
        size,
        lines: wrapped,
    })
}

fn num(v: f32) -> Object {
    Object::Real(n(v).parse().expect("n() writes a number"))
}

/// Format a number for a content stream: no exponent, trimmed.
fn n(v: f32) -> String {
    let s = format!("{v:.3}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s.is_empty() || s == "-" {
        "0".into()
    } else {
        s.into()
    }
}

/// The two subset fonts the form uses.
#[derive(Debug, Clone)]
pub struct FormFonts {
    /// `/F1`, Be Vietnam Pro Regular.
    pub regular: FontObjects,
    /// `/F2`, Be Vietnam Pro SemiBold.
    pub bold: FontObjects,
}

/// The appearance form's stream and its fonts. The resources name the fonts
/// `/F1` and `/F2` with placeholder references ([`PLACEHOLDER`] and
/// [`PLACEHOLDER_BOLD`]); the caller renumbers them.
pub fn form(t: &BoxText, p: &Placement) -> Result<(Stream, FormFonts), PdfError> {
    let (w, h) = (p.bbox[2], p.bbox[3]);
    let cols = columns(w, h);
    let room = h - 2.0 * PADDING;
    let l = layout(&column(t), cols.text_w, room)?;
    let text_of = |weight: Weight| -> String {
        l.lines
            .iter()
            .filter(|(_, x)| *x == weight)
            .map(|(s, _)| s.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let (regular_text, bold_text) = (text_of(Weight::Regular), text_of(Weight::SemiBold));
    let (regular, enc_regular) = crate::font::subset_of(Weight::Regular, &regular_text)?;
    let (bold, enc_bold) = crate::font::subset_of(Weight::SemiBold, &bold_text)?;
    let ascent = Measure::new().ascent();

    let mut c = String::new();
    // Border.
    c.push_str(&format!(
        "q\n0.3 0.3 0.3 RG\n0.75 w\n{} {} {} {} re\nS\nQ\n",
        n(0.375),
        n(0.375),
        n(w - 0.75),
        n(h - 0.75)
    ));
    // Check mark: a round-capped stroke inside its square, centred vertically.
    let s = cols.mark;
    let (x0, y0) = (PADDING, (h - s) / 2.0);
    let pt = |fx: f32, fy: f32| format!("{} {}", n(x0 + fx * s), n(y0 + fy * s));
    c.push_str(&format!(
        "q\n{GREEN} RG\n{} w\n1 J\n1 j\n{} m\n{} l\n{} l\nS\nQ\n",
        n(s * 0.13),
        pt(0.14, 0.50),
        pt(0.40, 0.24),
        pt(0.86, 0.76)
    ));
    // Text, centred vertically in the column.
    let block = l.lines.len() as f32 * l.size * LEADING;
    let mut y = h - PADDING - (room - block).max(0.0) / 2.0 - l.size * ascent;
    c.push_str("BT\n0 g\n");
    let mut current: Option<Weight> = None;
    for (i, (line, weight)) in l.lines.iter().enumerate() {
        if current != Some(*weight) {
            let f = match weight {
                Weight::Regular => "F1",
                Weight::SemiBold => "F2",
            };
            c.push_str(&format!("/{f} {} Tf\n", n(l.size)));
            current = Some(*weight);
        }
        let bytes = match weight {
            Weight::Regular => enc_regular(line),
            Weight::SemiBold => enc_bold(line),
        };
        let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
        // Td is relative to the previous line start.
        let dy = if i == 0 { y } else { -(l.size * LEADING) };
        let dx = if i == 0 { cols.text_x } else { 0.0 };
        c.push_str(&format!("{} {} Td\n<{hex}> Tj\n", n(dx), n(dy)));
        y -= l.size * LEADING;
    }
    c.push_str("ET\n");

    let dict = dictionary! {
        "Type" => "XObject",
        "Subtype" => "Form",
        "FormType" => 1,
        "BBox" => p.bbox.iter().map(|&v| num(v)).collect::<Vec<_>>(),
        "Matrix" => p.matrix.iter().map(|&v| num(v)).collect::<Vec<_>>(),
        "Resources" => dictionary! {
            "Font" => dictionary! {
                "F1" => Object::Reference(PLACEHOLDER),
                "F2" => Object::Reference(PLACEHOLDER_BOLD),
            },
        },
    };
    Ok((
        Stream::new(dict, c.into_bytes()),
        FormFonts { regular, bold },
    ))
}

/// The `/F1` reference in the form's resources until the caller renumbers it.
pub const PLACEHOLDER: ObjectId = (0, 0);
/// The `/F2` reference in the form's resources until the caller renumbers it.
pub const PLACEHOLDER_BOLD: ObjectId = (0, 1);

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn when() -> time::OffsetDateTime {
        datetime!(2026-12-07 14:05 +07:00)
    }

    #[test]
    fn lines_exact() {
        let t = BoxText {
            signer: "NGUYỄN VĂN A".into(),
            org: Some("CÔNG TY TNHH B".into()),
            when: when(),
        };
        assert_eq!(
            lines(&t),
            [
                "Ký bởi: NGUYỄN VĂN A",
                "Tổ chức: CÔNG TY TNHH B",
                "Ngày ký: 07/12/2026 14:05 (UTC+07:00)"
            ]
        );
        let t = BoxText { org: None, ..t };
        assert_eq!(lines(&t).len(), 2);
        let t = BoxText {
            when: datetime!(2026-01-02 03:04 -03:30),
            ..t
        };
        assert_eq!(lines(&t)[1], "Ngày ký: 02/01/2026 03:04 (UTC-03:30)");
    }

    /// ToUnicode CMap back to a glyph-id -> string table.
    fn parse_cmap(s: &lopdf::Stream) -> std::collections::HashMap<u16, String> {
        let text = String::from_utf8(s.content.clone()).unwrap();
        let mut m = std::collections::HashMap::new();
        let mut in_block = false;
        for l in text.lines() {
            match l.trim() {
                "endbfchar" => in_block = false,
                t if t.ends_with("beginbfchar") => in_block = true,
                t if in_block => {
                    let mut it = t.split(['<', '>']).filter(|x| !x.trim().is_empty());
                    let g = u16::from_str_radix(it.next().unwrap(), 16).unwrap();
                    let u: Vec<u16> = it
                        .next()
                        .unwrap()
                        .as_bytes()
                        .chunks(4)
                        .map(|c| u16::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
                        .collect();
                    m.insert(g, String::from_utf16(&u).unwrap());
                }
                _ => {}
            }
        }
        m
    }

    #[test]
    fn tounicode_round_trips() {
        let s = "Ký bởi: Đặng Thị Ngọc Hưởng";
        let (fo, enc) = crate::font::subset(s).unwrap();
        let map = parse_cmap(&fo.to_unicode);
        let bytes = enc(s);
        assert_eq!(bytes.len(), 2 * s.chars().count());
        let back: String = bytes
            .chunks(2)
            .map(|c| map[&u16::from_be_bytes([c[0], c[1]])].clone())
            .collect();
        assert_eq!(back, s);
        // Decomposed input is normalised before mapping.
        let decomposed = "Ky\u{301} bo\u{31b}\u{309}i";
        assert!(crate::font::subset(decomposed).is_ok());
    }

    #[test]
    fn decomposed_equals_precomposed() {
        let (_, enc) = crate::font::subset("Đặng Ế").unwrap();
        assert_eq!(enc("Đặng Ế"), enc("Đa\u{323}\u{306}ng E\u{302}\u{301}"));
    }

    #[test]
    fn subset_is_smaller() {
        let (fo, _) = crate::font::subset("Ký bởi: Đặng Thị Ngọc Hưởng").unwrap();
        let full = include_bytes!("../../../app/assets/fonts/BeVietnamPro-Regular.ttf").len();
        let mut d = flate2::read::ZlibDecoder::new(&fo.file2.content[..]);
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut d, &mut raw).unwrap();
        assert!(
            fo.file2.content.len() * 10 < full * 3,
            "{} of {full}",
            fo.file2.content.len()
        );
        assert!(raw.len() * 10 < full * 3);
    }

    #[test]
    fn font_objects_shape() {
        let (fo, _) = crate::font::subset("Ký").unwrap();
        let name = fo
            .type0
            .get(b"BaseFont")
            .unwrap()
            .as_name()
            .unwrap()
            .to_vec();
        let name = String::from_utf8(name).unwrap();
        let (tag, rest) = name.split_once('+').unwrap();
        assert_eq!(tag.len(), 6);
        assert!(tag.bytes().all(|b| b.is_ascii_uppercase()));
        assert_eq!(rest, "BeVietnamPro-Regular");
        assert_eq!(
            fo.type0.get(b"Encoding").unwrap().as_name().unwrap(),
            b"Identity-H"
        );
        assert_eq!(
            fo.descendant.get(b"Subtype").unwrap().as_name().unwrap(),
            b"CIDFontType2"
        );
        assert_eq!(
            fo.descendant
                .get(b"CIDToGIDMap")
                .unwrap()
                .as_name()
                .unwrap(),
            b"Identity"
        );
        assert!(fo.descendant.has(b"W"));
        for k in [
            &b"Flags"[..],
            b"FontBBox",
            b"Ascent",
            b"Descent",
            b"CapHeight",
            b"ItalicAngle",
            b"StemV",
        ] {
            assert!(fo.descriptor.has(k), "{}", String::from_utf8_lossy(k));
        }
        // Same text, same tag; different text, (almost surely) different tag.
        let (fo2, _) = crate::font::subset("Ký").unwrap();
        assert_eq!(
            fo2.type0.get(b"BaseFont").unwrap(),
            fo.type0.get(b"BaseFont").unwrap()
        );
    }

    #[test]
    fn missing_glyph_is_an_error() {
        assert!(matches!(
            crate::font::subset("A \u{4e2d}"),
            Err(crate::PdfError::UnsupportedChar('\u{4e2d}'))
        ));
    }

    #[test]
    fn long_vietnamese_name_fits() {
        let name = "NGUYỄN THỊ MINH KHUÊ PHƯƠNG LIÊN HOÀNG ĐẶNG TRẦN QUỲNH NHƯ THẢO NGỌC A";
        assert_eq!(name.chars().count(), 70);
        let t = BoxText {
            signer: name.into(),
            org: None,
            when: when(),
        };
        let p = crate::geometry::place(
            &crate::ViewedBox {
                page: 1,
                x: 10.0,
                y: 10.0,
                width: 120.0,
                height: 36.0,
            },
            [0.0, 0.0, 612.0, 792.0],
            0,
        )
        .unwrap();
        let cols = columns(120.0, 36.0);
        let room = 36.0 - 2.0 * PADDING;
        let l = layout(&column(&t), cols.text_w, room).unwrap();
        assert!(l.size >= 4.0);
        let m = Measures::new();
        for (line, weight) in &l.lines {
            let w = m.of(*weight).width(line).unwrap() * l.size;
            assert!(w <= cols.text_w + 0.001, "{line}: {w}");
        }
        assert!(l.lines.len() as f32 * l.size * LEADING <= room + 0.001);
        assert!(
            !l.lines.iter().any(|(s, _)| s.contains('…')),
            "{:?}",
            l.lines
        );
        // The whole form builds, and its content is not empty.
        let (stream, _) = form(&t, &p).unwrap();
        assert!(!stream.content.is_empty());
    }

    #[test]
    fn overflow_is_cut_with_ellipsis() {
        let name = "NGUYỄN ".repeat(40);
        let src = [
            (HEADLINE.to_string(), Weight::SemiBold),
            (format!("Ký bởi: {name}"), Weight::Regular),
        ];
        let l = layout(&src, 80.0, 28.0).unwrap();
        assert_eq!(l.size, 4.0);
        assert_eq!(l.lines[0], (HEADLINE.to_string(), Weight::SemiBold));
        assert!(l.lines.last().unwrap().0.ends_with('…'));
        let m = Measures::new();
        for (line, weight) in &l.lines {
            assert!(m.of(*weight).width(line).unwrap() * l.size <= 80.001);
        }
    }

    #[test]
    fn form_stream_shape() {
        let t = BoxText {
            signer: "A".into(),
            org: None,
            when: when(),
        };
        let p = crate::geometry::place(
            &crate::ViewedBox {
                page: 1,
                x: 10.0,
                y: 10.0,
                width: 200.0,
                height: 70.0,
            },
            [0.0, 0.0, 612.0, 792.0],
            90,
        )
        .unwrap();
        let (s, fo) = form(&t, &p).unwrap();
        assert_eq!(s.dict.get(b"Subtype").unwrap().as_name().unwrap(), b"Form");
        assert_eq!(s.dict.get(b"BBox").unwrap().as_array().unwrap().len(), 4);
        assert_eq!(s.dict.get(b"Matrix").unwrap().as_array().unwrap().len(), 6);
        let c = String::from_utf8_lossy(&s.content).into_owned();
        assert!(c.contains("0.75 w") && c.contains("0.3 0.3 0.3 RG"));
        assert!(c.contains("/F1 ") && c.contains("/F2 "));
        assert!(fo.regular.file2.content.len() > 100);
        assert!(fo.bold.file2.content.len() > 100);
        let fonts = s
            .dict
            .get(b"Resources")
            .and_then(Object::as_dict)
            .and_then(|r| r.get(b"Font"))
            .and_then(Object::as_dict)
            .unwrap();
        assert_eq!(fonts.get(b"F1").unwrap(), &Object::Reference(PLACEHOLDER));
        assert_eq!(
            fonts.get(b"F2").unwrap(),
            &Object::Reference(PLACEHOLDER_BOLD)
        );
    }

    fn sample() -> BoxText {
        BoxText {
            signer: "NGUYỄN VĂN A".into(),
            org: Some("CÔNG TY TNHH B".into()),
            when: when(),
        }
    }

    fn place(w: f32, h: f32) -> Placement {
        crate::geometry::place(
            &crate::ViewedBox {
                page: 1,
                x: 10.0,
                y: 10.0,
                width: w,
                height: h,
            },
            [0.0, 0.0, 612.0, 792.0],
            0,
        )
        .unwrap()
    }

    #[test]
    fn column_is_bold_headline_then_lines() {
        let t = sample();
        let c = column(&t);
        assert_eq!(c[0], ("Signature valid".to_string(), Weight::SemiBold));
        let rest: Vec<String> = c[1..]
            .iter()
            .map(|(s, w)| {
                assert_eq!(*w, Weight::Regular);
                s.clone()
            })
            .collect();
        assert_eq!(rest, lines(&t));
    }

    #[test]
    fn columns_split_mark_and_text() {
        // 200 x 70: capped at 36 pt.
        assert_eq!(
            columns(200.0, 70.0),
            Columns {
                mark: 36.0,
                text_x: 44.0,
                text_w: 152.0
            }
        );
        // The smallest box: 22% of the inner width.
        let c = columns(120.0, 36.0);
        assert!((c.mark - 112.0 * 0.22).abs() < 1e-4, "{c:?}");
        assert!((c.text_x - (4.0 + c.mark + 4.0)).abs() < 1e-4);
        assert!((c.text_x + c.text_w - 116.0).abs() < 1e-4);
        // Wide and flat: the inner height limits it.
        assert_eq!(columns(400.0, 30.0).mark, 22.0);
    }

    /// The (font, text) of each `Tj`, decoded through each font's ToUnicode.
    fn drawn(c: &str, fo: &FormFonts) -> Vec<(String, String)> {
        let maps = [
            ("F1", parse_cmap(&fo.regular.to_unicode)),
            ("F2", parse_cmap(&fo.bold.to_unicode)),
        ];
        let mut font = String::new();
        let mut out = Vec::new();
        for l in c.lines() {
            if let Some(rest) = l.strip_prefix('/') {
                font = rest.split(' ').next().unwrap().to_string();
            } else if let Some(hex) = l.strip_prefix('<').and_then(|s| s.strip_suffix("> Tj")) {
                let map = &maps.iter().find(|(k, _)| *k == font).unwrap().1;
                let text: String = (0..hex.len())
                    .step_by(4)
                    .map(|i| map[&u16::from_str_radix(&hex[i..i + 4], 16).unwrap()].clone())
                    .collect();
                out.push((font.clone(), text));
            }
        }
        out
    }

    #[test]
    fn headline_is_drawn_bold_first_then_lines_regular() {
        let (s, fo) = form(&sample(), &place(300.0, 80.0)).unwrap();
        let c = String::from_utf8_lossy(&s.content).into_owned();
        let d = drawn(&c, &fo);
        assert_eq!(
            d,
            [
                ("F2".to_string(), "Signature valid".to_string()),
                ("F1".to_string(), "Ký bởi: NGUYỄN VĂN A".to_string()),
                ("F1".to_string(), "Tổ chức: CÔNG TY TNHH B".to_string()),
                (
                    "F1".to_string(),
                    "Ngày ký: 07/12/2026 14:05 (UTC+07:00)".to_string()
                ),
            ]
        );
        let bold = fo.bold.type0.get(b"BaseFont").unwrap().as_name().unwrap();
        assert!(bold.ends_with(b"+BeVietnamPro-SemiBold"));
        let regular = fo
            .regular
            .type0
            .get(b"BaseFont")
            .unwrap()
            .as_name()
            .unwrap();
        assert!(regular.ends_with(b"+BeVietnamPro-Regular"));
        // The first line starts at the text column, right of the mark.
        assert!(c.contains(&format!("\n{} ", n(columns(300.0, 80.0).text_x))));
    }

    #[test]
    fn check_mark_is_green_and_inside_its_square() {
        let (s, _) = form(&sample(), &place(200.0, 70.0)).unwrap();
        let c = String::from_utf8_lossy(&s.content).into_owned();
        let mark = c
            .split("q\n")
            .find(|b| b.starts_with("0.118 0.62 0.243 RG"))
            .expect("a green stroke");
        let pts: Vec<(f32, f32)> = mark
            .lines()
            .filter(|l| l.ends_with(" m") || l.ends_with(" l"))
            .map(|l| {
                let v: Vec<f32> = l.split(' ').take(2).map(|x| x.parse().unwrap()).collect();
                (v[0], v[1])
            })
            .collect();
        assert_eq!(pts.len(), 3);
        // 36 pt square at x = 4, centred in 70 pt: y from 17 to 53. The
        // stroke's half width (0.065 of the side) stays inside it too.
        let half = 36.0 * 0.065;
        for &(x, y) in &pts {
            assert!(x - half >= 4.0 && x + half <= 40.0, "{x}");
            assert!(y - half >= 17.0 && y + half <= 53.0, "{y}");
        }
        // Left to right, and the middle point is the lowest: a check, not a line.
        assert!(pts[0].0 < pts[1].0 && pts[1].0 < pts[2].0);
        assert!(pts[1].1 < pts[0].1 && pts[1].1 < pts[2].1);
        assert!(pts[2].1 > pts[0].1, "the long stroke rises to the right");
        // Round caps and joins.
        assert!(mark.contains("\n1 J\n1 j\n"));
    }
}
