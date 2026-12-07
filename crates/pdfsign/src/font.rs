//! The embedded fonts: Be Vietnam Pro Regular and SemiBold, each subset to
//! the characters it draws and described as a Type0 / CIDFontType2 /
//! Identity-H font.
//!
//! Be Vietnam Pro is licensed under the SIL Open Font License 1.1; the licence
//! text is `app/assets/fonts/OFL-BeVietnamPro.txt`. The OFL allows embedding
//! and subsetting; the subset keeps the font's name (with a tag prefix) and is
//! not sold on its own.
//!
//! The objects are returned without object ids. The caller adds the
//! `/DescendantFonts`, `/FontDescriptor`, `/FontFile2` and `/ToUnicode`
//! references once it has numbered them.

use std::collections::{BTreeSet, HashMap};
use std::io::Write;

use lopdf::{Dictionary, Object, Stream, dictionary};
use sha2::{Digest, Sha256};
use subsetter::GlyphRemapper;
use ttf_parser::{Face, GlyphId};
use unicode_normalization::UnicodeNormalization;

use crate::PdfError;

static REGULAR: &[u8] = include_bytes!("../../../app/assets/fonts/BeVietnamPro-Regular.ttf");
static SEMIBOLD: &[u8] = include_bytes!("../../../app/assets/fonts/BeVietnamPro-SemiBold.ttf");

/// Which of the two embedded faces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Weight {
    Regular,
    /// Used for the bold headline.
    SemiBold,
}

impl Weight {
    fn data(self) -> &'static [u8] {
        match self {
            Weight::Regular => REGULAR,
            Weight::SemiBold => SEMIBOLD,
        }
    }

    /// The font's PostScript name, without the subset tag.
    fn base_name(self) -> &'static str {
        match self {
            Weight::Regular => "BeVietnamPro-Regular",
            Weight::SemiBold => "BeVietnamPro-SemiBold",
        }
    }
}

/// The PDF objects of one subset font, with no references between them.
#[derive(Debug, Clone)]
pub struct FontObjects {
    /// `/Type /Font /Subtype /Type0`, `/BaseFont`, `/Encoding /Identity-H`.
    pub type0: Dictionary,
    /// `/CIDFontType2`, `/CIDToGIDMap /Identity`, `/W`.
    pub descendant: Dictionary,
    pub descriptor: Dictionary,
    /// The Flate-compressed TrueType subset.
    pub file2: Stream,
    pub to_unicode: Stream,
}

fn face(w: Weight) -> Face<'static> {
    Face::parse(w.data(), 0).expect("the embedded font parses")
}

/// Measures text in the full font.
pub struct Measure {
    face: Face<'static>,
}

impl Default for Measure {
    fn default() -> Self {
        Self::new()
    }
}

impl Measure {
    pub fn new() -> Self {
        Self::of(Weight::Regular)
    }

    pub fn of(w: Weight) -> Self {
        Self { face: face(w) }
    }

    fn glyph(&self, c: char) -> Result<GlyphId, PdfError> {
        glyph_of(&self.face, c)
    }

    /// Advance of `text` (after NFC) in em, i.e. times the font size gives points.
    pub fn width(&self, text: &str) -> Result<f32, PdfError> {
        let upem = f32::from(self.face.units_per_em());
        let mut sum = 0.0;
        for c in text.nfc() {
            let g = self.glyph(c)?;
            sum += f32::from(self.face.glyph_hor_advance(g).unwrap_or(0)) / upem;
        }
        Ok(sum)
    }

    /// Ascent in em.
    pub fn ascent(&self) -> f32 {
        f32::from(self.face.ascender()) / f32::from(self.face.units_per_em())
    }
}

/// The glyph for `c`. A character the font lacks is an error: drawing the
/// `.notdef` box in a signature would be a lie about the signer's name.
fn glyph_of(face: &Face<'_>, c: char) -> Result<GlyphId, PdfError> {
    match face.glyph_index(c) {
        Some(g) if g.0 != 0 => Ok(g),
        _ => Err(PdfError::UnsupportedChar(c)),
    }
}

fn pdf_name(s: &str) -> Object {
    Object::Name(s.as_bytes().to_vec())
}

/// [`subset_of`] for the regular face.
pub fn subset(text: &str) -> Result<(FontObjects, impl Fn(&str) -> Vec<u8>), PdfError> {
    subset_of(Weight::Regular, text)
}

/// Subset the font to `text` (NFC) and describe it. The encoder returns the
/// two-byte big-endian glyph ids *of the subset* for a string, as `Identity-H`
/// wants; `/W` and the ToUnicode CMap use the same ids.
pub fn subset_of(
    weight: Weight,
    text: &str,
) -> Result<(FontObjects, impl Fn(&str) -> Vec<u8>), PdfError> {
    let face = face(weight);
    let chars: BTreeSet<char> = text.nfc().collect();
    let mut remap = GlyphRemapper::new();
    let mut old_of: Vec<(char, u16)> = Vec::new();
    for &c in &chars {
        old_of.push((c, glyph_of(&face, c)?.0));
    }
    for &(_, old) in &old_of {
        remap.remap(old);
    }
    let new_of: HashMap<char, u16> = old_of
        .iter()
        .map(|&(c, old)| (c, remap.get(old).expect("remapped above")))
        .collect();
    let data = subsetter::subset(weight.data(), 0, &remap)
        .map_err(|e| PdfError::Internal(format!("font subset: {e}")))?;

    let digest = Sha256::digest(&data);
    let tag: String = digest[..6]
        .iter()
        .map(|b| char::from(b'A' + b % 26))
        .collect();
    let name = format!("{tag}+{}", weight.base_name());

    let upem = f32::from(face.units_per_em());
    let scale = |v: i16| (f32::from(v) * 1000.0 / upem).round() as i64;
    let widths: Vec<Object> = remap
        .remapped_gids()
        .map(|old| {
            let adv = face.glyph_hor_advance(GlyphId(old)).unwrap_or(0);
            Object::Integer((f32::from(adv) * 1000.0 / upem).round() as i64)
        })
        .collect();

    let bb = face.global_bounding_box();
    let descriptor = dictionary! {
        "Type" => "FontDescriptor",
        "FontName" => pdf_name(&name),
        "Flags" => 4,
        "FontBBox" => vec![
            Object::Integer(scale(bb.x_min)), Object::Integer(scale(bb.y_min)),
            Object::Integer(scale(bb.x_max)), Object::Integer(scale(bb.y_max)),
        ],
        "ItalicAngle" => 0,
        "Ascent" => scale(face.ascender()),
        "Descent" => scale(face.descender()),
        "CapHeight" => scale(face.capital_height().unwrap_or(face.ascender())),
        "StemV" => match weight {
            Weight::Regular => 80,
            Weight::SemiBold => 120,
        },
    };
    let descendant = dictionary! {
        "Type" => "Font",
        "Subtype" => "CIDFontType2",
        "BaseFont" => pdf_name(&name),
        "CIDSystemInfo" => dictionary! {
            "Registry" => Object::string_literal("Adobe"),
            "Ordering" => Object::string_literal("Identity"),
            "Supplement" => 0,
        },
        "CIDToGIDMap" => "Identity",
        "DW" => 1000,
        "W" => vec![Object::Integer(0), Object::Array(widths)],
    };
    let type0 = dictionary! {
        "Type" => "Font",
        "Subtype" => "Type0",
        "BaseFont" => pdf_name(&name),
        "Encoding" => "Identity-H",
    };

    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    z.write_all(&data).expect("write to a Vec");
    let packed = z.finish().expect("write to a Vec");
    let file2 = Stream::new(
        dictionary! { "Length1" => data.len() as i64, "Filter" => "FlateDecode" },
        packed,
    );
    // Compression is done here; lopdf must not compress it again.
    let mut file2 = file2;
    file2.allows_compression = false;

    // One character per glyph id in the CMap (the first, if two share a glyph).
    let mut by_gid: std::collections::BTreeMap<u16, char> = std::collections::BTreeMap::new();
    for (&c, &g) in &new_of {
        by_gid.entry(g).or_insert(c);
    }
    let entries: Vec<(u16, char)> = by_gid.into_iter().collect();
    let mut cmap = String::from(
        "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
         /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n\
         /CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n\
         1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n",
    );
    for chunk in entries.chunks(100) {
        cmap.push_str(&format!("{} beginbfchar\n", chunk.len()));
        for &(g, c) in chunk {
            let mut buf = [0u16; 2];
            let hex: String = c
                .encode_utf16(&mut buf)
                .iter()
                .map(|u| format!("{u:04X}"))
                .collect();
            cmap.push_str(&format!("<{g:04X}> <{hex}>\n"));
        }
        cmap.push_str("endbfchar\n");
    }
    cmap.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
    let to_unicode = Stream::new(Dictionary::new(), cmap.into_bytes());

    let encode = move |s: &str| -> Vec<u8> {
        // A character outside the subset has no glyph here: `.notdef` (0).
        s.nfc()
            .flat_map(|c| new_of.get(&c).copied().unwrap_or(0).to_be_bytes())
            .collect()
    };
    Ok((
        FontObjects {
            type0,
            descendant,
            descriptor,
            file2,
            to_unicode,
        },
        encode,
    ))
}
