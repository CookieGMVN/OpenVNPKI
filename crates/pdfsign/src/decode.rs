//! Stream decoding for the scan, done the way lopdf 0.48 does it.
//!
//! Only what xref streams and object streams use in practice: no filter, or
//! one `/FlateDecode` with an optional PNG predictor. Anything else is refused,
//! so the scan never guesses at bytes lopdf would read differently.

use crate::PdfError;
use flate2::read::{DeflateDecoder, ZlibDecoder};
use std::io::Read;

/// Longest predictor row accepted; real xref and object streams use a few bytes.
const MAX_ROW: usize = 1 << 20;

/// The `/DecodeParms` entries lopdf reads, each only when it is an integer.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Parms {
    pub predictor: Option<i64>,
    pub columns: Option<i64>,
    pub colors: Option<i64>,
    pub bits: Option<i64>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Png {
    bytes_per_row: usize,
    bytes_per_pixel: usize,
}

impl Png {
    pub fn bytes_per_row(&self) -> usize {
        self.bytes_per_row
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Plan {
    /// The stream's bytes as they are.
    Raw,
    Flate(Option<Png>),
}

/// The decoding lopdf applies. `names` is `None` when `/Filter` is absent or
/// is not a name or an array of names (lopdf then reads the raw bytes).
pub(crate) fn plan(names: Option<&[&[u8]]>, parms: Option<Parms>) -> Result<Plan, PdfError> {
    let names = match names {
        None | Some([]) => return Ok(Plan::Raw),
        Some(n) => n,
    };
    let [f] = names else {
        return Err(PdfError::BrokenXref);
    };
    if *f != b"FlateDecode" && *f != b"Fl" {
        return Err(PdfError::BrokenXref);
    }
    let Some(p) = parms else {
        return Ok(Plan::Flate(None));
    };
    match p.predictor.unwrap_or(1) {
        // TIFF predictor: not used by xref or object streams.
        2 => Err(PdfError::BrokenXref),
        10..=15 => {
            let sample = |v: Option<i64>, d: i64| v.unwrap_or(d).max(1) as usize;
            let (columns, colors, bits) =
                (sample(p.columns, 1), sample(p.colors, 1), sample(p.bits, 8));
            let row_bits = columns
                .checked_mul(colors)
                .and_then(|n| n.checked_mul(bits))
                .ok_or(PdfError::BrokenXref)?;
            let bytes_per_row = row_bits.div_ceil(8);
            if bytes_per_row > MAX_ROW {
                return Err(PdfError::BrokenXref);
            }
            Ok(Plan::Flate(Some(Png {
                bytes_per_row,
                bytes_per_pixel: (colors * bits).div_ceil(8),
            })))
        }
        _ => Ok(Plan::Flate(None)),
    }
}

/// lopdf's FlateDecode: zlib, keeping what decoded before an error, and raw
/// deflate after the 2-byte header when zlib gave nothing. Returns at most
/// `max + 1` bytes, so a result longer than `max` means "over the limit".
pub(crate) fn inflate(input: &[u8], max: usize) -> Vec<u8> {
    let cap = (max as u64).saturating_add(1);
    let mut out = Vec::new();
    if input.is_empty() {
        return out;
    }
    if ZlibDecoder::new(input)
        .take(cap)
        .read_to_end(&mut out)
        .is_err()
        && out.is_empty()
        && input.len() > 2
    {
        let _ = DeflateDecoder::new(&input[2..])
            .take(cap)
            .read_to_end(&mut out);
    }
    out
}

/// Undoes PNG predictors (lopdf's `png::decode_frame`). `None` where lopdf fails.
pub(crate) fn unpredict(data: &[u8], png: Png) -> Option<Vec<u8>> {
    if data.is_empty() {
        return Some(Vec::new());
    }
    let row = png.bytes_per_row;
    if row > data.len() - 1 {
        return None;
    }
    let bpp = png.bytes_per_pixel.min(row);
    let mut prev = vec![0u8; row];
    let mut out = Vec::with_capacity(data.len() / (row + 1) * row);
    let mut pos = 0;
    while pos < data.len() {
        let kind = data[pos];
        let cur = data.get(pos + 1..pos + 1 + row)?;
        pos += 1 + row;
        let start = out.len();
        out.extend_from_slice(cur);
        let c = &mut out[start..];
        match kind {
            0 => {}
            1 => {
                for i in bpp..row {
                    c[i] = c[i].wrapping_add(c[i - bpp]);
                }
            }
            2 => {
                for i in 0..row {
                    c[i] = c[i].wrapping_add(prev[i]);
                }
            }
            3 => {
                for i in 0..row {
                    let left = if i >= bpp { i16::from(c[i - bpp]) } else { 0 };
                    c[i] = c[i].wrapping_add(((left + i16::from(prev[i])) / 2) as u8);
                }
            }
            4 => {
                for i in 0..row {
                    let (left, upleft) = if i >= bpp {
                        (c[i - bpp], prev[i - bpp])
                    } else {
                        (0, 0)
                    };
                    c[i] = c[i].wrapping_add(paeth(left, prev[i], upleft));
                }
            }
            _ => return None,
        }
        prev.copy_from_slice(c);
    }
    Some(out)
}

fn paeth(left: u8, above: u8, upleft: u8) -> u8 {
    let (a, b, c) = (i16::from(left), i16::from(above), i16::from(upleft));
    let p = a + b - c;
    let (pa, pb, pc) = ((p - a).abs(), (p - b).abs(), (p - c).abs());
    if pa <= pb && pa <= pc {
        left
    } else if pb <= pc {
        above
    } else {
        upleft
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn inflate_caps_and_keeps_partial_output() {
        let z = zlib(&[7u8; 1000]);
        assert_eq!(inflate(&z, 5000).len(), 1000);
        assert_eq!(inflate(&z, 10).len(), 11);
        // Truncated input: what decoded so far is kept, as lopdf does.
        assert!(inflate(&z[..z.len() - 4], 5000).len() <= 1000);
        assert!(inflate(b"", 10).is_empty());
    }

    #[test]
    fn png_up_rows() {
        let png = Png {
            bytes_per_row: 3,
            bytes_per_pixel: 1,
        };
        let data = [2, 1, 2, 3, 2, 1, 1, 1];
        assert_eq!(unpredict(&data, png), Some(vec![1, 2, 3, 2, 3, 4]));
        // A partial row or an unknown row type fails, as in lopdf.
        assert_eq!(unpredict(&data[..6], png), None);
        assert_eq!(unpredict(&[9, 0, 0, 0], png), None);
    }

    #[test]
    fn plans() {
        let flate: &[&[u8]] = &[b"FlateDecode"];
        assert!(matches!(plan(None, None), Ok(Plan::Raw)));
        assert!(matches!(plan(Some(flate), None), Ok(Plan::Flate(None))));
        let p = Parms {
            predictor: Some(12),
            columns: Some(5),
            ..Default::default()
        };
        assert!(
            matches!(plan(Some(flate), Some(p)), Ok(Plan::Flate(Some(r))) if r.bytes_per_row() == 5)
        );
        let tiff = Parms {
            predictor: Some(2),
            ..Default::default()
        };
        assert_eq!(
            plan(Some(flate), Some(tiff)).err(),
            Some(PdfError::BrokenXref)
        );
        let lzw: &[&[u8]] = &[b"LZWDecode"];
        assert_eq!(plan(Some(lzw), None).err(), Some(PdfError::BrokenXref));
        let two: &[&[u8]] = &[b"FlateDecode", b"FlateDecode"];
        assert_eq!(plan(Some(two), None).err(), Some(PdfError::BrokenXref));
    }
}
