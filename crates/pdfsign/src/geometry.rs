//! Where the visible signature box goes, in the page's default user space.

use crate::PdfError;

/// Minimum box size, as viewed, in points.
const MIN_W: f32 = 120.0;
const MIN_H: f32 = 36.0;

/// The site's box: points from the top-left of the page as viewed (after
/// `/Rotate`), y down. `page` is 1-based.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ViewedBox {
    pub page: u32,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

/// The widget and its appearance form, in default user space.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Placement {
    /// Widget `/Rect`: `[llx lly urx ury]`.
    pub rect: [f32; 4],
    /// Form `/BBox`: `[0 0 w h]`, the size as viewed.
    pub bbox: [f32; 4],
    /// Form `/Matrix`. PDF 12.5.5 transforms the BBox by it and fits the
    /// result to `rect`; the result is `rect` exactly, so nothing is squashed.
    pub matrix: [f32; 6],
    /// The visible page's width and height as viewed (after `/Rotate`).
    pub viewed: (f32, f32),
}

/// Place `b` on a page whose visible area (CropBox, or MediaBox) is
/// `visible` = `[llx lly urx ury]` and whose `/Rotate` is `rotate`.
pub fn place(b: &ViewedBox, visible: [f32; 4], rotate: i64) -> Result<Placement, PdfError> {
    let rot = rotate.rem_euclid(360);
    if rot % 90 != 0 {
        return Err(PdfError::BadBox("rotate is not a multiple of 90"));
    }
    let [llx, lly, urx, ury] = visible;
    let vals = [b.x, b.y, b.width, b.height, llx, lly, urx, ury];
    if vals.iter().any(|v| !v.is_finite()) {
        return Err(PdfError::BadBox("not a finite number"));
    }
    let (pw, ph) = (urx - llx, ury - lly);
    if pw <= 0.0 || ph <= 0.0 {
        return Err(PdfError::BadBox("the page has no visible area"));
    }
    // The page as viewed: width and height swap for 90 and 270.
    let (vw, vh) = if rot % 180 == 0 { (pw, ph) } else { (ph, pw) };
    if b.width < MIN_W || b.height < MIN_H {
        return Err(PdfError::BadBox("box smaller than 120 x 36 points"));
    }
    if b.x < 0.0 || b.y < 0.0 || b.x + b.width > vw || b.y + b.height > vh {
        return Err(PdfError::BadBox("box outside the visible page"));
    }
    let (u0, v0, w, h) = (b.x, b.y, b.width, b.height);
    // Viewed (u, v) back to default user space.
    let back = |u: f32, v: f32| -> (f32, f32) {
        match rot {
            0 => (llx + u, ury - v),
            90 => (llx + v, lly + u),
            180 => (urx - u, lly + v),
            _ => (urx - v, ury - u),
        }
    };
    let c1 = back(u0, v0);
    let c2 = back(u0 + w, v0 + h);
    let rect = [
        c1.0.min(c2.0),
        c1.1.min(c2.1),
        c1.0.max(c2.0),
        c1.1.max(c2.1),
    ];
    // Form space has y up; the viewed top-left corner is form (0, h). The
    // matrix is the linear part of `back` composed with that flip, with the
    // translation taken from where form (0, 0) lands.
    let matrix = match rot {
        0 => [1.0, 0.0, 0.0, 1.0, rect[0], rect[1]],
        90 => [0.0, 1.0, -1.0, 0.0, rect[2], rect[1]],
        180 => [-1.0, 0.0, 0.0, -1.0, rect[2], rect[3]],
        _ => [0.0, -1.0, 1.0, 0.0, rect[0], rect[3]],
    };
    Ok(Placement {
        rect,
        bbox: [0.0, 0.0, w, h],
        matrix,
        viewed: (vw, vh),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const VIS: [f32; 4] = [10.0, 20.0, 622.0, 812.0];

    /// Default user space to the page as viewed (independent of `place`).
    fn to_viewed(p: (f32, f32), vis: [f32; 4], rot: i64) -> (f32, f32) {
        let (x, y) = p;
        match rot {
            0 => (x - vis[0], vis[3] - y),
            90 => (y - vis[1], x - vis[0]),
            180 => (vis[2] - x, y - vis[1]),
            270 => (vis[3] - y, vis[2] - x),
            _ => unreachable!(),
        }
    }

    fn b() -> ViewedBox {
        ViewedBox {
            page: 1,
            x: 400.0,
            y: 500.0,
            width: 180.0,
            height: 60.0,
        }
    }

    #[test]
    fn viewed_box_maps_to_rect() {
        for rot in [0, 90, 180, 270] {
            let p = place(&b(), VIS, rot).unwrap();
            let (rw, rh) = (p.rect[2] - p.rect[0], p.rect[3] - p.rect[1]);
            if rot % 180 == 0 {
                assert_eq!((rw, rh), (180.0, 60.0));
            } else {
                assert_eq!((rw, rh), (60.0, 180.0));
            }
            assert_eq!(p.bbox, [0.0, 0.0, 180.0, 60.0]);
            // The rect's corners, viewed, are the viewed box's corners.
            let mut got: Vec<(f32, f32)> = [(0, 1), (2, 1), (0, 3), (2, 3)]
                .iter()
                .map(|&(i, j)| to_viewed((p.rect[i], p.rect[j]), VIS, rot))
                .collect();
            got.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let mut want = vec![
                (400.0, 500.0),
                (580.0, 500.0),
                (400.0, 560.0),
                (580.0, 560.0),
            ];
            want.sort_by(|a, b| a.partial_cmp(b).unwrap());
            for (g, w) in got.iter().zip(&want) {
                assert!(
                    (g.0 - w.0).abs() < 0.01 && (g.1 - w.1).abs() < 0.01,
                    "{rot}: {g:?} {w:?}"
                );
            }
            // The matrix puts the form's top-left at the viewed top-left, and
            // its x axis along the viewed x axis (text upright, reading right).
            let m = p.matrix;
            let ap = |x: f32, y: f32| (m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5]);
            let tl = to_viewed(ap(0.0, 60.0), VIS, rot);
            let tr = to_viewed(ap(180.0, 60.0), VIS, rot);
            let bl = to_viewed(ap(0.0, 0.0), VIS, rot);
            assert!(
                (tl.0 - 400.0).abs() < 0.01 && (tl.1 - 500.0).abs() < 0.01,
                "{rot}"
            );
            assert!(
                (tr.0 - 580.0).abs() < 0.01 && (tr.1 - 500.0).abs() < 0.01,
                "{rot}"
            );
            assert!(
                (bl.0 - 400.0).abs() < 0.01 && (bl.1 - 560.0).abs() < 0.01,
                "{rot}"
            );
        }
    }

    #[test]
    fn rotate_is_normalised() {
        let a = place(&b(), VIS, -90).unwrap();
        let c = place(&b(), VIS, 270).unwrap();
        assert_eq!(a, c);
        assert_eq!(
            place(&b(), VIS, 450).unwrap(),
            place(&b(), VIS, 90).unwrap()
        );
        assert!(matches!(
            place(&b(), VIS, 45),
            Err(crate::PdfError::BadBox(_))
        ));
    }

    #[test]
    fn box_outside_page_refused() {
        let mut v = b();
        v.x = 500.0; // 500 + 180 > 612
        assert!(matches!(place(&v, VIS, 0), Err(crate::PdfError::BadBox(_))));
        let mut v = b();
        v.y = 740.0; // 740 + 60 > 792
        assert!(matches!(place(&v, VIS, 0), Err(crate::PdfError::BadBox(_))));
        let mut v = b();
        v.x = -1.0;
        assert!(matches!(place(&v, VIS, 0), Err(crate::PdfError::BadBox(_))));
        let mut v = b();
        v.x = f32::NAN;
        assert!(matches!(place(&v, VIS, 0), Err(crate::PdfError::BadBox(_))));
        // Rotated, the viewed page is 792 wide and 612 tall.
        let v = ViewedBox {
            page: 1,
            x: 700.0,
            y: 500.0,
            width: 100.0,
            height: 50.0,
        };
        assert!(matches!(
            place(&v, VIS, 90),
            Err(crate::PdfError::BadBox(_))
        ));
    }

    #[test]
    fn box_too_small_refused() {
        let mut v = b();
        v.width = 119.0;
        assert!(matches!(place(&v, VIS, 0), Err(crate::PdfError::BadBox(_))));
        let mut v = b();
        v.height = 35.0;
        assert!(matches!(place(&v, VIS, 0), Err(crate::PdfError::BadBox(_))));
        let mut v = b();
        v.width = 120.0;
        v.height = 36.0;
        assert!(place(&v, VIS, 0).is_ok());
    }
}
