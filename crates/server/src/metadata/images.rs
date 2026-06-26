//! Artwork download, caching, and on-serve resizing.
//!
//! Downloads are decoded once at cache time to record dimensions + a blurhash
//! placeholder; the original bytes are written to disk and re-served verbatim
//! (or resized on demand by the image route). All decoding goes through
//! `image::Limits` so a malformed/oversized image can't blow up memory
//! (decompression-bomb guard).

use std::io::Cursor;
use std::path::{Path, PathBuf};

use image::{DynamicImage, ImageReader};

/// Hard cap on a single downloaded artwork file (TMDB posters/backdrops are well
/// under this; the cap stops a hostile/broken CDN response from filling disk/RAM).
const MAX_DOWNLOAD_BYTES: usize = 25 * 1024 * 1024;
/// Decode guards: reject absurd dimensions and bound the decoder's allocation.
const MAX_DIM: u32 = 12_000;
const MAX_ALLOC: u64 = 512 * 1024 * 1024;
/// Blurhash is computed on a tiny thumbnail (the transform is averaging anyway).
const BLURHASH_MAX: u32 = 32;

/// A stored image: on-disk path plus the facts the DTO/route need.
#[derive(Debug, Clone)]
pub struct Stored {
    pub path: String,
    pub width: i64,
    pub height: i64,
    pub blurhash: Option<String>,
}

/// Decode with the bomb guards in place. Shared by cache-time + serve-time paths.
fn decode_guarded(bytes: &[u8]) -> anyhow::Result<DynamicImage> {
    let mut reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| anyhow::anyhow!("image format probe failed: {e}"))?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_DIM);
    limits.max_image_height = Some(MAX_DIM);
    limits.max_alloc = Some(MAX_ALLOC);
    reader.limits(limits);
    reader
        .decode()
        .map_err(|e| anyhow::anyhow!("image decode failed: {e}"))
}

/// Compute `(width, height, blurhash)` from encoded image bytes.
pub fn dims_and_blurhash(bytes: &[u8]) -> anyhow::Result<(i64, i64, Option<String>)> {
    let img = decode_guarded(bytes)?;
    let (w, h) = (img.width(), img.height());
    let blurhash = compute_blurhash(&img);
    Ok((w as i64, h as i64, blurhash))
}

fn compute_blurhash(img: &DynamicImage) -> Option<String> {
    let thumb = img.thumbnail(BLURHASH_MAX, BLURHASH_MAX);
    let (tw, th) = (thumb.width(), thumb.height());
    if tw == 0 || th == 0 {
        return None;
    }
    // More components on the longer axis, proportional (and capped) on the other
    // — a valid, visually-reasonable blurhash (exact match to Jellyfin's choice
    // isn't required; the string is an opaque placeholder).
    let (xc, yc) = if tw >= th {
        (
            4u32,
            ((4.0 * th as f64 / tw as f64).round() as u32).clamp(1, 9),
        )
    } else {
        (
            ((4.0 * tw as f64 / th as f64).round() as u32).clamp(1, 9),
            4u32,
        )
    };
    let rgba = thumb.to_rgba8();
    blurhash::encode(xc, yc, tw, th, rgba.as_raw()).ok()
}

/// Download `url`, validate + decode it, write the original bytes under
/// `dest_dir` as `<base_name>.<ext>`, and return the stored facts.
pub async fn download_and_store(
    client: &reqwest::Client,
    url: &str,
    dest_dir: &Path,
    base_name: &str,
) -> anyhow::Result<Stored> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("image download failed: {}", e.without_url()))?
        .error_for_status()
        .map_err(|e| anyhow::anyhow!("image download status: {}", e.without_url()))?;

    if let Some(len) = resp.content_length() {
        if len as usize > MAX_DOWNLOAD_BYTES {
            anyhow::bail!("image too large: {len} bytes");
        }
    }
    let ct = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    // Stream the body with a running byte budget rather than buffering it whole:
    // a server that omits Content-Length could otherwise feed us an unbounded
    // body before the size check ever ran.
    let mut resp = resp;
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| anyhow::anyhow!("image body read failed: {}", e.without_url()))?
    {
        if bytes.len() + chunk.len() > MAX_DOWNLOAD_BYTES {
            anyhow::bail!("image too large: exceeds {MAX_DOWNLOAD_BYTES} bytes");
        }
        bytes.extend_from_slice(&chunk);
    }

    let (w, h, blurhash) = dims_and_blurhash(&bytes)?;

    let ext = ext_for(ct.as_deref(), url);
    tokio::fs::create_dir_all(dest_dir).await?;
    let file = dest_dir.join(format!("{base_name}.{ext}"));
    tokio::fs::write(&file, &bytes).await?;

    Ok(Stored {
        path: file.to_string_lossy().into_owned(),
        width: w,
        height: h,
        blurhash,
    })
}

/// Resize encoded `bytes` to fit the requested box, re-encoding as JPEG (default)
/// or PNG (`format=png`). `fill_*` crops-to-fill; `max_*` fits-within. Returns the
/// encoded bytes and their content-type. With no resize dimension requested it
/// re-encodes at the original size.
pub fn resize_encode(
    bytes: &[u8],
    max_width: Option<u32>,
    max_height: Option<u32>,
    fill_width: Option<u32>,
    fill_height: Option<u32>,
    quality: Option<u8>,
    format: Option<&str>,
) -> anyhow::Result<(Vec<u8>, &'static str)> {
    let img = decode_guarded(bytes)?;

    let out = match (fill_width, fill_height) {
        (Some(fw), Some(fh)) if fw > 0 && fh > 0 => {
            img.resize_to_fill(fw, fh, image::imageops::FilterType::Lanczos3)
        }
        _ => {
            let w = max_width.filter(|v| *v > 0).unwrap_or(img.width());
            let h = max_height.filter(|v| *v > 0).unwrap_or(img.height());
            // Only shrink — never upscale a smaller cached original.
            if w < img.width() || h < img.height() {
                img.resize(w, h, image::imageops::FilterType::Lanczos3)
            } else {
                img
            }
        }
    };

    // We decode webp (TMDB rarely serves it) but only *encode* JPEG/PNG — the
    // image crate's webp encoder isn't dependable across versions, and clients
    // ask for JPEG by default. An explicit `format=webp` falls back to JPEG.
    let mut buf = Vec::new();
    let ctype = match format.map(|f| f.to_ascii_lowercase()).as_deref() {
        Some("png") => {
            out.write_to(&mut Cursor::new(&mut buf), image::ImageFormat::Png)?;
            "image/png"
        }
        _ => {
            let q = quality.unwrap_or(90).clamp(1, 100);
            let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, q);
            enc.encode_image(&out.to_rgb8())?;
            "image/jpeg"
        }
    };
    Ok((buf, ctype))
}

/// File extension for a downloaded image, from its content-type then URL.
fn ext_for(content_type: Option<&str>, url: &str) -> &'static str {
    match content_type.map(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    }) {
        Some(c) if c == "image/png" => return "png",
        Some(c) if c == "image/webp" => return "webp",
        Some(c) if c == "image/jpeg" || c == "image/jpg" => return "jpg",
        _ => {}
    }
    let lower = url.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "png"
    } else if lower.ends_with(".webp") {
        "webp"
    } else {
        "jpg"
    }
}

/// Content-type to serve for an already-cached file, inferred from its extension.
pub fn content_type_for_path(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else {
        "image/jpeg"
    }
}

/// The cache directory for one item's images: `<metadata_root>/<item_id>`.
pub fn item_dir(metadata_root: &str, item_id: &str) -> PathBuf {
    Path::new(metadata_root).join(item_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny solid-color PNG, encoded in-memory (no network).
    fn test_png(w: u32, h: u32) -> Vec<u8> {
        let mut img = image::RgbImage::new(w, h);
        for p in img.pixels_mut() {
            *p = image::Rgb([10, 120, 200]);
        }
        let dynimg = DynamicImage::ImageRgb8(img);
        let mut buf = Vec::new();
        dynimg
            .write_to(&mut Cursor::new(&mut buf), image::ImageFormat::Png)
            .unwrap();
        buf
    }

    #[test]
    fn dims_and_blurhash_from_png() {
        let png = test_png(100, 150);
        let (w, h, bh) = dims_and_blurhash(&png).unwrap();
        assert_eq!((w, h), (100, 150));
        let bh = bh.expect("a blurhash string");
        assert!(bh.len() >= 6, "blurhash looks valid: {bh}");
    }

    #[test]
    fn resize_only_shrinks() {
        let png = test_png(800, 1200);
        // maxWidth below original → shrinks.
        let (small, ct) = resize_encode(&png, Some(200), None, None, None, None, None).unwrap();
        assert_eq!(ct, "image/jpeg");
        let (sw, _sh) = dims_and_blurhash(&small).map(|(w, h, _)| (w, h)).unwrap();
        assert!(sw <= 200, "shrunk to <=200 wide, got {sw}");

        // maxWidth above original → not upscaled.
        let (same, _) = resize_encode(&png, Some(5000), None, None, None, None, None).unwrap();
        let (w, _, _) = dims_and_blurhash(&same).unwrap();
        assert_eq!(w, 800, "never upscales");
    }

    #[test]
    fn fill_crops_to_exact_box() {
        let png = test_png(800, 1200);
        let (filled, _) =
            resize_encode(&png, None, None, Some(100), Some(100), None, None).unwrap();
        let (w, h, _) = dims_and_blurhash(&filled).unwrap();
        assert_eq!((w, h), (100, 100), "fill crops to exact dims");
    }

    #[test]
    fn format_param_selects_encoder() {
        let png = test_png(64, 64);
        let (_, ct) = resize_encode(&png, Some(32), None, None, None, None, Some("png")).unwrap();
        assert_eq!(ct, "image/png");
        // Unsupported encode targets (webp) fall back to JPEG rather than erroring.
        let (_, ct) = resize_encode(&png, Some(32), None, None, None, None, Some("webp")).unwrap();
        assert_eq!(ct, "image/jpeg");
    }

    #[test]
    fn ext_inference() {
        assert_eq!(ext_for(Some("image/png"), "x"), "png");
        assert_eq!(ext_for(Some("image/jpeg; charset=binary"), "x"), "jpg");
        assert_eq!(ext_for(None, "https://x/y.webp"), "webp");
        assert_eq!(ext_for(None, "https://x/y"), "jpg");
    }
}
