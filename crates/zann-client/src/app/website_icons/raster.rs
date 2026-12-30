use super::{ItemIcon, WebsiteIcon};
use image::{imageops, ImageFormat, ImageReader, Limits, RgbaImage};
use std::{cmp::Reverse, io::Cursor};

pub(super) fn decode(bytes: &[u8]) -> Option<WebsiteIcon> {
    let format = image::guess_format(bytes).ok()?;
    if !matches!(
        format,
        ImageFormat::Png
            | ImageFormat::Ico
            | ImageFormat::WebP
            | ImageFormat::Jpeg
            | ImageFormat::Gif
    ) {
        return None;
    }
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(2048);
    limits.max_image_height = Some(2048);
    limits.max_alloc = Some(32 * 1024 * 1024);
    reader.limits(limits);
    let source = reader.decode().ok()?.into_rgba8();
    let (width, height) = source.dimensions();
    if width.min(height) < 8 || width.max(height) > 3 * width.min(height) {
        return None;
    }
    thumbnail(source)
}

/// Render a decoded, bounded local image or a validated website candidate.
pub fn thumbnail(mut source: RgbaImage) -> Option<WebsiteIcon> {
    let (width, height) = source.dimensions();
    if width.min(height) == 0 || u64::from(width) * u64::from(height) > 40_000_000 {
        return None;
    }
    // Filter in premultiplied color to avoid dark fringes on transparent logos.
    for pixel in source.pixels_mut() {
        let alpha = u16::from(pixel[3]);
        for c in &mut pixel.0[..3] {
            *c = ((u16::from(*c) * alpha + 127) / 255) as u8;
        }
    }
    let side = ItemIcon::SIDE;
    let scale = |d: u32| (d * side + width.max(height) / 2) / width.max(height);
    let (w, h) = (scale(width).max(1), scale(height).max(1));
    let mut small = imageops::resize(&source, w, h, imageops::FilterType::Lanczos3);
    if !small.pixels().any(|p| p[3] > 0) {
        return None;
    }
    for pixel in small.pixels_mut() {
        let alpha = u32::from(pixel[3]);
        if alpha > 0 {
            for c in &mut pixel.0[..3] {
                *c = ((u32::from(*c) * 255 + alpha / 2) / alpha).min(255) as u8;
            }
        }
    }
    let mut square = RgbaImage::new(side, side);
    imageops::replace(
        &mut square,
        &small,
        ((side - w) / 2).into(),
        ((side - h) / 2).into(),
    );
    Some(WebsiteIcon {
        icon: ItemIcon::from_rgba(square.into_raw())?,
        width,
        height,
    })
}

pub(super) fn rank(mut icons: Vec<(usize, WebsiteIcon)>) -> Vec<WebsiteIcon> {
    icons.sort_by_key(|(index, icon)| {
        (
            Reverse(icon.width.min(icon.height)),
            icon.width.abs_diff(icon.height),
            *index,
        )
    });
    let mut unique = Vec::new();
    for (_, candidate) in icons {
        if !unique
            .iter()
            .any(|other: &WebsiteIcon| other.icon == candidate.icon)
        {
            unique.push(candidate);
        }
    }
    unique
}
