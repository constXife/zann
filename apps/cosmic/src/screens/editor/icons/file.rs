//! Read only the chosen local file. Metadata and paths never enter the draft.
use crate::i18n::t;
use image::{ImageDecoder, ImageFormat, ImageReader, RgbaImage};
use std::{
    io::{Cursor, Read},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use zann_client::app::local::{item_icon_thumbnail, WebsiteIcon};

const MAX_BYTES: u64 = 10_000_000;

fn dimensions(w: u32, h: u32) -> Result<(), String> {
    if w.min(h) == 0 || u64::from(w) * u64::from(h) > 40_000_000 {
        Err(t("create.iconLimits"))
    } else {
        Ok(())
    }
}
fn failed(e: impl std::fmt::Display) -> String {
    format!("{} ({e})", t("create.iconReadFailed"))
}

pub(super) fn read(path: &Path) -> Result<WebsiteIcon, String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .map_err(failed)?;
    let meta = file.metadata().map_err(failed)?;
    if !meta.is_file() || !(1..=MAX_BYTES).contains(&meta.len()) {
        return Err(t("create.iconLimits"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() as u64 != meta.len() {
        return Err(t("create.iconLimits"));
    }
    let rgba = match image::guess_format(&bytes) {
        Ok(format @ (ImageFormat::Png | ImageFormat::Jpeg)) => {
            let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
            let mut limits = image::Limits::default();
            limits.max_alloc = Some(320_000_000);
            reader.limits(limits);
            let mut decoder = reader.into_decoder().map_err(failed)?;
            let (w, h) = decoder.dimensions();
            dimensions(w, h)?;
            let orientation = decoder.orientation().map_err(failed)?;
            let mut image = image::DynamicImage::from_decoder(decoder).map_err(failed)?;
            image.apply_orientation(orientation);
            image.into_rgba8()
        }
        _ if bytes.get(4..8) == Some(b"ftyp")
            && matches!(bytes.get(8..12), Some(b"heic" | b"heix" | b"mif1")) =>
        {
            heic(&bytes)?
        }
        _ => return Err(t("create.iconLimits")),
    };
    item_icon_thumbnail(rgba).ok_or_else(|| t("create.iconReadFailed"))
}

fn heic(bytes: &[u8]) -> Result<RgbaImage, String> {
    use libheif_rs::{ColorSpace, HeifContext, LibHeif, RgbChroma};
    let lib = LibHeif::new_checked().map_err(failed)?;
    let mut context = HeifContext::read_from_bytes(bytes).map_err(failed)?;
    context.set_max_decoding_threads(2);
    let handle = context.primary_image_handle().map_err(failed)?;
    dimensions(handle.width(), handle.height())?;
    let image = lib
        .decode(&handle, ColorSpace::Rgb(RgbChroma::Rgba), None)
        .map_err(failed)?;
    let plane = image
        .planes()
        .interleaved
        .ok_or_else(|| t("create.iconReadFailed"))?;
    dimensions(plane.width, plane.height)?;
    let row = 4 * plane.width as usize;
    if plane.stride < row {
        return Err(t("create.iconReadFailed"));
    }
    let pixels = plane
        .data
        .chunks_exact(plane.stride)
        .take(plane.height as usize)
        .flat_map(|line| line[..row].iter().copied())
        .collect();
    RgbaImage::from_raw(plane.width, plane.height, pixels).ok_or_else(|| t("create.iconReadFailed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_file_import_centers_non_square_image() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("icon.png");
        RgbaImage::from_pixel(64, 32, image::Rgba([255, 0, 0, 255]))
            .save(&path)
            .unwrap();
        let icon = read(&path).unwrap().icon.into_rgba();
        assert_eq!(icon[3], 0);
        assert_eq!(icon[(48 * 96 + 48) * 4 + 3], 255);
        let jpeg = dir.path().join("test.jpg");
        image::RgbImage::new(48, 48).save(&jpeg).unwrap();
        assert!(read(&jpeg).is_ok());
        assert!(dimensions(10001, 4000).is_err());
        std::fs::File::create(&path)
            .unwrap()
            .set_len(MAX_BYTES + 1)
            .unwrap();
        assert!(read(&path).is_err());
    }
}
