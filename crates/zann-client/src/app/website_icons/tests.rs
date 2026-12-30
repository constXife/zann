use super::*;

#[test]
fn discovers_head_and_manifest_icons_relative_to_their_own_base() {
    let root = transport::root("https://example.com/").unwrap();
    let mut links = discovery::Links::page(
        &root,
        br#"
    <html><head><base href="/static/">
    <script>let s = '<link rel="icon" href="fake.png">'</script>
    <link rel="shortcut ICON" href="small.png" sizes="16x16">
    <link href='touch.png' rel=apple-touch-icon sizes="180x180">
    <link href="/meta/site.webmanifest" rel=manifest>
    <link rel="icon" href="https://other.example.com/private">
    </head><body><link rel="icon" href="ignored.png">"#,
    );
    let manifest = links.manifest.take().unwrap();
    links.include_manifest(
        &manifest,
        br#"{"icons":[{"sizes":"32x32 512x512","src":"large.png"},
        {"src":"/static/touch.png"},{"src":"http://example.com/insecure.png"}]}"#,
    );
    let urls = links.candidates(&root);
    assert_eq!(urls.len(), 4);
    assert!(urls.iter().any(|u| u.path() == "/meta/large.png"));
    assert!(urls.iter().any(|u| u.path() == "/static/small.png"));
    assert!(urls.iter().any(|u| u.path() == "/static/touch.png"));
}

#[test]
fn real_dimensions_override_link_order_and_duplicate_artwork() {
    use image::{ImageFormat, Rgba, RgbaImage};
    let make = |size, color| {
        let mut bytes = std::io::Cursor::new(Vec::new());
        RgbaImage::from_pixel(size, size, Rgba([color, 0, 0, 255]))
            .write_to(&mut bytes, ImageFormat::Png)
            .unwrap();
        raster::decode(bytes.get_ref()).unwrap()
    };
    let icons = raster::rank(vec![
        (0, make(32, 99)),
        (1, make(180, 200)),
        (2, make(512, 99)),
    ]);
    assert_eq!(
        icons.iter().map(|i| i.width).collect::<Vec<_>>(),
        [512, 180]
    );
    assert_eq!(
        icons.into_iter().next().unwrap().icon.into_rgba().len(),
        96 * 96 * 4
    );
    assert!(raster::decode(b"<html>").is_none());
}

#[tokio::test]
async fn cancelled_before_dispatch() {
    let (op, cancel) = SessionOperation::new(Instant::now() + Duration::from_secs(3));
    cancel.cancel();
    assert!(matches!(
        download("invalid", op).await,
        Err(IconError::Cancelled)
    ));
}
