use super::*;
use cosmic::iced::{
    advanced::{layout, renderer::Headless, widget::Tree, Layout},
    futures::executor::block_on,
    Font, Pixels, Renderer, Size,
};

#[test]
fn copy_icons_share_a_column_across_fields_and_feedback_states() {
    let renderer = block_on(Renderer::new(
        Font::default(),
        Pixels(14.0),
        Some("tiny-skia"),
    ))
    .expect("headless renderer");

    // Copy (or its checkmark) is the last 16 px icon, anchored on the trailing edge.
    fn last_icon(layout: Layout<'_>) -> Option<f32> {
        let nested = layout.children().filter_map(last_icon).next_back();
        if nested.is_some() {
            return nested;
        }
        if layout.bounds().size() == Size::new(16.0, 16.0) {
            return Some(layout.bounds().center_x());
        }
        None
    }
    let code = TotpParams::new("JBSWY3DPEHPK3PXP");
    for width in [380.0, 560.0, super::super::DETAIL_CONTENT_MAX] {
        let copy_x = |mut view: Element<'_, Message>| {
            let mut tree = Tree::new(view.as_widget());
            let limits = layout::Limits::new(Size::ZERO, Size::new(width, 4000.0));
            let node = view.as_widget_mut().layout(&mut tree, &renderer, &limits);
            last_icon(Layout::new(&node)).expect("copy icon")
        };
        let mut field = Field {
            website_url: None,
            key: "username".into(),
            label: "Username".into(),
            value: "example".into(),
            format: FieldFormat::Text,
            masked: false,
            multiline: false,
            revealed: false,
            totp: None,
        };
        let expected = copy_x(field_view(
            0,
            &field,
            true,
            false,
            (2026, 12),
            width >= 420.,
            false,
        ));
        field.website_url = Some("https://example.com/".into());
        assert_eq!(
            copy_x(field_view(
                0,
                &field,
                true,
                false,
                (2026, 12),
                width >= 420.,
                false
            )),
            expected
        );
        field.website_url = None;
        field.masked = true;
        assert_eq!(field.value_for_display(true, true), "example");
        assert_eq!(field.value_for_display(false, true), MASKED_VALUE);
        assert_eq!(field.value_for_display(true, false), MASKED_VALUE);
        for copied in [false, true] {
            for (masked, revealed) in [(false, false), (true, false), (true, true)] {
                field.masked = masked;
                field.revealed = revealed;
                field.value = "long value ".repeat(20);
                let x = copy_x(field_view(
                    0,
                    &field,
                    true,
                    copied,
                    (2026, 12),
                    width >= 420.,
                    false,
                ));
                assert_eq!(
                    x, expected,
                    "width={width}, masked={masked}, revealed={revealed}"
                );
            }
            assert_eq!(
                copy_x(totp_view(1, "Code", &code, copied, true, width >= 420.)),
                expected
            );
        }
    }
}

#[test]
fn browser_action_is_limited_to_projected_websites() {
    let payload = r#"{"v":1,"typeId":"login","fields":{
        "url":{"kind":"url","value":"https://example.com/login"},
        "notes":{"kind":"text","value":"https://example.com/"},
        "unsafe":{"kind":"url","value":"file:///tmp/example"},
        "password":{"kind":"password","value":"https://example.com/"}
    }}"#;
    let fields = Detail::fields(project_item_fields(payload).unwrap());
    assert_eq!(
        fields
            .iter()
            .filter_map(|f| f.website_url.as_deref())
            .collect::<Vec<_>>(),
        vec!["https://example.com/login"]
    );
}
