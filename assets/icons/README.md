# Product icons

[Keyhole](keyhole/zann.svg) is the unified Emerald mark used across COSMIC, the
browser extension, and the UX gallery.

- [keyhole/app-icon.svg](keyhole/app-icon.svg) — Emerald tile app icon rendered
  into `32x32.png`…`icon.png` for desktop launchers, docks, and the browser
  extension.
- [keyhole/zann.svg](keyhole/zann.svg) — bare theme-aware mark rendered into
  `light.png` and `dark.png` for in-window branding.
- [keyhole/zann-symbolic.svg](keyhole/zann-symbolic.svg) — monochrome symbolic
  SVG tuned for 16–22px system tray rendering (`com.rlyeh.zann.Cosmic-symbolic`),
  also bundled into the macOS app as its menu bar icon.
- [AppIcon.icon](../../apps/apple/Zann/AppIcon.icon/icon.json) — Icon Composer
  source of the macOS app icon: the same tile gradient and mark as `app-icon.svg`,
  while macOS draws the tile shape. Keep both in step when the mark changes.

Regenerate all derived PNGs with `bash assets/icons/keyhole/render.sh` (requires
`rsvg-convert`).
