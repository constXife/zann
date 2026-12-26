#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
for pair in 32:32x32 64:64x64 128:128x128 256:128x128@2x 512:icon; do
    rsvg-convert -w "${pair%:*}" -o "${pair#*:}.png" app-icon.svg
done
# Standalone renderers do not evaluate the CSS media query.
rsvg-convert -w 128 -o light.png zann.svg
sed '/@media/d; /^    }/d' zann.svg | rsvg-convert -w 128 -o dark.png
