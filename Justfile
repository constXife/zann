set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    just server-lint
    just server-test

pg_test_url := "postgres://zann:zann@127.0.0.1:5433/zann"

fmt:
    cargo fmt --check

clippy:
    cargo clippy --all-targets -- -D warnings

audit:
    cargo audit

check: fmt clippy
    cargo test

# Validate client-layer ownership, dependency direction and temporary exceptions.
architecture-check:
    ./scripts/check-client-architecture.sh

fast-test:
    cargo test

# ==========================================
# E2E
# ==========================================

e2e: e2e-cli

e2e-cli:
    cargo test -p zann-cli --test e2e -- --nocapture
# COSMIC client (apps/cosmic): automatically enters `nix develop .#cosmic` on NixOS.
cosmic-run *args:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "${ZANN_COSMIC_SHELL:-}" != "1" ] && [ -f /etc/NIXOS ] && command -v nix >/dev/null; then
        exec nix develop .#cosmic -c just cosmic-run {{args}}
    fi
    cd apps/cosmic && cargo run {{args}}

cosmic-build:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "${ZANN_COSMIC_SHELL:-}" != "1" ] && [ -f /etc/NIXOS ] && command -v nix >/dev/null; then
        exec nix develop .#cosmic -c just cosmic-build
    fi
    cd apps/cosmic && cargo build --release

cosmic-test:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "${ZANN_COSMIC_SHELL:-}" != "1" ] && [ -f /etc/NIXOS ] && command -v nix >/dev/null; then
        exec nix develop .#cosmic -c just cosmic-test
    fi
    cd apps/cosmic && cargo test

# Build the current checkout and install the Release app for Finder and the Dock.
[working-directory: 'apps/apple']
macos-install:
    ./ZannCoreKit/build-xcframework.sh release
    xcodegen --spec project.yml
    xcodebuild -quiet -project Zann.xcodeproj -scheme Zann -configuration Release -destination 'platform=macOS,arch=arm64' -derivedDataPath build/macos-install build
    bash install-macos.sh build/macos-install/Build/Products/Release/Zann.app

# Install into ~/.local so the COSMIC launcher can start it like any other app
cosmic-install:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "${ZANN_COSMIC_SHELL:-}" != "1" ] && [ -f /etc/NIXOS ] && command -v nix >/dev/null; then
        exec nix develop .#cosmic -c just cosmic-install
    fi
    cd apps/cosmic && cargo build --release && cd ../..
    install -Dm755 apps/cosmic/target/release/zann-cosmic "$HOME/.local/libexec/zann-cosmic"
    # winit dlopens libwayland at startup, so a bare Exec= from the launcher
    # dies with NoWaylandLib on NixOS, where nothing is in a global lib dir.
    # Bake in the library path of the shell that built it.
    {
      echo '#!/usr/bin/env bash'
      if [ -n "${LD_LIBRARY_PATH:-}" ]; then
        echo "export LD_LIBRARY_PATH=\"$LD_LIBRARY_PATH\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}\""
      fi
      echo 'exec "$HOME/.local/libexec/zann-cosmic" "$@"'
    } > "$HOME/.local/bin/zann-cosmic"
    chmod 755 "$HOME/.local/bin/zann-cosmic"
    # Shared product icons have one owner outside every client shell.
    for pair in 32:32x32 64:64x64 128:128x128 256:128x128@2x 512:icon; do
      size="${pair%%:*}"; src="${pair##*:}"
      install -Dm644 "assets/icons/keyhole/${src}.png" \
        "$HOME/.local/share/icons/hicolor/${size}x${size}/apps/com.rlyeh.zann.Cosmic.png"
    done
    install -Dm644 "assets/icons/keyhole/app-icon.svg" \
      "$HOME/.local/share/icons/hicolor/scalable/apps/com.rlyeh.zann.Cosmic.svg"
    install -Dm644 "assets/icons/keyhole/zann-symbolic.svg" \
      "$HOME/.local/share/icons/hicolor/scalable/apps/com.rlyeh.zann.Cosmic-symbolic.svg"
    install -Dm644 "assets/icons/keyhole/zann-symbolic.svg" \
      "$HOME/.local/share/icons/hicolor/scalable/status/com.rlyeh.zann.Cosmic-symbolic.svg"
    install -d "$HOME/.local/share/applications"
    sed "s|^Exec=zann-cosmic$|Exec=$HOME/.local/bin/zann-cosmic|" \
      apps/cosmic/data/com.rlyeh.zann.Cosmic.desktop \
      > "$HOME/.local/share/applications/com.rlyeh.zann.Cosmic.desktop"
    command -v update-desktop-database >/dev/null && \
      update-desktop-database "$HOME/.local/share/applications" || true
    command -v gtk-update-icon-cache >/dev/null && \
      gtk-update-icon-cache -qtf "$HOME/.local/share/icons/hicolor" || true
    echo "installed: $HOME/.local/bin/zann-cosmic"

cosmic-uninstall:
    #!/usr/bin/env bash
    set -euo pipefail
    rm -f "$HOME/.local/bin/zann-cosmic" "$HOME/.local/libexec/zann-cosmic"
    rm -f "$HOME/.local/share/applications/com.rlyeh.zann.Cosmic.desktop"
    for size in 32 64 128 256 512; do
      rm -f "$HOME/.local/share/icons/hicolor/${size}x${size}/apps/com.rlyeh.zann.Cosmic.png"
    done
    rm -f "$HOME/.local/share/icons/hicolor/scalable/apps/com.rlyeh.zann.Cosmic.svg"
    rm -f "$HOME/.local/share/icons/hicolor/scalable/apps/com.rlyeh.zann.Cosmic-symbolic.svg"
    rm -f "$HOME/.local/share/icons/hicolor/scalable/status/com.rlyeh.zann.Cosmic-symbolic.svg"
    command -v update-desktop-database >/dev/null && \
      update-desktop-database "$HOME/.local/share/applications" || true
    command -v gtk-update-icon-cache >/dev/null && \
      gtk-update-icon-cache -qtf "$HOME/.local/share/icons/hicolor" || true
    echo "removed"

# Generate a private .env once, build the image, migrate Postgres and start the server.
# Select Podman explicitly with `just dev-up podman`.
dev-up engine='docker':
    ./scripts/dev-up.sh {{quote(engine)}}

db-up engine='docker':
    ./scripts/dev-up.sh {{quote(engine)}} db

db-down engine='docker':
    {{quote(engine)}} compose down

db-reset engine='docker':
    {{quote(engine)}} compose down -v

server-test-db:
    podman compose -p zann_test -f compose.test.yaml up -d db
    bash -euo pipefail -c 'set +e; TEST_DATABASE_URL={{pg_test_url}} RUST_TEST_THREADS=1 cargo test -p zann-server -p zann-integration-tests --features postgres-tests -- --test-threads=1; status=$?; set -e; podman compose -p zann_test -f compose.test.yaml down; exit $status'

server-create-db-pg db:
    DATABASE_URL={{db}} cargo run -p zann-db --features postgres --bin create_database

server-migrate-pg db:
    just server-create-db-pg {{db}}
    ZANN_CONFIG_PATH=config/ci.yaml ZANN_DB_URL={{db}} cargo run -p zann-server --bin zann-server -- migrate

server-test-pg db:
    just server-migrate-pg {{db}}
    ZANN_CONFIG_PATH=config/ci.yaml ZANN_DB_URL={{db}} TEST_DATABASE_URL={{db}} RUST_TEST_THREADS=1 cargo test -p zann-server --features postgres-tests -- --test-threads=1

test-db-down:
    podman compose -p zann_test -f compose.test.yaml down

server-lint:
    cargo fmt --check
    cargo clippy -p zann-server --all-targets -- -D warnings

server-test:
    just server-test-db

cli-build:
    cargo build -p zann-cli --release

cli-test:
    cargo test -p zann-cli

lint:
    just server-lint

test:
    just fast-test

full-test:
    just fast-test
    just server-test-db
    nix develop .#cosmic --command just cosmic-test

cli:
    just cli-build

# ==========================================
# Loadtest (k6)
# ==========================================

k6 scenario='baseline_normal' +args='':
    K6_SCENARIO={{scenario}} ./loadtest/run_scenario.sh {{args}} run loadtest/k6/runner.js

k6-scenario +args='':
    ./loadtest/run_scenario.sh {{args}} run loadtest/k6/runner.js
