#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd -P)"
destination="${1:-$root/build/macos}"
run="${2:-}"
if [[ "$run" != "" && "$run" != "--run" ]]; then
    echo "Usage: macos/build-app.sh [output-directory] [--run]" >&2
    exit 2
fi
mkdir -p "$destination"
destination="$(cd "$destination" && pwd -P)"
stage="$(mktemp -d "$destination/.build.XXXXXXXX")"
trap 'rm -rf "$stage"' EXIT

# Use a relocatable, already installed CPython build. Finder launches the
# bundled copy with isolated imports and a fixed executable search path.
if [[ -n "${VPNCTL_PYTHON:-}" ]]; then
    python="$VPNCTL_PYTHON"
else
    python="$(uv python find --system --managed-python 3.12)"
fi
runtime="$("$python" -I -B -c 'import pathlib,sys; print(pathlib.Path(sys.executable).resolve().parents[1])')"
"$python" -I -B -c 'import sys; assert sys.version_info[:2] == (3,12)'
if [[ ! -f "$runtime/BUILD" ]]; then
    echo "Set VPNCTL_PYTHON to an installed Python 3.12 from python-build-standalone." >&2
    exit 2
fi

app="$stage/vpnctl.app"
contents="$app/Contents"
resources="$contents/Resources"
target="$resources/Runtime"
mkdir -p "$contents/MacOS" "$target/bin" "$target/lib"
cp "$root/macos/Info.plist" "$contents/Info.plist"
cp "$runtime/bin/python3.12" "$target/bin/python3.12"
rsync -a \
    --exclude='__pycache__' --exclude='site-packages' --exclude='test' \
    --exclude='tests' --exclude='idlelib' --exclude='ensurepip' \
    --exclude='tkinter' --exclude='turtledemo' --exclude='config-*' \
    "$runtime/lib/python3.12" "$target/lib/"
if [[ -d "$runtime/share/licenses" ]]; then
    ditto "$runtime/share/licenses" "$target/share/licenses"
fi
if [[ -f "$target/lib/python3.12/LICENSE.txt" ]]; then
    cp "$target/lib/python3.12/LICENSE.txt" "$resources/Python-LICENSE.txt"
fi
cp "$root/LICENSE" "$resources/LICENSE"
uv pip install --python "$python" --target "$target/lib/python3.12/site-packages" "$root"
find "$target" -type d -name __pycache__ -prune -exec rm -rf {} +
rm -f "$target/lib/python3.12/site-packages/.lock"

cat > "$resources/vpnctl-cli" <<'CLI'
#!/bin/sh
set -eu
resource_dir="$(cd "$(dirname "$0")" && pwd -P)"
PATH="/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin"
export PATH
exec "$resource_dir/Runtime/bin/python3.12" -I -B -c 'from vpnctl.cli import main; main(prog_name="vpnctl")' "$@"
CLI
chmod 755 "$resources/vpnctl-cli"

arch="$(uname -m)"
cache="$destination/.swift-cache"
xcrun swiftc -O -target "$arch-apple-macos13.0" -module-cache-path "$cache" \
    "$root/macos/Bridge.swift" "$root/macos/App.swift" -o "$contents/MacOS/vpnctl"

"$resources/vpnctl-cli" --version
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"

if [[ -e "$destination/vpnctl.app" ]]; then
    backup="$stage/previous.app"
    mv "$destination/vpnctl.app" "$backup"
    if ! mv "$app" "$destination/vpnctl.app"; then
        mv "$backup" "$destination/vpnctl.app"
        exit 1
    fi
else
    mv "$app" "$destination/vpnctl.app"
fi
printf '%s\n' "$destination/vpnctl.app"
if [[ "$run" == --run ]]; then
    open "$destination/vpnctl.app"
fi
