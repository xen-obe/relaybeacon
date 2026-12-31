#!/usr/bin/env bash
set -euo pipefail

if [[ $(uname -s) != Linux ]]; then
    echo '请在目标架构的 Linux 上构建。' >&2
    exit 1
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
python=${PYTHON:-python3}
export PYTHONDONTWRITEBYTECODE=1
"$python" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else "需要 Python 3.11+")'
if ! "$python" -m PyInstaller --version; then
    echo "请在构建虚拟环境中安装 PyInstaller：$python -m pip install 'pyinstaller>=6,<7'" >&2
    exit 1
fi

dist=${DIST_DIR:-"$repo/dist"}
mkdir -p -- "$dist"
dist=$(cd -- "$dist" && pwd -P)
work=$(mktemp -d "$dist/.build-linux.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
name="relay-beacon-linux-$(uname -m)"
bundle="$work/$name"
export PYINSTALLER_CONFIG_DIR="$work/cache"
"$python" -m PyInstaller --noconfirm --clean --onefile --name relay-beacon \
    --noupx \
    --paths "$repo" --specpath "$work" --workpath "$work/build" \
    --distpath "$work/bin" "$repo/packaging/launcher.py"

install -d -m 755 "$bundle"
install -m 755 "$work/bin/relay-beacon" "$bundle/"
install -m 644 "$repo/packaging/linux/README.md" "$repo/LICENSE" \
    "$repo/config.example.json" "$repo/config.manager.example.json" "$bundle/"
tar -C "$work" --owner=0 --group=0 --numeric-owner -czf "$work/$name.tar.gz" "$name"
mv -- "$work/$name.tar.gz" "$dist/$name.tar.gz"
(
    cd -- "$dist"
    sha256sum "$name.tar.gz" > "$name.tar.gz.sha256"
)
printf '已生成 %s\n' "$dist/$name.tar.gz"
printf '请复验实际压缩包：%s %s %s\n' "$python" "$repo/packaging/smoke.py" "$dist/$name.tar.gz"
