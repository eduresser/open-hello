#!/usr/bin/env bash
# usage: scripts/package.sh VERSION [--skip-build]
set -euo pipefail

VERSION="${1:?usage: scripts/package.sh VERSION [--skip-build]}"
VERSION="${VERSION#v}"
SKIP_BUILD=0
[ "${2:-}" = "--skip-build" ] && SKIP_BUILD=1

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE="$REPO/dist/stage"
T="${CARGO_TARGET_DIR:-$REPO/target}/release"

DEPS_MIRROR=https://github.com/eduresser/open-hello/releases/download/deps-1
ORT_VERSION=1.31.0
ORT_FILE=microsoft.ml.onnxruntime.$ORT_VERSION.nupkg
ORT_URL=https://api.nuget.org/v3-flatcontainer/microsoft.ml.onnxruntime/$ORT_VERSION/$ORT_FILE
ORT_SHA256=7e35fdb4f5adb62f01e60798e2e5ed05108f5fbbe1cca03fbcc37903cf7c5e3b
YUNET_FILE=face_detection_yunet_2023mar.onnx
YUNET_URL=https://github.com/opencv/opencv_zoo/raw/main/models/face_detection_yunet/$YUNET_FILE
YUNET_SHA256=8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4
AURAFACE_FILE=glintr100.onnx
AURAFACE_URL=https://huggingface.co/fal/AuraFace-v1/resolve/main/$AURAFACE_FILE
AURAFACE_SHA256=a7933ea5330113b01c9b60351d8f4c33003f145d8470ac5f0e52ee2effe25c60

command -v nfpm >/dev/null 2>&1 || { echo "nfpm not found: https://nfpm.goreleaser.com/install/" >&2; exit 1; }

fetch_verified() {
  local sha="$1" dest="$2" url
  shift 2
  if [ -f "$dest" ] && [ "$(sha256sum "$dest" | cut -d' ' -f1)" = "$sha" ]; then return; fi
  for url in "$@"; do
    if curl -fL --retry 3 -o "$dest.part" "$url" && [ "$(sha256sum "$dest.part" | cut -d' ' -f1)" = "$sha" ]; then
      mv "$dest.part" "$dest"
      return
    fi
    echo "no file with sha256 $sha at $url" >&2
  done
  rm -f "$dest.part"
  exit 1
}

if [ "$SKIP_BUILD" = 0 ]; then
  cargo build --release --locked --manifest-path "$REPO/Cargo.toml" \
    -p openhellod -p openhello-cli -p sensor-adapter-ir -p engine-adapter-face -p storage-adapter-templates \
    -p openhello-keyd -p openhello-pkcs11 -p openhello-pam -p openhello-gui
fi

mkdir -p "$REPO/dist/cache"
rm -rf "$STAGE"
mkdir -p "$STAGE/models" "$STAGE/onnxruntime"

for file in openhellod openhello-admin openhello-keyd openhello-cli openhello-gui openhello-calibrate \
  libpam_openhello.so libopenhello_pkcs11.so libsensor_adapter_ir.so libengine_adapter_face.so libstorage_adapter_templates.so; do
  cp "$T/$file" "$STAGE/$file"
done
strip --strip-unneeded "$STAGE"/*.so "$STAGE"/openhello*

for unit in openhellod.service openhello-keyd.service openhello-admin.service; do
  sed "s|@LIBEXECDIR@|/usr/libexec/openhello|g" "$REPO/packaging/$unit" > "$STAGE/$unit"
done
cp "$REPO/packaging/openhello-admin.socket" "$STAGE/openhello-admin.socket"

fetch_verified "$ORT_SHA256" "$REPO/dist/cache/ort.nupkg" "$DEPS_MIRROR/$ORT_FILE" "$ORT_URL"
unzip -qjo "$REPO/dist/cache/ort.nupkg" 'runtimes/linux-x64/native/*.so' -d "$STAGE/onnxruntime"
chmod 0755 "$STAGE/onnxruntime/"*.so
mv "$STAGE/onnxruntime/libonnxruntime.so" "$STAGE/onnxruntime/libonnxruntime.so.$ORT_VERSION"
ln -s "libonnxruntime.so.$ORT_VERSION" "$STAGE/onnxruntime/libonnxruntime.so.1"
ln -s libonnxruntime.so.1 "$STAGE/onnxruntime/libonnxruntime.so"
fetch_verified "$YUNET_SHA256" "$REPO/dist/cache/yunet.onnx" "$DEPS_MIRROR/$YUNET_FILE" "$YUNET_URL"
fetch_verified "$AURAFACE_SHA256" "$REPO/dist/cache/glintr100.onnx" "$DEPS_MIRROR/$AURAFACE_FILE" "$AURAFACE_URL"
cp "$REPO/dist/cache/yunet.onnx" "$REPO/dist/cache/glintr100.onnx" "$STAGE/models/"

cd "$REPO"
for format in deb rpm archlinux; do
  VERSION="$VERSION" nfpm package --config packaging/nfpm.yaml --packager "$format" --target dist/
done
(cd dist && sha256sum ./*.deb ./*.rpm ./*.pkg.tar.zst > SHA256SUMS)
if [ -n "${OPENHELLO_SIGNING_KEY:-}" ]; then
  "$REPO/scripts/sign-release.sh" dist "$OPENHELLO_SIGNING_KEY"
fi
ls -lh dist/*.deb dist/*.rpm dist/*.pkg.tar.zst
