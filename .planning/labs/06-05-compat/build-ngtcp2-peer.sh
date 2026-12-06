#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: bash build-ngtcp2-peer.sh <scratch-dir> <output-binary>" >&2
    exit 2
fi

release=1.26.0
commit=6a22a4d7a111f6b52391910e40ad3681a09cfb9c
archive_sha256=7804aa0fa1c39942ba322a90805824c37231f7675b08d0c3cc4332858a7b085e
script_dir=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1" "$(dirname "$2")"
scratch=$(cd "$1" && pwd)
archive="$scratch/ngtcp2-$release.tar.xz"
cmake_bin="${CMAKE:-cmake}"
compiler="${CXX:-c++}"

if [[ ! -f "$archive" ]]; then
    curl -fLsS --retry 2 \
        "https://github.com/ngtcp2/ngtcp2/releases/download/v$release/ngtcp2-$release.tar.xz" \
        -o "$archive.partial"
    mv "$archive.partial" "$archive"
fi

if command -v sha256sum >/dev/null; then
    digest=$(sha256sum "$archive")
else
    digest=$(shasum -a 256 "$archive")
fi
if [[ "${digest%% *}" != "$archive_sha256" ]]; then
    echo "unexpected SHA-256 for $archive" >&2
    exit 1
fi

build_root=$(mktemp -d "$scratch/ngtcp2-build.XXXXXXXX")
source_dir="$build_root/ngtcp2-$release"
build_dir="$build_root/build"
tar -xJf "$archive" -C "$build_root"

gnutls_root="${NGTCP2_GNUTLS_ROOT:-}"
if [[ -z "$gnutls_root" ]] && command -v brew >/dev/null; then
    gnutls_root=$(brew --prefix gnutls 2>/dev/null || true)
fi
"$cmake_bin" -S "$source_dir" -B "$build_dir" -DCMAKE_BUILD_TYPE=Release \
    -DENABLE_LIB_ONLY=ON -DENABLE_OPENSSL=OFF -DENABLE_GNUTLS=ON \
    -DENABLE_SHARED_LIB=OFF -DENABLE_STATIC_LIB=ON \
    "-DCMAKE_PREFIX_PATH=$gnutls_root"
"$cmake_bin" --build "$build_dir" --config Release --parallel "${NGTCP2_BUILD_JOBS:-4}" \
    --target ngtcp2_static ngtcp2_crypto_gnutls_static

gnutls_include=$(sed -n 's/^GNUTLS_INCLUDE_DIR:PATH=//p' "$build_dir/CMakeCache.txt")
gnutls_library=$(sed -n 's/^GNUTLS_LIBRARY:FILEPATH=//p' "$build_dir/CMakeCache.txt")
if [[ ! -f "$gnutls_include/gnutls/gnutls.h" || ! -f "$gnutls_library" ]]; then
    echo "could not resolve the GnuTLS headers and library used by CMake" >&2
    exit 1
fi

"$compiler" -std=c++20 -O2 -Wall -Wextra -Wpedantic \
    -I"$source_dir/lib/includes" -I"$build_dir/lib/includes" \
    -I"$source_dir/crypto/includes" -I"$gnutls_include" \
    "$script_dir/ngtcp2_peer.cc" "$build_dir/crypto/gnutls/libngtcp2_crypto_gnutls.a" \
    "$build_dir/lib/libngtcp2.a" "$gnutls_library" -o "$2"

printf 'ngtcp2 v%s commit %s archive SHA-256 %s\n' "$release" "$commit" "$archive_sha256"
