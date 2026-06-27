#!/bin/bash
# Build script for Hermes URA WASM module
#
# Compiles hermes-ura using Emscripten with ASYNCIFY for
# synchronous-async IndexedDB/Web Crypto/fetch bridge.
#
# Output:
#   hermes/ura/build/hermes_ura.js   — Emscripten JS loader
#   hermes/ura/build/hermes_ura.wasm — WASM binary
#   agora/frontend/public/wasm/      — deployed copies

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HERMES_ROOT="${SCRIPT_DIR}"
URACIL_ROOT="${HERMES_ROOT}/../uracil"
BUILD_DIR="${HERMES_ROOT}/build"
OUTPUT_DIR="${HERMES_ROOT}/../agora/frontend/public/wasm"

echo "=== Hermes URA WASM Build ==="
echo "Source:  ${HERMES_ROOT}"
echo "Build:   ${BUILD_DIR}"
echo "Output:  ${OUTPUT_DIR}"
echo ""

# Check for Emscripten
if ! command -v emcc &>/dev/null; then
    if [ -n "$EMSDK" ] && [ -f "$EMSDK/upstream/emscripten/emcc" ]; then
        export PATH="$EMSDK/upstream/emscripten:$PATH"
    else
        echo "ERROR: emcc not found. Source emsdk_env.sh first."
        exit 1
    fi
fi

echo "Emscripten: $(emcc --version | head -1)"

mkdir -p "${BUILD_DIR}"
mkdir -p "${OUTPUT_DIR}"

cd "${BUILD_DIR}"

echo ""
echo "Configuring with CMake..."
emcmake cmake "${HERMES_ROOT}" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_TOOLCHAIN_FILE="${EMSDK}/upstream/emscripten/cmake/Modules/Platform/Emscripten.cmake" \
    2>&1 | tail -5

echo ""
echo "Building..."
emmake make -j$(nproc) 2>&1

echo ""
echo "Copying output files to ${OUTPUT_DIR}..."
cp -v "${BUILD_DIR}/hermes_ura.js" "${OUTPUT_DIR}/"
cp -v "${BUILD_DIR}/hermes_ura.wasm" "${OUTPUT_DIR}/"

echo ""
echo "=== Build complete ==="
ls -lh "${OUTPUT_DIR}/hermes_ura."*
