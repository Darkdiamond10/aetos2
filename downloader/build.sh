#!/bin/bash
# ─────────────────────────────────────────────────────────────────────────────
# AETOS Downloader — Build Script
# ─────────────────────────────────────────────────────────────────────────────
# Compiles the Stage 2 Downloader with maximum optimization and anti-analysis.
#
# Usage:
#   ./build.sh                    # Standard release build
#   ./build.sh debug              # Debug build (symbols preserved)
#   ./build.sh clean              # Clean build directory
#
# Prerequisites:
#   - GCC 11+ or Clang 14+
#   - CMake 3.20+
#   - OpenSSL 3.x development headers (libssl-dev)
#   - libcurl development headers (libcurl4-openssl-dev)
#
# Install on Debian/Ubuntu:
#   apt install build-essential cmake libssl-dev libcurl4-openssl-dev
# ─────────────────────────────────────────────────────────────────────────────

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${SCRIPT_DIR}/build"
OUTPUT_NAME="aetos_downloader"

# Color output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${CYAN}[*]${NC} $1"; }
ok()    { echo -e "${GREEN}[+]${NC} $1"; }
warn()  { echo -e "${YELLOW}[!]${NC} $1"; }
fail()  { echo -e "${RED}[-]${NC} $1"; exit 1; }

# ─── Dependency Check ───────────────────────────────────────────────────────────

check_dependencies() {
    info "Checking build dependencies..."

    command -v cmake >/dev/null 2>&1 || fail "cmake not found. Install: apt install cmake"
    command -v g++ >/dev/null 2>&1   || fail "g++ not found. Install: apt install build-essential"

    # Check for OpenSSL headers
    if [ ! -f /usr/include/openssl/evp.h ] && \
       [ ! -f /usr/local/include/openssl/evp.h ]; then
        warn "OpenSSL headers not found. Install: apt install libssl-dev"
    fi

    # Check for CURL headers
    if [ ! -f /usr/include/curl/curl.h ] && \
       [ ! -f /usr/include/x86_64-linux-gnu/curl/curl.h ]; then
        warn "libcurl headers not found. Install: apt install libcurl4-openssl-dev"
    fi

    ok "Dependencies appear satisfied"
}

# ─── Build ──────────────────────────────────────────────────────────────────────

build_release() {
    info "Building AETOS Downloader (Release)..."

    mkdir -p "${BUILD_DIR}"
    cd "${BUILD_DIR}"

    # Note: Using dynamic build as system libcurl is not built for static linking
    cmake "${SCRIPT_DIR}" \
        -DCMAKE_BUILD_TYPE=Release \
        -DSTATIC_BUILD=OFF \
        -DCMAKE_CXX_COMPILER=g++

    make -j"$(nproc)"

    if [ -f "${BUILD_DIR}/${OUTPUT_NAME}" ]; then
        ok "Build successful!"
        echo ""
        info "Binary details:"
        echo "  Path:     ${BUILD_DIR}/${OUTPUT_NAME}"
        echo "  Size:     $(du -h "${BUILD_DIR}/${OUTPUT_NAME}" | cut -f1)"
        echo "  SHA256:   $(sha256sum "${BUILD_DIR}/${OUTPUT_NAME}" | cut -d' ' -f1)"
        echo "  File:     $(file "${BUILD_DIR}/${OUTPUT_NAME}")"
        echo ""

        # Verify no debug symbols remain
        if readelf -S "${BUILD_DIR}/${OUTPUT_NAME}" 2>/dev/null | grep -qi "debug"; then
            warn "Debug sections still present — manual stripping recommended"
        else
            ok "No debug sections detected"
        fi

        # Check for string artifacts
        STRINGS_COUNT=$(strings "${BUILD_DIR}/${OUTPUT_NAME}" | grep -ciE "vmware|virtualbox|sandbox|debug" 2>/dev/null || echo "0")
        if [ "${STRINGS_COUNT}" -gt 0 ]; then
            warn "${STRINGS_COUNT} potentially identifying strings found — consider obfuscation"
        else
            ok "No obvious identifying strings in binary"
        fi
    else
        fail "Build failed — binary not found"
    fi
}

build_debug() {
    info "Building AETOS Downloader (Debug)..."

    mkdir -p "${BUILD_DIR}"
    cd "${BUILD_DIR}"

    cmake "${SCRIPT_DIR}" \
        -DCMAKE_BUILD_TYPE=Debug \
        -DSTATIC_BUILD=OFF

    make -j"$(nproc)"

    ok "Debug build complete: ${BUILD_DIR}/${OUTPUT_NAME}"
}

clean_build() {
    info "Cleaning build directory..."
    rm -rf "${BUILD_DIR}"
    ok "Build directory removed"
}

# ─── Main ──────────────────────────────────────────────────────────────────────

case "${1:-release}" in
    release)
        check_dependencies
        build_release
        ;;
    debug)
        check_dependencies
        build_debug
        ;;
    clean)
        clean_build
        ;;
    *)
        echo "Usage: $0 {release|debug|clean}"
        exit 1
        ;;
esac
