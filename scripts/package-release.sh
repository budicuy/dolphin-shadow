#!/usr/bin/env bash
# Build and package a self-contained release tarball of dolphin-shadow + sidecar DXVK/vkd3d-proton DLLs.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
NO_FETCH=0
OUT_DIR="${REPO_ROOT}/dist"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-fetch)
            NO_FETCH=1
            shift
            ;;
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        -h|--help)
            echo "usage: $0 [--no-fetch] [--out-dir <dir>]"
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            exit 1
            ;;
    esac
done

# shellcheck disable=SC1091
source "${REPO_ROOT}/versions.env"
: "${RELEASE_VERSION:?missing RELEASE_VERSION}"
: "${DXVK_VERSION:?missing DXVK_VERSION}"
: "${VKD3D_PROTON_VERSION:?missing VKD3D_PROTON_VERSION}"
: "${WINE_RUNTIME_VERSION:?missing WINE_RUNTIME_VERSION}"

if [[ "${NO_FETCH}" -eq 0 ]]; then
    bash "${REPO_ROOT}/scripts/fetch-graphics-dlls.sh"
fi

RUNTIME_DIR="${RUNTIME_DIR:-${REPO_ROOT}/build/runtime-dlls}"
for dll in d3d11.dll dxgi.dll d3d10core.dll d3d9.dll; do
    if [[ ! -s "${RUNTIME_DIR}/dxvk/${dll}" ]]; then
        echo "error: missing ${RUNTIME_DIR}/dxvk/${dll}" >&2
        exit 1
    fi
done
for dll in d3d12.dll d3d12core.dll; do
    if [[ ! -s "${RUNTIME_DIR}/vkd3d-proton/${dll}" ]]; then
        echo "error: missing ${RUNTIME_DIR}/vkd3d-proton/${dll}" >&2
        exit 1
    fi
done
WINE_RT_DLLS=(
    vcruntime140.dll vcruntime140_1.dll
    msvcp140.dll msvcp140_1.dll msvcp140_2.dll concrt140.dll
    xaudio2_9.dll comctl32.dll riched20.dll msftedit.dll
)
for dll in "${WINE_RT_DLLS[@]}"; do
    if [[ ! -s "${RUNTIME_DIR}/wine-runtime/${dll}" ]]; then
        echo "error: missing ${RUNTIME_DIR}/wine-runtime/${dll}" >&2
        exit 1
    fi
done

bash "${REPO_ROOT}/tools/steam-shim/build.sh"
(cd "${REPO_ROOT}" && cargo build --profile dist -p wayland-runner)

PKG_NAME="dolphin-shadow-${RELEASE_VERSION}-linux-x86_64-v3"
mkdir -p "${OUT_DIR}"
STAGE_ROOT="$(mktemp -d "${OUT_DIR}/.stage.XXXXXX")"
trap 'rm -rf "${STAGE_ROOT}"' EXIT

STAGE="${STAGE_ROOT}/${PKG_NAME}"
mkdir -p "${STAGE}/profiles" "${STAGE}/lib/dxvk" "${STAGE}/lib/vkd3d-proton" "${STAGE}/lib/wine-runtime"

# Package the fat-LTO stripped dist binary so target/release/dolphin-shadow keeps debuginfo for gdb/llvm-symbolizer.
install -m 0755 "${REPO_ROOT}/target/dist/dolphin-shadow" "${STAGE}/dolphin-shadow"
if command -v llvm-readelf >/dev/null 2>&1; then
    READELF_BIN="llvm-readelf"
else
    READELF_BIN="readelf"
fi
SECTIONS="$("${READELF_BIN}" -SW "${STAGE}/dolphin-shadow")"
BAD_SECTIONS="$(printf '%s\n' "${SECTIONS}" | awk '/\] \./ { sub(/^.*\] /, ""); if ($1 ~ /^\.(z?debug_|symtab$|strtab$)/ && $1 != ".debug_gdb_scripts") print $1 }')"
if [[ -n "${BAD_SECTIONS}" ]]; then
    echo "error: dist binary still contains debug/symbol sections: ${BAD_SECTIONS}" >&2
    exit 1
fi
ls -lh "${STAGE}/dolphin-shadow"

install -m 0755 "${REPO_ROOT}/tools/steam-shim/build/steam.exe" "${STAGE}/steam.exe"
for prof in "${REPO_ROOT}/profiles/"*.conf; do
    install -m 0644 "${prof}" "${STAGE}/profiles/"
done
for dll in d3d11.dll dxgi.dll d3d10core.dll d3d9.dll; do
    install -m 0644 "${RUNTIME_DIR}/dxvk/${dll}" "${STAGE}/lib/dxvk/${dll}"
done
for dll in d3d12.dll d3d12core.dll; do
    install -m 0644 "${RUNTIME_DIR}/vkd3d-proton/${dll}" "${STAGE}/lib/vkd3d-proton/${dll}"
done
for dll in "${WINE_RT_DLLS[@]}"; do
    install -m 0644 "${RUNTIME_DIR}/wine-runtime/${dll}" "${STAGE}/lib/wine-runtime/${dll}"
done
install -m 0644 "${REPO_ROOT}/THIRD_PARTY_NOTICES.md" "${STAGE}/THIRD_PARTY_NOTICES.md"
cat > "${STAGE}/version" <<EOF
RELEASE_VERSION=${RELEASE_VERSION}
CPU_TARGET=x86-64-v3
DXVK_VERSION=${DXVK_VERSION}
VKD3D_PROTON_VERSION=${VKD3D_PROTON_VERSION}
WINE_RUNTIME_VERSION=${WINE_RUNTIME_VERSION}
EOF

if command -v zstd >/dev/null 2>&1; then
    ARCHIVE="${OUT_DIR}/${PKG_NAME}.tar.zst"
    tar -C "${STAGE_ROOT}" -cf - "${PKG_NAME}" | zstd -T0 -19 -f -o "${ARCHIVE}"
else
    ARCHIVE="${OUT_DIR}/${PKG_NAME}.tar.xz"
    tar -C "${STAGE_ROOT}" -cJf "${ARCHIVE}" "${PKG_NAME}"
fi

(cd "${OUT_DIR}" && sha256sum "$(basename "${ARCHIVE}")" > "$(basename "${ARCHIVE}").sha256")
ls -lh "${ARCHIVE}" "${ARCHIVE}.sha256"
echo "[package-release] created ${ARCHIVE}"
