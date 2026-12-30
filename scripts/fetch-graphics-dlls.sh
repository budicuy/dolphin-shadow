#!/usr/bin/env bash
# Fetch, verify SHA-256, and stage prebuilt x86_64 DXVK + vkd3d-proton DLLs.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERSIONS_FILE="${VERSIONS_FILE:-${REPO_ROOT}/versions.env}"
RUNTIME_DIR="${RUNTIME_DIR:-${REPO_ROOT}/build/runtime-dlls}"
DOWNLOAD_DIR="${DOWNLOAD_DIR:-${REPO_ROOT}/build/downloads}"
FORCE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --force)
            FORCE=1
            shift
            ;;
        -h|--help)
            echo "usage: $0 [--force]"
            exit 0
            ;;
        *)
            echo "error: unknown option: $1" >&2
            exit 1
            ;;
    esac
done

if [[ ! -r "${VERSIONS_FILE}" ]]; then
    echo "error: versions file not readable: ${VERSIONS_FILE}" >&2
    exit 1
fi

# shellcheck disable=SC1090
source "${VERSIONS_FILE}"

: "${DXVK_VERSION:?missing DXVK_VERSION}"
: "${DXVK_URL:?missing DXVK_URL}"
: "${DXVK_SHA256:?missing DXVK_SHA256}"
: "${VKD3D_PROTON_VERSION:?missing VKD3D_PROTON_VERSION}"
: "${VKD3D_PROTON_URL:?missing VKD3D_PROTON_URL}"
: "${VKD3D_PROTON_SHA256:?missing VKD3D_PROTON_SHA256}"

DXVK_DEST="${RUNTIME_DIR}/dxvk"
VKD3D_DEST="${RUNTIME_DIR}/vkd3d-proton"
STAMP_FILE="${RUNTIME_DIR}/.fetch.stamp"
EXPECTED_STAMP="dxvk=${DXVK_VERSION}:${DXVK_SHA256}
vkd3d-proton=${VKD3D_PROTON_VERSION}:${VKD3D_PROTON_SHA256}"

all_dlls_present() {
    local dll
    for dll in d3d11.dll dxgi.dll d3d10core.dll d3d9.dll; do
        [[ -s "${DXVK_DEST}/${dll}" ]] || return 1
    done
    for dll in d3d12.dll d3d12core.dll; do
        [[ -s "${VKD3D_DEST}/${dll}" ]] || return 1
    done
    return 0
}

if [[ "${FORCE}" -eq 0 && -f "${STAMP_FILE}" ]] && all_dlls_present; then
    if [[ "$(cat "${STAMP_FILE}")" == "${EXPECTED_STAMP}" ]]; then
        echo "[fetch-graphics-dlls] up to date (dxvk ${DXVK_VERSION}, vkd3d-proton ${VKD3D_PROTON_VERSION})"
        exit 0
    fi
fi

mkdir -p "${DOWNLOAD_DIR}" "${RUNTIME_DIR}"

verify_sha256() {
    local file="$1"
    local expected="$2"
    local actual
    actual="$(sha256sum "${file}" | awk '{print $1}')"
    if [[ "${actual}" != "${expected}" ]]; then
        echo "error: SHA-256 mismatch for ${file}" >&2
        echo "  expected: ${expected}" >&2
        echo "  actual:   ${actual}" >&2
        return 1
    fi
}

ACTIVE_PART=""
TMP_STAGE=""
cleanup() {
    if [[ -n "${ACTIVE_PART}" ]]; then
        rm -f "${ACTIVE_PART}"
    fi
    if [[ -n "${TMP_STAGE}" ]]; then
        rm -rf "${TMP_STAGE}"
    fi
    rm -f "${STAMP_FILE}.tmp.$$"
}
trap cleanup EXIT

fetch_archive() {
    local url="$1"
    local out="$2"
    local expected_sha="$3"
    if [[ -f "${out}" ]]; then
        if verify_sha256 "${out}" "${expected_sha}"; then
            return 0
        fi
        echo "error: cached archive failed SHA-256 verification: ${out}" >&2
        return 1
    fi
    ACTIVE_PART="${out}.part.$$"
    curl -fL --retry 3 -o "${ACTIVE_PART}" "${url}"
    verify_sha256 "${ACTIVE_PART}" "${expected_sha}"
    mv -f "${ACTIVE_PART}" "${out}"
    ACTIVE_PART=""
}

DXVK_ARCHIVE="${DOWNLOAD_DIR}/dxvk-${DXVK_VERSION}.tar.gz"
VKD3D_ARCHIVE="${DOWNLOAD_DIR}/vkd3d-proton-${VKD3D_PROTON_VERSION}.tar.zst"

fetch_archive "${DXVK_URL}" "${DXVK_ARCHIVE}" "${DXVK_SHA256}"
fetch_archive "${VKD3D_PROTON_URL}" "${VKD3D_ARCHIVE}" "${VKD3D_PROTON_SHA256}"

TMP_STAGE="$(mktemp -d "${RUNTIME_DIR}/.stage.XXXXXX")"

mkdir -p "${TMP_STAGE}/dxvk" "${TMP_STAGE}/vkd3d-proton" "${TMP_STAGE}/extract-dxvk" "${TMP_STAGE}/extract-vkd3d"

tar -xzf "${DXVK_ARCHIVE}" -C "${TMP_STAGE}/extract-dxvk"
for dll in d3d11.dll dxgi.dll d3d10core.dll d3d9.dll; do
    src="${TMP_STAGE}/extract-dxvk/dxvk-${DXVK_VERSION}/x64/${dll}"
    if [[ ! -s "${src}" ]]; then
        echo "error: missing ${src} in DXVK archive" >&2
        exit 1
    fi
    install -m 0644 "${src}" "${TMP_STAGE}/dxvk/${dll}"
done

tar --zstd -xf "${VKD3D_ARCHIVE}" -C "${TMP_STAGE}/extract-vkd3d"
for dll in d3d12.dll d3d12core.dll; do
    src="${TMP_STAGE}/extract-vkd3d/vkd3d-proton-${VKD3D_PROTON_VERSION}/x64/${dll}"
    if [[ ! -s "${src}" ]]; then
        echo "error: missing ${src} in vkd3d-proton archive" >&2
        exit 1
    fi
    install -m 0644 "${src}" "${TMP_STAGE}/vkd3d-proton/${dll}"
done

mkdir -p "${DXVK_DEST}" "${VKD3D_DEST}"
for dll in d3d11.dll dxgi.dll d3d10core.dll d3d9.dll; do
    mv -f "${TMP_STAGE}/dxvk/${dll}" "${DXVK_DEST}/${dll}"
done
for dll in d3d12.dll d3d12core.dll; do
    mv -f "${TMP_STAGE}/vkd3d-proton/${dll}" "${VKD3D_DEST}/${dll}"
done

printf '%s\n' "${EXPECTED_STAMP}" > "${STAMP_FILE}.tmp.$$"
mv -f "${STAMP_FILE}.tmp.$$" "${STAMP_FILE}"
echo "[fetch-graphics-dlls] staged 6 x64 DLLs (dxvk ${DXVK_VERSION}, vkd3d-proton ${VKD3D_PROTON_VERSION})"
