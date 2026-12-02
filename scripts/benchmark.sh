#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DAYPACK_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BASE_IMAGE="${DAYPACK_BASE_IMAGE:-localhost/daypack-base:fedora44}"
BP_DIR="${DAYPACK_ROOT}/fixtures/toy-jq"

echo "=== 1. Ensure thin Fedora 44 base image (${BASE_IMAGE}) ==="
if [[ "${DAYPACK_REBUILD_BASE:-0}" == "1" ]] || ! podman image exists "${BASE_IMAGE}"; then
  podman build -t "${BASE_IMAGE}" -f "${DAYPACK_ROOT}/Containerfile" "${DAYPACK_ROOT}"
else
  echo "Using existing image ${BASE_IMAGE}"
fi

echo "=== 2. Build release daypack binary ==="
BUILD_TARGET="${DAYPACK_TARGET:-}"
if [[ -z "${BUILD_TARGET}" && "$(uname -s)" == "Linux" ]]; then
  MUSL_TARGET="$(uname -m)-unknown-linux-musl"
  if command -v rustup >/dev/null 2>&1 \
     && rustup target list --installed 2>/dev/null | grep -Fxq "${MUSL_TARGET}"; then
    BUILD_TARGET="${MUSL_TARGET}"
  fi
fi

if [[ -n "${BUILD_TARGET}" ]]; then
  echo "Building static target: ${BUILD_TARGET}"
  cargo build --release --target "${BUILD_TARGET}" --manifest-path "${DAYPACK_ROOT}/Cargo.toml"
  DAYPACK_BIN="${DAYPACK_ROOT}/target/${BUILD_TARGET}/release/daypack"
else
  echo "Building host release binary"
  cargo build --release --manifest-path "${DAYPACK_ROOT}/Cargo.toml"
  DAYPACK_BIN="${DAYPACK_ROOT}/target/release/daypack"
fi

EXTRA_BUILD_FLAGS=()
if [[ -n "${DAYPACK_BUILD_FLAGS:-}" ]]; then
  # shellcheck disable=SC2206
  EXTRA_BUILD_FLAGS=(${DAYPACK_BUILD_FLAGS})
fi

now_ms() {
  if date +%s%3N 2>/dev/null | grep -Eq '^[0-9]+$'; then
    date +%s%3N
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import time; print(int(time.time() * 1000))'
  elif command -v perl >/dev/null 2>&1; then
    perl -MTime::HiRes=time -e 'printf "%.0f\n", time() * 1000'
  else
    echo $(( $(date +%s) * 1000 ))
  fi
}

WORK_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/daypack-bench.XXXXXX")"
PRE_IMAGES_FILE="${WORK_ROOT}/pre-existing-images.txt"
podman image ls --filter 'reference=localhost/cnb-layer/*' --format '{{.Repository}}:{{.Tag}}' \
  | sort -u > "${PRE_IMAGES_FILE}" || true

cleanup() {
  if [[ -f "${PRE_IMAGES_FILE}" ]]; then
    local post_images new_img
    post_images="$(podman image ls --filter 'reference=localhost/cnb-layer/*' --format '{{.Repository}}:{{.Tag}}' | sort -u || true)"
    while IFS= read -r new_img; do
      [[ -z "${new_img}" ]] && continue
      if ! grep -Fxq "${new_img}" "${PRE_IMAGES_FILE}"; then
        podman rmi -f "${new_img}" >/dev/null 2>&1 || true
      fi
    done <<< "${post_images}"
  fi
  rm -rf "${WORK_ROOT}"
}
trap cleanup EXIT

check_target() {
  local label="$1" actual_ms="$2" target_ms="$3"
  if (( actual_ms < target_ms )); then
    echo "  target check [${label}]: PASS (${actual_ms}ms < ${target_ms}ms)"
  else
    echo "  target check [${label}]: MISS (${actual_ms}ms >= ${target_ms}ms)"
  fi
}

run_mode_suite() {
  local mode="$1"
  local data_dir="${WORK_ROOT}/data-${mode}"
  local repo_a="${WORK_ROOT}/repo-a-${mode}"
  local repo_b="${WORK_ROOT}/repo-b-${mode}"
  mkdir -p "${data_dir}" "${repo_a}" "${repo_b}"

  echo "1.7" > "${repo_a}/.jq-version"
  echo "1.7" > "${repo_b}/.jq-version"

  echo ""
  echo "============================================================"
  echo "Share mode: ${mode}"
  echo "============================================================"

  echo "--- Repo A cold build (jq 1.7) ---"
  "${DAYPACK_BIN}" --data-dir "${data_dir}" --workspace "${repo_a}" \
    build --quiet -b "${BP_DIR}" --share-mode "${mode}" ${EXTRA_BUILD_FLAGS[@]+"${EXTRA_BUILD_FLAGS[@]}"}

  echo "--- Repo A warm no-op build (jq 1.7) ---"
  local warm_start warm_end warm_ms
  warm_start="$(now_ms)"
  "${DAYPACK_BIN}" --data-dir "${data_dir}" --workspace "${repo_a}" \
    build --quiet -b "${BP_DIR}" --share-mode "${mode}" ${EXTRA_BUILD_FLAGS[@]+"${EXTRA_BUILD_FLAGS[@]}"}
  warm_end="$(now_ms)"
  warm_ms=$(( warm_end - warm_start ))
  check_target "warm build (${mode})" "${warm_ms}" 500

  echo "--- Repo A exec jq --version ---"
  local exec_start exec_end exec_ms exec_out
  exec_start="$(now_ms)"
  exec_out="$("${DAYPACK_BIN}" --data-dir "${data_dir}" --workspace "${repo_a}" exec -- jq --version)"
  exec_end="$(now_ms)"
  exec_ms=$(( exec_end - exec_start ))
  echo "  output: ${exec_out} (boot+exec=${exec_ms}ms)"
  [[ "${exec_out}" == "jq-1.7" ]]
  check_target "exec boot (${mode})" "${exec_ms}" 300

  echo "--- Repo B cold build (jq 1.7 — cross-repo sharing test) ---"
  "${DAYPACK_BIN}" --data-dir "${data_dir}" --workspace "${repo_b}" \
    build --quiet -b "${BP_DIR}" --share-mode "${mode}" ${EXTRA_BUILD_FLAGS[@]+"${EXTRA_BUILD_FLAGS[@]}"}

  echo "--- Repo B exec jq --version ---"
  exec_out="$("${DAYPACK_BIN}" --data-dir "${data_dir}" --workspace "${repo_b}" exec -- jq --version)"
  echo "  output: ${exec_out}"
  [[ "${exec_out}" == "jq-1.7" ]]

  echo "--- Repo A version bump (1.7 -> 1.7.1, verifying zero EROFS) ---"
  echo "1.7.1" > "${repo_a}/.jq-version"
  "${DAYPACK_BIN}" --data-dir "${data_dir}" --workspace "${repo_a}" \
    build --quiet -b "${BP_DIR}" --share-mode "${mode}" ${EXTRA_BUILD_FLAGS[@]+"${EXTRA_BUILD_FLAGS[@]}"}

  exec_out="$("${DAYPACK_BIN}" --data-dir "${data_dir}" --workspace "${repo_a}" exec -- jq --version)"
  echo "  Repo A after bump: ${exec_out}"
  [[ "${exec_out}" == "jq-1.7.1" ]]

  exec_out="$("${DAYPACK_BIN}" --data-dir "${data_dir}" --workspace "${repo_b}" exec -- jq --version)"
  echo "  Repo B still pinned: ${exec_out}"
  [[ "${exec_out}" == "jq-1.7" ]]

  echo "--- Repo A inspect ---"
  "${DAYPACK_BIN}" --data-dir "${data_dir}" --workspace "${repo_a}" inspect

  echo "--- Disk usage (${data_dir}) ---"
  du -sh "${data_dir}" "${data_dir}/projects" "${data_dir}/shared" 2>/dev/null || du -sh "${data_dir}"

  if [[ "${mode}" == "image" ]]; then
    echo "--- Podman shared layer images ---"
    podman image ls --filter 'reference=localhost/cnb-layer/*' --format '{{.Repository}}:{{.Tag}}  {{.Size}}'
  fi
}

for mode in off bind image; do
  run_mode_suite "${mode}"
done

echo ""
echo "=== Greenfield empty-dir test (reusing data-bind shared store, -e TOY_JQ_VERSION=1.7.1) ==="
greenfield="${WORK_ROOT}/greenfield"
mkdir -p "${greenfield}"
"${DAYPACK_BIN}" --data-dir "${WORK_ROOT}/data-bind" --workspace "${greenfield}" \
  build --quiet -b "${BP_DIR}" -e TOY_JQ_VERSION=1.7.1 --share-mode bind ${EXTRA_BUILD_FLAGS[@]+"${EXTRA_BUILD_FLAGS[@]}"}
gf_out="$("${DAYPACK_BIN}" --data-dir "${WORK_ROOT}/data-bind" --workspace "${greenfield}" exec -- jq --version)"
echo "  greenfield output: ${gf_out}"
[[ "${gf_out}" == "jq-1.7.1" ]]
[[ -z "$(ls -A "${greenfield}")" ]]
echo "  greenfield workspace still 100% empty!"

echo ""
echo "=== All benchmarks & empirical checks PASSED ==="
