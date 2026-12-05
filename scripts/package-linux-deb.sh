#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$ROOT/build-linux-release}"
JOBS="${JOBS:-2}"

cmake -S "$ROOT" -B "$BUILD_DIR" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTING=ON \
  -DCMAKE_INSTALL_PREFIX=/usr
cmake --build "$BUILD_DIR" --parallel "$JOBS"
ctest --test-dir "$BUILD_DIR" --output-on-failure
cpack --config "$BUILD_DIR/CPackConfig.cmake" -G DEB
mapfile -t PACKAGES < <(find "$BUILD_DIR" -maxdepth 1 -type f -name '*.deb' -printf '%T@ %p\n' | sort -nr | cut -d' ' -f2-)
if [[ ${#PACKAGES[@]} -eq 0 ]]; then
  echo 'CPack n’a produit aucun paquet Debian.' >&2
  exit 1
fi
"$ROOT/scripts/verify-deb-package.sh" "${PACKAGES[0]}"
printf '\nPaquet Debian créé et contrôlé : %s\n' "${PACKAGES[0]}"
