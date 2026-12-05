#!/usr/bin/env bash
# Full release validation for ARGUS on Kali/Debian with Qt 6 development files.
# Installs only into a temporary DESTDIR staging tree; never writes to host /usr.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-$ROOT/build-kali-release}"
STAGE_DIR="${STAGE_DIR:-$ROOT/.release-stage}"
JOBS="${JOBS:-2}"

fail() { printf 'ERREUR: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "Commande requise absente: $1"; }

for cmd in cmake ninja ctest ldd; do need "$cmd"; done
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || fail "JOBS doit être un entier positif."

printf '%s\n' '=== Environnement ==='
printf 'Système: '; . /etc/os-release 2>/dev/null && printf '%s %s\n' "${PRETTY_NAME:-Linux}" "${VERSION_ID:-}"
printf 'CMake: '; cmake --version | head -n1
printf 'Ninja: '; ninja --version
printf 'Compilateur: '; "${CXX:-c++}" --version | head -n1

# Fail early with a useful diagnostic if Qt's CMake package is unavailable.
QT_CONFIG="$(find /usr/lib /usr/local/lib /opt -type f \( -name Qt6Config.cmake -o -name qt6-config.cmake \) -print -quit 2>/dev/null || true)"
if [[ -z "$QT_CONFIG" && -z "${Qt6_DIR:-}" && -z "${CMAKE_PREFIX_PATH:-}" ]]; then
  fail "Qt 6 CMake package introuvable. Installez les paquets Qt 6 de développement (Core, Gui, Widgets, Network, Sql) ou définissez Qt6_DIR/CMAKE_PREFIX_PATH."
fi

printf '\n%s\n' '=== Configuration CMake ==='
cmake -S "$ROOT" -B "$BUILD_DIR" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTING=ON \
  -DCMAKE_INSTALL_PREFIX=/usr

printf '\n%s\n' '=== Compilation ==='
cmake --build "$BUILD_DIR" --parallel "$JOBS"

printf '\n%s\n' '=== Tests automatisés ==='
ctest --test-dir "$BUILD_DIR" --output-on-failure

printf '\n%s\n' '=== Installation simulée ==='
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"
DESTDIR="$STAGE_DIR" cmake --install "$BUILD_DIR" --prefix /usr

BIN="$STAGE_DIR/usr/bin/argus"
DESKTOP="$STAGE_DIR/usr/share/applications/argus.desktop"
ICON="$STAGE_DIR/usr/share/icons/hicolor/scalable/apps/argus.svg"
[[ -x "$BIN" ]] || fail "Binaire installé absent ou non exécutable: $BIN"
[[ -s "$DESKTOP" ]] || fail "Lanceur desktop absent/vide: $DESKTOP"
[[ -s "$ICON" ]] || fail "Icône SVG absente/vide: $ICON"
grep -Eq '^Exec=argus([[:space:]]|$)' "$DESKTOP" || fail "Entrée Exec=argus absente du lanceur desktop."

printf '\n%s\n' '=== Dépendances dynamiques ==='
LDD_OUTPUT="$(ldd "$BIN" 2>&1)" || fail "Impossible d'inspecter les dépendances du binaire."
printf '%s\n' "$LDD_OUTPUT"
if grep -Fq 'not found' <<<"$LDD_OUTPUT"; then
  fail "Au moins une bibliothèque dynamique est introuvable."
fi

printf '\n%s\n' 'VALIDATION LOCALE RÉUSSIE: compilation, tests et arborescence installée contrôlés.'
printf 'Répertoire temporaire: %s\n' "$STAGE_DIR"
printf '%s\n' 'Aucun fichier n’a été installé dans le /usr réel de la machine.'
