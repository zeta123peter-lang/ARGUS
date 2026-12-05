#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERIFY="$ROOT/scripts/verify-deb-package.sh"
VERSION="$(sed -nE 's/^project\([^ ]+ VERSION ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p' "$ROOT/CMakeLists.txt" | head -n1)"
[[ -n "$VERSION" ]] || { echo 'Version CMake introuvable.' >&2; exit 1; }
command -v dpkg-deb >/dev/null || { echo 'dpkg-deb est requis.' >&2; exit 1; }
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PKG="$TMP/pkg"
mkdir -p "$PKG/DEBIAN" "$PKG/usr/bin" "$PKG/usr/share/applications" "$PKG/usr/share/icons/hicolor/scalable/apps"
cat > "$PKG/DEBIAN/control" <<'CONTROL'
Package: argus-professional
Version: PLACEHOLDER
Section: utils
Priority: optional
Architecture: amd64
Maintainer: ARGUS Project
Depends: libqt6sql6-sqlite
Description: ARGUS package verifier fixture
CONTROL
printf '#!/bin/sh\nexit 0\n' > "$PKG/usr/bin/argus"
chmod 0755 "$PKG/usr/bin/argus"
printf '[Desktop Entry]\nType=Application\nName=ARGUS\nExec=argus\n' > "$PKG/usr/share/applications/argus.desktop"
printf '<svg xmlns="http://www.w3.org/2000/svg"></svg>\n' > "$PKG/usr/share/icons/hicolor/scalable/apps/argus.svg"
sed -i "s/^Version: PLACEHOLDER$/Version: $VERSION/" "$PKG/DEBIAN/control"
DEB="$TMP/argus-professional-test.deb"
dpkg-deb --build "$PKG" "$DEB" >/dev/null
"$VERIFY" "$DEB"

# Extract the package into an isolated root and verify the installed layout.
INSTALL_ROOT="$TMP/install-root"
mkdir -p "$INSTALL_ROOT"
dpkg-deb -x "$DEB" "$INSTALL_ROOT"
[[ -x "$INSTALL_ROOT/usr/bin/argus" ]] || { echo 'Binaire installé absent ou non exécutable.' >&2; exit 1; }
[[ -f "$INSTALL_ROOT/usr/share/applications/argus.desktop" ]] || { echo 'Lanceur desktop absent après extraction.' >&2; exit 1; }
[[ -s "$INSTALL_ROOT/usr/share/icons/hicolor/scalable/apps/argus.svg" ]] || { echo 'Icône absente après extraction.' >&2; exit 1; }
grep -Eq '^Exec=argus([[:space:]]|$)' "$INSTALL_ROOT/usr/share/applications/argus.desktop" || { echo 'Commande Exec du lanceur incorrecte.' >&2; exit 1; }

# Wrong-version fixture must be rejected.
cp "$PKG/DEBIAN/control" "$TMP/control.good"
sed -i 's/^Version: .*/Version: 0.0.0/' "$PKG/DEBIAN/control"
BAD="$TMP/bad-version.deb"
dpkg-deb --build "$PKG" "$BAD" >/dev/null
if "$VERIFY" "$BAD" >/dev/null 2>&1; then
  echo 'Le vérificateur a accepté une version incorrecte.' >&2
  exit 1
fi
mv "$TMP/control.good" "$PKG/DEBIAN/control"

# Missing SQLite dependency must be rejected.
sed -i '/^Depends:/d' "$PKG/DEBIAN/control"
BAD="$TMP/missing-dependency.deb"
dpkg-deb --build "$PKG" "$BAD" >/dev/null
if "$VERIFY" "$BAD" >/dev/null 2>&1; then
  echo 'Le vérificateur a accepté un paquet sans dépendance SQLite.' >&2
  exit 1
fi

echo 'Tests du vérificateur et de la structure d’installation Debian réussis.'
