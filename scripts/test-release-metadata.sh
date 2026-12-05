#!/usr/bin/env bash
# Static release checks that do not require Qt or a Windows toolchain.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
VERSION_FILE="$(tr -d '\r\n' < "$ROOT/VERSION")"
CMAKE_VERSION="$(sed -nE 's/^project\([^ ]+ VERSION ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p' "$ROOT/CMakeLists.txt" | head -n1)"
[[ "$VERSION_FILE" == "$CMAKE_VERSION" ]] || fail "VERSION ($VERSION_FILE) != CMake ($CMAKE_VERSION)"
grep -Eq 'target_sources\(argus PRIVATE app/argus\.rc([ )]| )' "$ROOT/CMakeLists.txt" || fail 'Ressource Windows absente de la cible CMake.'
grep -Fq 'enable_language(RC)' "$ROOT/CMakeLists.txt" || fail 'Langage RC non activé sous Windows.'
grep -Fq '../assets/branding/argus-icon.ico' "$ROOT/app/argus.rc" || fail 'Chemin de l’icône dans le fichier RC incorrect.'
[[ -s "$ROOT/assets/branding/argus-icon.ico" ]] || fail 'Icône ICO manquante.'
[[ -s "$ROOT/assets/branding/argus-icon.png" ]] || fail 'Icône PNG manquante.'
[[ -s "$ROOT/assets/branding/argus-icon.svg" ]] || fail 'Icône SVG manquante.'
grep -Fq "PRODUCT_VERSION \"$VERSION_FILE\"" "$ROOT/packaging/windows/installer.nsi" || fail 'Version NSIS par défaut non alignée.'
bash -n "$ROOT/scripts/validate-kali-release.sh" "$ROOT/scripts/package-linux-deb.sh" "$ROOT/scripts/verify-deb-package.sh" || fail 'Erreur de syntaxe dans un script de packaging.'
printf 'OK: métadonnées %s, ressources Windows et icônes vérifiées.\n' "$VERSION_FILE"
