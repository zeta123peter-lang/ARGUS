#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 /path/to/ARGUS-Professional-*.deb" >&2
  exit 2
fi

PACKAGE="$1"
[[ -f "$PACKAGE" ]] || { echo "Paquet introuvable: $PACKAGE" >&2; exit 1; }
command -v dpkg-deb >/dev/null || { echo 'dpkg-deb est requis.' >&2; exit 1; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXPECTED_VERSION="${ARGUS_EXPECTED_VERSION:-$(sed -nE 's/^project\([^ ]+ VERSION ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p' "$ROOT/CMakeLists.txt" | head -n1)}"
[[ -n "$EXPECTED_VERSION" ]] || { echo 'Impossible de déterminer la version ARGUS depuis CMakeLists.txt.' >&2; exit 1; }
PACKAGE_NAME="$(dpkg-deb -f "$PACKAGE" Package)"
PACKAGE_VERSION="$(dpkg-deb -f "$PACKAGE" Version)"
PACKAGE_ARCH="$(dpkg-deb -f "$PACKAGE" Architecture)"
PACKAGE_DEPENDS="$(dpkg-deb -f "$PACKAGE" Depends 2>/dev/null || true)"
CONTENTS="$(dpkg-deb -c "$PACKAGE")"

printf 'Package: %s\nVersion: %s\nArchitecture: %s\nDepends: %s\n' \
  "$PACKAGE_NAME" "$PACKAGE_VERSION" "$PACKAGE_ARCH" "$PACKAGE_DEPENDS"

[[ "$PACKAGE_NAME" == 'argus-professional' ]] || {
  echo "Nom de paquet inattendu: $PACKAGE_NAME" >&2; exit 1;
}
[[ "$PACKAGE_VERSION" == "$EXPECTED_VERSION" ]] || {
  echo "Version inattendue: $PACKAGE_VERSION (attendu: $EXPECTED_VERSION)" >&2; exit 1;
}
[[ "$PACKAGE_ARCH" =~ ^(amd64|arm64|i386|armhf)$ ]] || {
  echo "Architecture Debian non prise en charge: $PACKAGE_ARCH" >&2; exit 1;
}
grep -Fq 'libqt6sql6-sqlite' <<<"$PACKAGE_DEPENDS" || {
  echo 'Dépendance SQLite Qt6 manquante.' >&2; exit 1;
}

# dpkg-deb -c affiche les chemins sous la forme ./usr/..., pas /usr/...
NORMALIZED_CONTENTS="$(sed -E 's#(^|[[:space:]])\./#\1/#g' <<<"$CONTENTS")"
for expected in \
  '/usr/bin/argus' \
  '/usr/share/applications/argus.desktop' \
  '/usr/share/icons/hicolor/scalable/apps/argus.svg'; do
  grep -Fq "$expected" <<<"$NORMALIZED_CONTENTS" || {
    echo "Fichier attendu absent du paquet: $expected" >&2
    exit 1
  }
done

# Le lanceur doit être exécutable dans l'archive Debian.
grep -Eq '^-rwx[^[:space:]]*[[:space:]].*/usr/bin/argus([[:space:]]|$)' <<<"$NORMALIZED_CONTENTS" || {
  echo 'Le binaire /usr/bin/argus ne semble pas exécutable.' >&2
  exit 1
}

echo 'Vérification du paquet Debian réussie.'
