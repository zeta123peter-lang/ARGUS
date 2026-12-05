# Validation des paquets ARGUS 6.05.2

Ce document distingue les contrôles automatisés des validations qui doivent être
exécutées sur les systèmes cibles. Une archive source ou un contrôle statique ne
constitue pas une preuve qu'un installateur fonctionne sur Windows ou Linux.

## Debian / Kali Linux

Prérequis : CMake, Ninja, compilateur C++20, Qt 6 avec les modules utilisés par
ARGUS, `dpkg-deb`, `fakeroot` si requis par la distribution, et CTest.

Depuis la racine du dépôt :

```bash
JOBS=2 ./scripts/package-linux-deb.sh
```

Le script configure une construction Release, compile, exécute CTest, crée le
paquet DEB et appelle `scripts/verify-deb-package.sh`.

Pour contrôler un paquet déjà créé :

```bash
./scripts/verify-deb-package.sh ./build-linux-release/ARGUS-Professional-*.deb
```

Pour installer sur une machine de test Debian/Kali (pas sur une machine de
production sans validation préalable) :

```bash
sudo apt install ./build-linux-release/ARGUS-Professional-*.deb
argus
```

Vérifier également le lanceur du menu, le chargement du pilote Qt SQLite, la
création de la base locale et la désinstallation via `sudo apt remove
argus-professional`.

## Windows 10/11 x64

Prérequis : Visual Studio 2022 avec outils C++, CMake, Qt 6 x64, `windeployqt`
et NSIS. Définir `QT_BIN` vers le dossier `bin` de Qt. Puis lancer PowerShell :

```powershell
$env:QT_BIN = 'C:\Qt\6.x.x\msvc2022_64\bin'
.\packaging\windows\build-installer.ps1
```

Le script compile, exécute CTest, déploie les bibliothèques Qt et crée
l'installateur NSIS. Tester ensuite dans une machine virtuelle Windows propre :
installation, lancement, persistance des données, accès au plugin SQLite Qt,
entrée « Applications installées », raccourcis et désinstallation complète.

## Critères de publication

- Aucun paquet n'est déclaré validé sans installation et lancement sur le système cible.
- Les résultats CTest et les journaux de compilation doivent être conservés.
- Tester une installation neuve et une mise à niveau depuis la version précédente.
- Vérifier les permissions des fichiers de données et la conservation des rapports
  lors d'une désinstallation ; ne pas supprimer les données utilisateur sans
  confirmation explicite.
- Les exécutables ne sont pas signés à ce stade. Ne pas présenter les installateurs
  comme signés ou certifiés.

## Test du vérificateur Debian sans compiler ARGUS

```bash
./scripts/test-deb-package-verifier.sh
```

Ce test construit un paquet de fixture avec `dpkg-deb` pour exercer le vérificateur. Il ne valide ni l'exécutable réel ni l'installation complète.
