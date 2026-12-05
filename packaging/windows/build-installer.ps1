$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$Build = Join-Path $Root 'build-windows-release'
$Stage = Join-Path $Root 'packaging/windows/stage'
$QtBin = $env:QT_BIN
$Nsis = $env:NSIS_MAKENSIS
$CMakeText = Get-Content (Join-Path $Root 'CMakeLists.txt') -Raw
if ($CMakeText -notmatch '(?m)^project\([^ ]+ VERSION ([0-9]+\.[0-9]+\.[0-9]+)') { throw 'Impossible de lire PROJECT_VERSION dans CMakeLists.txt.' }
$Version = $Matches[1]
$VersionParts = $Version.Split('.')
$VersionMajor = [int]$VersionParts[0]
$VersionMinor = [int]$VersionParts[1]
$VersionPatch = [int]$VersionParts[2]
$Installer = Join-Path $Root "ARGUS-Professional-$Version-Setup.exe"

if (-not $QtBin) { throw 'Définir QT_BIN vers le dossier bin de Qt 6 (contenant windeployqt.exe).' }
if (-not $Nsis) { $Nsis = 'makensis.exe' }
$Windeploy = Join-Path $QtBin 'windeployqt.exe'
if (-not (Test-Path $Windeploy -PathType Leaf)) { throw "windeployqt.exe introuvable : $Windeploy" }
# Resolve NSIS explicitly so both PATH names and absolute paths are supported.
$NsisCommand = Get-Command $Nsis -ErrorAction SilentlyContinue
if (-not $NsisCommand -and (Test-Path $Nsis -PathType Leaf)) {
  $NsisCommand = Get-Item $Nsis
}
if (-not $NsisCommand) { throw "NSIS makensis.exe introuvable : $Nsis" }
$NsisPath = $NsisCommand.Source
if (-not $NsisPath) { $NsisPath = $NsisCommand.Definition }
if (-not (Test-Path $NsisPath -PathType Leaf)) { throw "Chemin NSIS invalide : $NsisPath" }

cmake -S $Root -B $Build -G 'Visual Studio 17 2022' -A x64 -DBUILD_TESTING=ON
if ($LASTEXITCODE -ne 0) { throw 'Configuration CMake échouée.' }
cmake --build $Build --config Release --parallel 2
if ($LASTEXITCODE -ne 0) { throw 'Compilation ARGUS échouée.' }
ctest --test-dir $Build -C Release --output-on-failure
if ($LASTEXITCODE -ne 0) { throw 'Les tests CTest ont échoué.' }

$Executable = Join-Path $Build 'Release/argus.exe'
if (-not (Test-Path $Executable -PathType Leaf)) { throw "Exécutable compilé introuvable : $Executable" }
if (Test-Path $Stage) { Remove-Item $Stage -Recurse -Force }
New-Item $Stage -ItemType Directory | Out-Null
Copy-Item $Executable $Stage
$BrandIcon = Join-Path $Root 'assets/branding/argus-icon.ico'
if (-not (Test-Path $BrandIcon -PathType Leaf)) { throw "Icône ARGUS Windows introuvable : $BrandIcon" }
Copy-Item $BrandIcon (Join-Path $Stage 'argus-icon.ico')

& $Windeploy --release --compiler-runtime --no-translations (Join-Path $Stage 'argus.exe')
if ($LASTEXITCODE -ne 0) { throw 'Déploiement des dépendances Qt échoué.' }
$StagedExecutable = Join-Path $Stage 'argus.exe'
if (-not (Test-Path $StagedExecutable -PathType Leaf)) { throw 'Le binaire ARGUS est absent du répertoire de staging.' }
if ((Get-Item $StagedExecutable).Length -le 0) { throw 'Le binaire ARGUS déployé est vide.' }
$PayloadFiles = @(Get-ChildItem $Stage -Recurse -File)
if ($PayloadFiles.Count -lt 2) { throw 'Le staging ne contient pas les dépendances de déploiement attendues.' }
$QtSqlPlugin = Get-ChildItem (Join-Path $Stage 'sqldrivers') -Filter '*sqlite*' -File -ErrorAction SilentlyContinue
if (-not $QtSqlPlugin) { throw 'Le plugin Qt SQL SQLite n’a pas été déployé dans sqldrivers : le stockage ARGUS ne sera pas opérationnel.' }

Push-Location $Root
try {
  & $NsisPath "/DPRODUCT_VERSION=$Version" "/DPRODUCT_VERSION_MAJOR=$VersionMajor" "/DPRODUCT_VERSION_MINOR=$VersionMinor" "/DPRODUCT_VERSION_PATCH=$VersionPatch" "/DSTAGE_DIR=$Stage" (Join-Path $PSScriptRoot 'installer.nsi')
  if ($LASTEXITCODE -ne 0) { throw 'Création de l’installateur NSIS échouée.' }
} finally { Pop-Location }

if (-not (Test-Path $Installer -PathType Leaf)) { throw "L’installateur attendu n’a pas été créé : $Installer" }
$Info = Get-Item $Installer
if ($Info.Length -le 0) { throw 'Le fichier installateur généré est vide.' }
Write-Host "Installateur créé et vérifié : $($Info.FullName) ($($Info.Length) octets)"
