!include "MUI2.nsh"
!ifndef PRODUCT_VERSION
  !define PRODUCT_VERSION "6.06.2"
!endif
!ifndef PRODUCT_VERSION_MAJOR
  !define PRODUCT_VERSION_MAJOR "6"
!endif
!ifndef PRODUCT_VERSION_MINOR
  !define PRODUCT_VERSION_MINOR "6"
!endif
!ifndef PRODUCT_VERSION_PATCH
  !define PRODUCT_VERSION_PATCH "0"
!endif
!ifndef STAGE_DIR
  !define STAGE_DIR "stage"
!endif

!define PRODUCT_NAME "ARGUS Professional"
!define PRODUCT_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\ARGUSProfessional"

Name "${PRODUCT_NAME} ${PRODUCT_VERSION}"
OutFile "ARGUS-Professional-${PRODUCT_VERSION}-Setup.exe"
InstallDir "$PROGRAMFILES64\ARGUS Professional"
InstallDirRegKey HKLM "${PRODUCT_KEY}" "InstallLocation"
RequestExecutionLevel admin
SetCompressor /SOLID lzma

VIProductVersion "${PRODUCT_VERSION_MAJOR}.${PRODUCT_VERSION_MINOR}.${PRODUCT_VERSION_PATCH}.0"
VIAddVersionKey "ProductName" "${PRODUCT_NAME}"
VIAddVersionKey "ProductVersion" "${PRODUCT_VERSION}"
VIAddVersionKey "FileDescription" "ARGUS authorized cybersecurity assessment platform"
VIAddVersionKey "LegalCopyright" "ARGUS Project"

!define MUI_ICON "${STAGE_DIR}\argus-icon.ico"
!define MUI_UNICON "${STAGE_DIR}\argus-icon.ico"
!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Section "${PRODUCT_NAME}" SEC_MAIN
  SetShellVarContext all
  SetOutPath "$INSTDIR"
  File /r "${STAGE_DIR}\*"
  IfFileExists "$INSTDIR\argus.exe" payload_ok 0
    Abort "The ARGUS executable is missing from the installer payload."
  payload_ok:

  CreateDirectory "$SMPROGRAMS\ARGUS Professional"
  CreateShortcut "$SMPROGRAMS\ARGUS Professional\ARGUS.lnk" "$INSTDIR\argus.exe" "" "$INSTDIR\argus-icon.ico" 0
  CreateShortcut "$DESKTOP\ARGUS Professional.lnk" "$INSTDIR\argus.exe" "" "$INSTDIR\argus-icon.ico" 0
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  WriteRegStr HKLM "${PRODUCT_KEY}" "DisplayName" "${PRODUCT_NAME}"
  WriteRegStr HKLM "${PRODUCT_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKLM "${PRODUCT_KEY}" "Publisher" "ARGUS Project"
  WriteRegStr HKLM "${PRODUCT_KEY}" "DisplayIcon" "$INSTDIR\argus.exe"
  WriteRegStr HKLM "${PRODUCT_KEY}" "QuietUninstallString" '$"$INSTDIR\Uninstall.exe$" /S' 
  WriteRegStr HKLM "${PRODUCT_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${PRODUCT_KEY}" "UninstallString" '$"$INSTDIR\Uninstall.exe$"'
  WriteRegDWORD HKLM "${PRODUCT_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${PRODUCT_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  Delete "$SMPROGRAMS\ARGUS Professional\ARGUS.lnk"
  RMDir "$SMPROGRAMS\ARGUS Professional"
  Delete "$DESKTOP\ARGUS Professional.lnk"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir /r "$INSTDIR"
  DeleteRegKey HKLM "${PRODUCT_KEY}"
SectionEnd
