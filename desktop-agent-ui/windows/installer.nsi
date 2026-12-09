Unicode true
ManifestDPIAware true

!include "MUI2.nsh"
!include "installer-hooks.nsh"

!ifndef PRODUCT_VERSION
  !define PRODUCT_VERSION "0.0.0"
!endif
!define PRODUCT_NAME "PPAASS Desktop Agent"
!define PRODUCT_EXE "desktop-agent-ui.exe"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\ppaass-desktop-agent"

Name "${PRODUCT_NAME}"
OutFile "..\..\dist\windows\PPAASS-Desktop-Agent-${PRODUCT_VERSION}-setup.exe"
InstallDir "$PROGRAMFILES64\PPAASS Desktop Agent"
RequestExecutionLevel admin
SetCompressor /SOLID lzma

!define MUI_ICON "..\..\dist\windows\stage\icon.ico"
!define MUI_UNICON "..\..\dist\windows\stage\icon.ico"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

Section "Install"
  !insertmacro PPAASS_REMOVE_AGENT_SERVICE
  SetOutPath "$INSTDIR"
  File /r "..\..\dist\windows\stage\*"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  CreateDirectory "$SMPROGRAMS\PPAASS Desktop Agent"
  CreateShortCut "$SMPROGRAMS\PPAASS Desktop Agent\PPAASS Desktop Agent.lnk" "$INSTDIR\${PRODUCT_EXE}"
  CreateShortCut "$DESKTOP\PPAASS Desktop Agent.lnk" "$INSTDIR\${PRODUCT_EXE}"

  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayName" "${PRODUCT_NAME}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "Publisher" "PPAASS"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\icon.ico"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "UninstallString" "$INSTDIR\uninstall.exe"
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoRepair" 1

  !insertmacro PPAASS_INSTALL_AGENT_SERVICE
SectionEnd

Section "Uninstall"
  !insertmacro PPAASS_REMOVE_AGENT_SERVICE
  Delete "$DESKTOP\PPAASS Desktop Agent.lnk"
  Delete "$SMPROGRAMS\PPAASS Desktop Agent\PPAASS Desktop Agent.lnk"
  RMDir "$SMPROGRAMS\PPAASS Desktop Agent"
  Delete "$INSTDIR\resources\config\agent.toml"
  RMDir "$INSTDIR\resources\config"
  RMDir "$INSTDIR\resources"
  Delete "$INSTDIR\desktop-agent-ui.exe"
  Delete "$INSTDIR\icon.ico"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNINSTALL_KEY}"
  !insertmacro PPAASS_REMOVE_AGENT_CONFIG
SectionEnd
