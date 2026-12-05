; Ganchos do instalador NSIS do NEXUS VPN.
; O túnel roda no serviço "NexusVPN" (SYSTEM), independente da janela.

!macro NSIS_HOOK_PREINSTALL
  ; atualização: para o serviço antigo antes de substituir os arquivos
  nsExec::ExecToLog 'sc.exe stop NexusVPN'
  Pop $0
  Sleep 1500
!macroend

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Instalando o serviço NEXUS VPN..."
  nsExec::ExecToLog '"$INSTDIR\nexus-svc.exe" install'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION "Não foi possível instalar o serviço NEXUS VPN (código $0). Execute o instalador como administrador."
  ${EndIf}
  CreateShortCut "$SMPROGRAMS\NEXUS VPN - Linha de comando.lnk" "$SYSDIR\cmd.exe" '/k "$INSTDIR\nexusctl.exe" status'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DetailPrint "Parando o serviço e removendo adaptador, rotas e regras DNS..."
  nsExec::ExecToLog '"$INSTDIR\nexus-svc.exe" uninstall'
  Pop $0
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "NEXUS VPN"
  Delete "$SMPROGRAMS\NEXUS VPN - Linha de comando.lnk"
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $UpdateMode <> 1
    ; desinstalação completa: remove estado local (credenciais do dispositivo) e logs
    RMDir /r "$COMMONAPPDATA\NEXUS VPN"
  ${EndIf}
!macroend
