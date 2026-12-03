; Aegis EDR NSIS installer hooks (Tauri).
; POSTINSTALL registers and starts the control-plane service; PREUNINSTALL
; lifts containment, stops and deletes it. The SQLite database and the
; quarantine vault under %ProgramData%\AegisEDR are intentionally kept so a
; reinstall keeps this device's identity and history.

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Installing the Aegis EDR control plane service…"
  nsExec::ExecToLog '"$INSTDIR\resources\aegis-service.exe" svc install'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Service registration returned $0 (it may already exist)."
  ${EndIf}

  ; interactive users may start/stop but not reconfigure (locked decision);
  ; the binary already applies this DACL, re-assert here for upgrades
  nsExec::ExecToLog 'sc.exe failure aegis-edr reset= 86400 actions= restart/5000/restart/10000/restart/30000'
  Pop $0

  DetailPrint "Starting the Aegis EDR service…"
  nsExec::ExecToLog 'net.exe start aegis-edr'
  Pop $0
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DetailPrint "Lifting containment and removing firewall rules…"
  nsExec::ExecToLog '"$INSTDIR\resources\aegis-service.exe" svc cleanup'
  Pop $0

  DetailPrint "Stopping the Aegis EDR service…"
  nsExec::ExecToLog 'net.exe stop aegis-edr'
  Pop $0

  DetailPrint "Deleting the service registration…"
  nsExec::ExecToLog '"$INSTDIR\resources\aegis-service.exe" svc uninstall'
  Pop $0
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; database, logs and vault deliberately kept under %ProgramData%\AegisEDR
!macroend
