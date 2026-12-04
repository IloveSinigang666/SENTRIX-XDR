; Aegis EDR NSIS installer hooks (Tauri).
; POSTINSTALL registers and starts the control-plane service; PREUNINSTALL
; lifts containment, stops and deletes it. The SQLite database and the
; quarantine vault under %ProgramData%\AegisEDR are intentionally kept so a
; reinstall keeps this device's identity and history.

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Installing the Kyo EDR control plane service…"
  nsExec::ExecToLog '"$INSTDIR\resources\aegis-service.exe" svc install'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Service registration returned $0 (it may already exist)."
  ${EndIf}

  ; interactive users may start/stop but not reconfigure (locked decision);
  ; the binary already applies this DACL, re-assert here for upgrades
  nsExec::ExecToLog 'sc.exe failure aegis-edr reset= 86400 actions= restart/5000/restart/10000/restart/30000'
  Pop $0

  DetailPrint "Starting the Kyo EDR service…"
  nsExec::ExecToLog 'net.exe start aegis-edr'
  Pop $0

  ; Sysmon powers the injection/remote-thread/memory-access detectors
  ; (EID 7/8/10/13). Install it when absent - non-fatal on any failure
  ; (offline machines, AV interference); the app offers a manual retry.
  nsExec::ExecToLog 'sc.exe query Sysmon64'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Sysmon not found - installing with the bundled config…"
    nsExec::ExecToLog 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\resources\install-sysmon.ps1" -Config "$INSTDIR\resources\sysmon-config.xml"'
    Pop $0
    ${If} $0 != 0
      DetailPrint "Sysmon install returned $0 (the app can install it later from the repair screen)."
    ${EndIf}
  ${Else}
    DetailPrint "Sysmon already installed - refreshing its config…"
    nsExec::ExecToLog 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\resources\install-sysmon.ps1" -Config "$INSTDIR\resources\sysmon-config.xml"'
    Pop $0
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DetailPrint "Lifting containment and removing firewall rules…"
  nsExec::ExecToLog '"$INSTDIR\resources\aegis-service.exe" svc cleanup'
  Pop $0

  DetailPrint "Stopping the Kyo EDR service…"
  nsExec::ExecToLog 'net.exe stop aegis-edr'
  Pop $0

  DetailPrint "Deleting the service registration…"
  nsExec::ExecToLog '"$INSTDIR\resources\aegis-service.exe" svc uninstall'
  Pop $0
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; database, logs and vault deliberately kept under %ProgramData%\AegisEDR
!macroend
