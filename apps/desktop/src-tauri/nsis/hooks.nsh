!macro NSIS_HOOK_PREUNINSTALL
  ; Guard explicit app-data removal during interactive uninstall so keys & vaults are never lost accidentally (§26, §30 #14).
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
  ${AndIf} $PassiveMode <> 1
    IfSilent +4 0
      MessageBox MB_YESNO|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "You checked 'Delete app data'. This permanently deletes local SAKRYPT DPAPI keys, contact trust settings, and any vaults stored in AppData. Click YES to permanently erase them, or NO to uninstall SAKRYPT while keeping your data safe." IDYES +2
        StrCpy $DeleteAppDataCheckboxState 0
  ${EndIf}
!macroend
