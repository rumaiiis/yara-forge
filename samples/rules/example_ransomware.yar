rule ransomware_indicators : ransomware
{
    meta:
        author = "Rumais PP"
        description = "Detects common ransomware behaviour indicators including shadow copy deletion and recovery disabling"
        date = "2026-11-30"
        reference = "https://attack.mitre.org/techniques/T1490/"
        mitre_technique = "T1490"
        severity = "critical"

    strings:
        $shadow1 = "vssadmin delete shadows" ascii nocase
        $shadow2 = "vssadmin.exe delete shadows" ascii nocase
        $shadow3 = "wmic shadowcopy delete" ascii nocase
        $recovery1 = "bcdedit /set" ascii nocase
        $recovery2 = "recoveryenabled no" ascii nocase
        $recovery3 = "bootstatuspolicy ignoreallfailures" ascii nocase
        $wipe1 = "cipher /w:" ascii nocase
        $ransom_note1 = "your files have been encrypted" ascii nocase wide
        $ransom_note2 = "bitcoin" ascii nocase wide
        $ransom_note3 = "pay the ransom" ascii nocase wide
        $ransom_note4 = "decrypt your files" ascii nocase wide
        $extension1 = ".locked" ascii
        $extension2 = ".encrypted" ascii
        $extension3 = ".crypt" ascii

    condition:
        filesize < 5MB and
        (
            (2 of ($shadow*)) or
            (1 of ($shadow*) and 1 of ($recovery*)) or
            (1 of ($shadow*) and 2 of ($ransom_note*)) or
            (3 of ($ransom_note*) and 1 of ($extension*))
        )
}
