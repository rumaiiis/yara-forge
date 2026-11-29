rule webshell_generic_php : webshell
{
    meta:
        author = "Rumais PP"
        description = "Detects common PHP web shell patterns including eval, system, and passthru calls with obfuscation"
        date = "2026-11-30"
        reference = "https://attack.mitre.org/techniques/T1505/003/"
        mitre_technique = "T1505.003"
        severity = "high"

    strings:
        $eval1 = "eval(" ascii nocase
        $eval2 = "assert(" ascii nocase
        $exec1 = "system(" ascii nocase
        $exec2 = "passthru(" ascii nocase
        $exec3 = "shell_exec(" ascii nocase
        $exec4 = "exec(" ascii nocase
        $exec5 = "popen(" ascii nocase
        $obf1 = "base64_decode(" ascii nocase
        $obf2 = "str_rot13(" ascii nocase
        $obf3 = "gzinflate(" ascii nocase
        $cmd1 = "cmd.exe" ascii nocase
        $cmd2 = "/bin/sh" ascii
        $cmd3 = "/bin/bash" ascii
        $input1 = "$_GET[" ascii
        $input2 = "$_POST[" ascii
        $input3 = "$_REQUEST[" ascii

    condition:
        filesize < 500KB and
        (
            (1 of ($eval*) and 1 of ($exec*)) or
            (1 of ($obf*) and 1 of ($exec*)) or
            (1 of ($input*) and 1 of ($exec*) and 1 of ($cmd*))
        )
}
