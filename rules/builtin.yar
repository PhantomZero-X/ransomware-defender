/*
    defender built-in YARA rules.

    Small, explainable starter set — behavior patterns, not family
    signatures. For real coverage add a maintained public rule set with
    `defender scan <path> --yara <rules-dir>` (see README).

    Scoring convention: meta.score is the points a match adds to a file's
    defender score (capped at 100 total YARA points per file). Rules
    without meta.score default to 50, or use meta.severity
    (critical=80, high=60, medium=40, low=20).
*/

import "pe"

rule Defender_Ransomware_ShadowCopyDeletion
{
    meta:
        description = "Deletes shadow copies / backups / recovery options"
        score = 70
        severity = "high"
    strings:
        $a = "vssadmin delete shadows" nocase wide ascii
        $b = "vssadmin.exe delete" nocase wide ascii
        $c = "wbadmin delete catalog" nocase wide ascii
        $d = "recoveryenabled no" nocase wide ascii
        $e = "shadowcopy delete" nocase wide ascii
        $f = "bcdedit /set" nocase wide ascii
    condition:
        any of ($a, $b, $c, $d, $e) or ($f and $d)
}

rule Defender_Ransomware_Note
{
    meta:
        description = "Ransom-note language (two or more phrases)"
        score = 60
        severity = "high"
    strings:
        $a = "your files have been encrypted" nocase wide ascii
        $b = "all your files are encrypted" nocase wide ascii
        $c = "decrypt your files" nocase wide ascii
        $d = "pay the ransom" nocase wide ascii
        $e = "your documents, photos, databases" nocase wide ascii
        $f = "send bitcoin" nocase wide ascii
    condition:
        2 of them
}

rule Defender_ReverseShell
{
    meta:
        description = "Reverse-shell command patterns"
        score = 65
        severity = "high"
    strings:
        $a = "bash -i >& /dev/tcp" nocase ascii
        $b = "nc -e /bin/sh" nocase ascii
        $c = "nc -e /bin/bash" nocase ascii
        $d = "ncat -e " nocase ascii
        $e = "socat exec:" nocase ascii
        $f = "/dev/tcp/" nocase ascii
        $g = "sh -i >&" nocase ascii
    condition:
        any of ($a, $b, $c, $d, $e, $g) or ($f and $g)
}

rule Defender_DownloadAndExecute
{
    meta:
        description = "Downloads remote code and executes it"
        score = 55
        severity = "high"
    strings:
        $dl_ps = "downloadstring" nocase wide ascii
        $exec_ps = "invoke-expression" nocase wide ascii
        $curl = "curl -" nocase ascii
        $wget = "wget " nocase ascii
        $chmod = "chmod +x" nocase ascii
        $pipe_sh = "| sh" ascii
        $pipe_bash = "| bash" ascii
    condition:
        ($dl_ps and $exec_ps)
        or (($curl or $wget) and ($chmod or $pipe_sh or $pipe_bash))
}

rule Defender_SuspiciousPowerShell
{
    meta:
        description = "Hidden or encoded PowerShell execution"
        score = 45
        severity = "medium"
    strings:
        $ps = "powershell" nocase wide ascii
        $enc = "-encodedcommand" nocase wide ascii
        $enc_short = "-enc " nocase wide ascii
        $hidden = "-windowstyle hidden" nocase wide ascii
        $hidden_short = "-w hidden" nocase wide ascii
        $bypass = "executionpolicy bypass" nocase wide ascii
        $bypass_short = "-ep bypass" nocase wide ascii
    condition:
        $ps and (any of ($enc, $enc_short, $hidden, $hidden_short, $bypass, $bypass_short))
}

rule Defender_CryptoMiner
{
    meta:
        description = "Cryptocurrency miner strings / mining-pool protocol"
        score = 50
        severity = "medium"
    strings:
        $a = "stratum+tcp://" nocase wide ascii
        $b = "stratum+ssl://" nocase wide ascii
        $c = "xmrig" nocase wide ascii
        $d = "mining pool" nocase wide ascii
        $e = "hashrate" nocase wide ascii
    condition:
        any of ($a, $b) or 2 of ($c, $d, $e)
}

rule Defender_PE_ProcessInjection
{
    meta:
        description = "PE imports the classic process-injection API trio"
        score = 60
        severity = "high"
    condition:
        pe.is_pe
        and pe.imports("kernel32.dll", "VirtualAllocEx")
        and pe.imports("kernel32.dll", "WriteProcessMemory")
        and pe.imports("kernel32.dll", "CreateRemoteThread")
}

rule Defender_PE_KeyloggerSpyware
{
    meta:
        description = "PE imports keyboard-hooking APIs used by keyloggers"
        score = 55
        severity = "high"
    condition:
        pe.is_pe
        and pe.imports("user32.dll", "GetAsyncKeyState")
        and pe.imports("user32.dll", "SetWindowsHookExA")
}
