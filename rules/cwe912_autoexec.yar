rule CWE912_FolderOpen_With_Payload
{
    meta:
        cwe = "CWE-912"
        severity = "high"
        description = "tasks.json runOn folderOpen + perintah unduh/decode/powershell di berkas yang sama"
    strings:
        $open = /"runOn"\s*:\s*"folderOpen"/
        $p1 = /\b(curl|wget|certutil|bitsadmin)\b/ nocase
        $p2 = /\bbase64\b|FromBase64String|\batob\(/ nocase
        $p3 = /\bpowershell(\.exe)?\b|\bpwsh\b|Invoke-WebRequest|Invoke-Expression/ nocase
    condition:
        $open and any of ($p*)
}

rule CWE912_Hidden_Terminal_Task
{
    meta:
        cwe = "CWE-912"
        severity = "low"
        description = "Task disembunyikan (reveal never) bersama runOn folderOpen"
    strings:
        $open = /"runOn"\s*:\s*"folderOpen"/
        $hide = /"reveal"\s*:\s*"never"/
    condition:
        all of them
}

rule CWE912_Hooks_Path_Config
{
    meta:
        cwe = "CWE-912"
        severity = "low"
        description = "Menetapkan core.hooksPath ke direktori di dalam repo (umum untuk husky/lefthook; korelasi dengan isi hook diputuskan oleh lapisan Python)"
    strings:
        $set = /git[ \t]+config[ \t]+(--[a-z-]+[ \t]+)*core\.hooksPath[ \t]+["']?[A-Za-z0-9_.\/~${}-]+/ nocase
        $c   = /-c[ \t]+core\.hooksPath=[^ \t\r\n]+/ nocase
    condition:
        any of them
}

rule CWE912_DevContainer_Host_Command
{
    meta:
        cwe = "CWE-912"
        severity = "medium"
        description = "devcontainer initializeCommand (berjalan di host) memuat unduhan"
    strings:
        $a = /"initializeCommand"\s*:\s*(\[|")[^\n]{0,300}(curl|wget|powershell|base64)/ nocase
    condition:
        $a
}
