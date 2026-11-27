rule CWE494_Download_Pipe_Shell
{
    meta:
        cwe = "CWE-494"
        severity = "medium"
        description = "Unduhan diteruskan langsung ke shell (curl|wget ... | sh, iwr ... | iex)"
    strings:
        $unix = /(curl|wget)[^\n|;&]{0,200}\|\s*(sudo\s+)?(ba|z|da|k)?sh\b/ nocase
        $ps   = /(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)[^\n|]{0,200}\|\s*(iex|Invoke-Expression)/ nocase
        $ps2  = /(iex|Invoke-Expression)[^\n]{0,60}DownloadString/ nocase
    condition:
        any of them
}

rule CWE494_Lifecycle_Script_With_Download
{
    meta:
        cwe = "CWE-494"
        severity = "medium"
        description = "package.json: skrip lifecycle memuat curl/wget/iwr"
    strings:
        $lc  = /"(preinstall|install|postinstall|prepare)"\s*:\s*"[^"\n]{0,400}(curl|wget|iwr|Invoke-WebRequest|certutil)/ nocase
    condition:
        $lc
}

rule CWE494_Interpreter_Remote_Code
{
    meta:
        cwe = "CWE-494"
        severity = "medium"
        description = "node/python -e|-c memuat URL"
    strings:
        $a = /\b(node|python3?|ruby|perl|php)\s+-[ec]\b[^\n]{0,300}https?:\/\//
    condition:
        $a
}
