rule CWE94_Base64_To_Dynamic_Exec_JS
{
    meta:
        cwe = "CWE-94"
        severity = "medium"
        description = "Literal base64 panjang + decoder + eksekusi dinamis (JS)"
    strings:
        $b64 = /[A-Za-z0-9+\/]{60,}={0,2}/
        $d1 = "atob(" nocase
        $d2 = /Buffer\.from\([^)\n]{0,200}base64/ nocase
        $s1 = "eval(" nocase
        $s2 = "new Function(" nocase
        $s3 = "child_process" nocase
    condition:
        $b64 and any of ($d*) and any of ($s*)
}

rule CWE94_Hex_Escape_To_Exec
{
    meta:
        cwe = "CWE-94"
        severity = "medium"
        description = "Deretan escape heksadesimal panjang + eksekusi dinamis"
    strings:
        $hex = /(\\x[0-9a-fA-F]{2}){12,}/
        $s1 = "eval(" nocase
        $s2 = "Function(" nocase
        $s3 = "child_process" nocase
        $s4 = /\bexecSync?\(/
    condition:
        $hex and any of ($s*)
}

rule CWE94_Shell_Base64_Pipe
{
    meta:
        cwe = "CWE-94"
        severity = "high"
        description = "echo <b64> | base64 -d | sh"
    strings:
        $a = /base64\s+(-d|--decode|-D)[^\n]{0,40}\|\s*(ba|z)?sh\b/ nocase
    condition:
        $a
}

rule CWE94_Python_Decode_Exec
{
    meta:
        cwe = "CWE-94"
        severity = "high"
        description = "exec/eval(b64decode(...)) di Python"
    strings:
        $a = /(exec|eval)\s*\(\s*[^\n]{0,60}(b64decode|unhexlify|fromhex|zlib\.decompress)/
    condition:
        $a
}

rule CWE94_FromCharCode_Eval
{
    meta:
        cwe = "CWE-94"
        severity = "medium"
        description = "String.fromCharCode dengan banyak angka + eval"
    strings:
        $a = /String\.fromCharCode\s*\((\s*\d+\s*,){8,}/
        $e = /\beval\s*\(/
    condition:
        all of them
}

rule CWE94_Bidi_Control_Chars
{
    meta:
        cwe = "CWE-94"
        severity = "medium"
        description = "Karakter bidi override di kode (Trojan Source)"
    strings:
        $b1 = { E2 80 AA } $b2 = { E2 80 AB } $b3 = { E2 80 AC } $b4 = { E2 80 AD } $b5 = { E2 80 AE }
        $b6 = { E2 81 A6 } $b7 = { E2 81 A7 } $b8 = { E2 81 A8 } $b9 = { E2 81 A9 }
    condition:
        any of them
}
