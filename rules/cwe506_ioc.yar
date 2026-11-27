rule CWE506_Raw_IP_URL
{
    meta:
        cwe = "CWE-506"
        severity = "low"
        description = "URL dengan host IP mentah"
    strings:
        $a = /https?:\/\/([0-9]{1,3}\.){3}[0-9]{1,3}(:[0-9]{2,5})?\//
    condition:
        $a
}

rule CWE506_Tunnel_Paste_Webhook_Services
{
    meta:
        cwe = "CWE-506"
        severity = "medium"
        description = "Layanan tunnel/paste/webhook yang sering dipakai sebagai C2 atau exfil"
    strings:
        $a1 = /[a-z0-9-]+\.ngrok(-free)?\.(io|app|dev)/ nocase
        $a2 = "trycloudflare.com" nocase
        $a3 = "pastebin.com/raw" nocase
        $a4 = /discord(app)?\.com\/api\/webhooks\// nocase
        $a5 = /api\.telegram\.org\/bot[0-9]+:/ nocase
        $a6 = "webhook.site" nocase
        $a7 = "transfer.sh" nocase
        $a8 = ".duckdns.org" nocase
        $a9 = /\.(oast\.(fun|pro|live|site|online|me)|interact\.sh)/ nocase
    condition:
        any of them
}
