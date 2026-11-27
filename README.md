# pregate — pre-clone security gate

Memindai repo **sebelum clone**  untuk 4 kategori:

| Modul | CWE | Isi |
|---|---|---|
| `cwe494_install.py` | CWE-494 | skrip lifecycle npm (+ setup.py), resolusi 1 lompatan (`node x.js`, `npm run y`), cek checksum, dependensi URL |
| `cwe912_autoexec.py` | CWE-912 | `tasks.json` folderOpen (JSONC), `settings.json`, devcontainer, hook git, `core.hooksPath`, hook agen AI |
| `cwe94_obfuscation.py` | CWE-94 | base64/hex/fromCharCode -> sink eksekusi, decode statis rekursif, AST Python, bidi/zero-width |
| `cwe506_ioc.py` + `feeds.py` + `vt.py` | CWE-506 | ekstraksi IP/URL, filter FP, heuristik, feed offline, VirusTotal |
| `rules/*.yar` + `yara_engine.py` | semua | lapisan signature (bisa ditambah tanpa mengubah kode) |
| `correlate.py` | - | dedup, supresi, korelasi lintas-CWE, verdict |

## Pasang
    pip install -r requirements.txt

## Pakai
Cukup satu perintah: semua sumber yang tersedia dipakai otomatis dan statusnya ditampilkan di awal laporan.

    python -m pregate scan https://github.com/owner/repo
    python -m pregate scan ./folder-lokal --json out.json --sarif out.sarif
    python -m pregate safe-clone <url> <dest>        # clone hanya jika lolos gate

| Sumber | Aktif kalau | Kalau tidak ada |
|---|---|---|
| GitHub API | selalu (token opsional) | tanpa token: batas 60/jam, lalu otomatis bare clone |
| Feed abuse.ch/Spamhaus | feed berhasil diunduh/ada cache | dilewati + info |
| VirusTotal | `VT_API_KEY` ada | dilewati + info |
| YARA | `yara-python` terpasang | dilewati + info |

Opsi tambahan: `--bare` (paksa bare clone), `--offline` (matikan feed & VT, untuk repo privat), `--no-yara`, `python -m pregate update-feeds`.

Exit code: `0` PASS, `1` WARN, `2` BLOCK, `3` error fetch.
API key: salin `.env.example` menjadi `.env` lalu isi `VT_API_KEY` dan/atau `GITHUB_TOKEN`.
`.env` dicari di folder kerja lalu root proyek.

## Desain penting
- URL divalidasi ketat (https + host allowlist + regex owner/repo): tidak pernah masuk shell string.
- Fetcher: API GitHub (default), otomatis fallback ke bare clone partial saat rate limit, symlink/submodule tidak diikuti.
- Decode hanya statis. Tidak ada `eval`/`exec`/`import` dari isi repo.
- VT: hanya GET, hanya host (bukan URL penuh), cache SQLite, batas kuota, fail-open: 404 = `unknown`, bukan aman.
- Severity naik hanya lewat korelasi.

## Yang perlu kamu verifikasi sendiri
- URL feed di `config.py` (URLhaus/Feodo/Spamhaus) dan syarat penggunaannya : provider sering mengubahnya.
- Batas kuota & lisensi VirusTotal.
- Jalankan di sandbox/container tanpa kredensial untuk produksi.

