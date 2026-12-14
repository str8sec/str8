# KARTU DEMO SISTEM - str8 (Native Rust SOAR Core)

**Rancang Bangun Sistem SOAR Ringan Berbasis Rust untuk Deteksi dan Respons Ancaman Malware dan Phishing dengan Mitigasi Aktif Human-in-the-Loop (Studi Kasus: CV Bali Handmade)**

Ravi Arnan Irianto (2305551076)

---

## 0. PRE-FLIGHT (5 Menit Sebelum Tampil)

```bash
cd ~/Projects/soar-project
# 1. Pastikan seluruh layanan Native Rust Core berjalan sehat
docker compose ps
docker compose exec -T fleet-monitor wget -qO- http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:3000/api/config/public

# 2. Pastikan agen endpoint aktif (soar-agent Linux/Windows)
curl -fsS -H "Authorization: Bearer $FLEET_COMMAND_TOKEN" \
  http://127.0.0.1:8080/api/fleet | python3 -m json.tool | head -n 30

# 3. Opsional: buka Dashboard Terminal (TUI) parity dengan WUI
python3 scripts/fleet-tui.py --url http://127.0.0.1:8080 --token "$FLEET_COMMAND_TOKEN"

# 4. Pemanasan Telegram + pipeline (uji cepat dari Settings WUI atau EICAR)
#    Buka Settings -> Telegram HITL -> klik "Test Bot & Kirim Pesan"
```

Layar presentasi yang disiapkan:
1. **str8 WUI** (`https://soar.raviarnan.dev` atau `http://127.0.0.1:3000`): Overview, Security Events, Quarantine Vault, Settings.
2. **Telegram**: Bot notifikasi + inline HITL buttons.
3. **Terminal** (opsional): `fleet-tui.py` atau log container (`docker compose logs -f soar-flow fleet-monitor tg-callback-poller`).

---

## 1. ALUR SISTEM (Ringkasan Cerita)

**Inti arsitektur:** respons berjenjang berbasis tingkat keyakinan (*Confidence-to-Autonomy*) di atas **Native Rust SOAR Core** (`soar-agent` + `soar-indexer-rs` + `str8-flow`), menghemat ~2,6 GiB RAM dibandingkan stack SIEM/JVM tradisional sambil tetap menyediakan jalur komparasi baseline Wazuh/n8n.

| Hasil Evaluasi & Intel | Tingkat Otonomi | Tindakan |
|---|---|---|
| **CRITICAL** (`VT >= 20`, MalwareBazaar, MISP, Canary, `T1490`) | `auto-critical` | Auto-karantina seketika + Notif Telegram + Tombol Review/Restore |
| **HIGH** (Malware terverifikasi / URL Phishing GSB) | `auto-high` | Auto-karantina / *sinkhole* + Notif Telegram + Tombol Review/Restore |
| **HIGH - Chain / MEDIUM** (Rantai proses `110001-110055`, VT 1-19, eksekutabel tak dikenal) | `hitl-chain` / `hitl-review` | *Non-Destructive Default* (*Pending Decision* ber-SLA 15 menit) + Tombol Telegram & WUI |
| **INFO / BENIGN** (`VT = 0` / media jinak) | `observe` | Dicatat ke SQLite & `soar-indexer-rs` tanpa notifikasi Telegram |

---

## 2. SKENARIO 1: MALWARE AUTO-ISOLATE (Keyakinan Tinggi)

**Aksi (simulasi aman EICAR pada endpoint terpasang `soar-agent`):**

```bash
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > ~/Downloads/malware-demo.com
```

**Yang terjadi:**
- `soar-agent` mendeteksi perubahan FIM, menghitung SHA-256 tanpa mengirim file utuh, dan mengirim event JSON (~1-2 KB) ke `str8-flow`.
- VirusTotal / cache mengonfirmasi malicious (`>= 20`), AI menyusun ringkasan analisis + pemetaan MITRE ATT&CK, dan `fleet-monitor` mengantrekan perintah `quarantine`.
- Telegram menerima notifikasi auto-karantina (`quarantined`), sedangkan `soar-agent` mengunci berkas ke `~/.soar-quarantine/` (`chmod 0000`) dan mengirim ACK (`succeeded`).

**Bukti:**

```bash
ls -la ~/Downloads/malware-demo.com       # sudah tidak ada di Downloads
ls -la ~/.soar-quarantine/                # berkas terkunci 0000
cat ~/.soar-quarantine/manifest.json      # tercatat di manifest & tersinkron ke WUI Quarantine Vault
```

---

## 3. SKENARIO 2: HUMAN-IN-THE-LOOP (Ancaman Ambigu & Vault Restore)

**Aksi:** jatuhkan berkas biner/skrip uji atau pemicu review:

```bash
printf '#!/bin/sh\necho "simulasi review"\n' > ~/Downloads/demoreview-script.sh
chmod +x ~/Downloads/demoreview-script.sh
```

**Yang terjadi:**
- Sistem masuk ke mode *Non-Destructive Default* (`hitl-review` / *Pending Decision*), mendaftarkan tiket SLA 15 menit ke `alert-log`, lalu mengirim tombol keputusan ke Telegram serta menampilkannya di **HITL Approval Queue** pada WUI.
- Analis dapat menekan **Karantina** (berkas dipindah ke `~/.soar-quarantine/`) atau **False Positive**, dan bila perlu memulihkannya kembali satu klik melalui tab **Quarantine Vault** di WUI (`restore` dengan verifikasi SHA-256).

---

## 4. SKENARIO 3: FILE BERSIH (Anti False-Positive)

**Aksi:**

```bash
echo "foto liburan biasa" > ~/Downloads/foto-liburan.jpg
```

**Yang terjadi:**
- Event tercatat senyap di SQLite dan `soar-indexer-rs` (`INFO` / `observe`), sementara Telegram tetap sunyi (0 notifikasi spam).

---

## 5. SKENARIO 4: TELEMETRI PROCESS-CHAIN LINUX (`/proc`, `110051-110055`)

**Aksi (simulasi non-destruktif pola perilaku proses):**

```bash
# Pola base64 decode ke shell atau staging eksekusi di /dev/shm (hanya echo aman)
printf '#!/bin/sh\necho "benign-chain-test"\n' > /dev/shm/soar-chain-test.sh
chmod +x /dev/shm/soar-chain-test.sh && /dev/shm/soar-chain-test.sh
rm -f /dev/shm/soar-chain-test.sh
```

**Yang terjadi:**
- Pemindai `/proc` di `soar-agent` mendeteksi perilaku sesuai rule `110055` (`T1059` / `T1105`) dan mengirim alert ke pipeline dengan klasifikasi `hitl-chain` (menunggu konfirmasi analis tanpa membunuh proses OS secara membabi buta).

---

## 6. SKENARIO 5: PHISHING REAKTIF & SINKHOLE DOMAIN

**Aksi:**

```bash
bash scripts/test-phishing.sh "http://testsafebrowsing.appspot.com/s/phishing.html"
```

**Yang terjadi:**
- Ekstraksi URL diverifikasi lewat Google Safe Browsing / URLScan.io, lalu perintah `sinkhole` memetakan domain beserta alias `www.` ke `0.0.0.0` di `/etc/hosts` dengan status ACK di WUI.

---

## 7. BUKTI AUDIT, PAGINATION >1.000 EVENT & TROUBLESHOOTING

- **Integritas Rantai Audit SHA-256**:

```bash
curl -fsS -H "Authorization: Bearer $FLEET_COMMAND_TOKEN" \
  "http://127.0.0.1:8080/api/audit?verify=1" | python3 -m json.tool | head -n 30
```

- **Pagination Keyset `search_after` (>1.000 Event)**:

```bash
curl -fsS -H "Authorization: Bearer $FLEET_COMMAND_TOKEN" \
  "http://127.0.0.1:8080/api/events/history?limit=10&offset=1050" | python3 -m json.tool | head -n 25
```

- **Troubleshooting Cepat**:
  - Jika Telegram Settings baru diubah lewat WUI, tunggu siklus sinkronisasi (atau jalankan tombol **Test Bot & Kirim Pesan** di Settings).
  - Cek log sinkronisasi: `docker compose logs --tail=20 fleet-monitor soar-flow soar-indexer tg-callback-poller`.
  - Jika ingin memicu demo cadangan saat sensor endpoint belum aktif, kirim event sintetis ke `/webhook-log` dengan token `FLEET_COMMAND_TOKEN`.

## 8. BERSIH-BERSIH SETELAH DEMO

```bash
sudo sed -i '/soar-sinkhole/d;/WAZUH-SOAR-SINKHOLE/d' /etc/hosts
rm -f ~/Downloads/malware-demo.com ~/Downloads/demoreview-script.sh ~/Downloads/foto-liburan.jpg
```
