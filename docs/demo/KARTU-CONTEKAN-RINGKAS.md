# KARTU CONTEKAN DEMO SOAR (1 HALAMAN) - str8 Native Rust Core

Aturan emas: jalankan **1 skenario per kali**, tunggu respons selesai sebelum lanjut. Layar utama: **str8 WUI** + **Telegram HP** (+ opsional `fleet-tui.py`).

---

## PREFLIGHT (5 Menit Sebelum Tampil)

```bash
cd ~/Projects/soar-project && docker compose ps
docker compose exec -T fleet-monitor wget -qO- http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:3000/api/config/public
# Opsional TUI:
python3 scripts/fleet-tui.py --url http://127.0.0.1:8080 --token "$FLEET_COMMAND_TOKEN"
```

Pemanasan Telegram: buka **Settings -> Telegram HITL** di WUI lalu tekan **Test Bot & Kirim Pesan**.

---

## 1. MALWARE AUTO-ISOLATE (Keyakinan Tinggi)

```bash
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > ~/Downloads/malware-demo.com
```

Hasil: `soar-agent` menghitung hash SHA-256 -> `str8-flow` + VirusTotal -> karantina otomatis ke `~/.soar-quarantine/` (`chmod 0000`, ACK `succeeded`) -> notifikasi Telegram + tercatat di **Quarantine Vault** WUI.
Bukti cepat: `ls ~/Downloads/malware-demo.com` (hilang) dan `cat ~/.soar-quarantine/manifest.json`.

## 2. HUMAN-IN-THE-LOOP & VAULT RESTORE (Ambigu)

```bash
printf '#!/bin/sh\necho "simulasi review"\n' > ~/Downloads/demoreview-script.sh && chmod +x ~/Downloads/demoreview-script.sh
```

Hasil: masuk mode *Non-Destructive Default* (`hitl-review`, tiket SLA 15 menit) -> Telegram tombol **[Karantina] [Abaikan]** + antrean HITL di WUI. Tap **Karantina**, lalu tunjukkan tombol **Restore** di tab **Quarantine Vault**.

## 3. FILE BERSIH (Anti False-Positive)

```bash
echo "foto liburan biasa" > ~/Downloads/foto-liburan.jpg
```

Hasil: tercatat `INFO` (`observe`) di Security Events WUI dan `soar-indexer-rs`, **0 notifikasi** ke Telegram.

## 4. PROCESS-CHAIN LINUX (`/proc` Rule `110055`)

```bash
printf '#!/bin/sh\necho "benign-chain"\n' > /dev/shm/soar-chain-test.sh && chmod +x /dev/shm/soar-chain-test.sh && /dev/shm/soar-chain-test.sh && rm -f /dev/shm/soar-chain-test.sh
```

Hasil: pemindai `/proc` menangkap eksekusi dari `/dev/shm` (`hitl-chain`, `T1059`/`T1105`) dan menunggu keputusan analis tanpa memutus proses OS secara membabi buta.

## 5. PHISHING AUTO-BLOCK (Sinkhole)

```bash
bash scripts/test-phishing.sh "http://testsafebrowsing.appspot.com/s/phishing.html"
```

Hasil: GSB/URLScan menandai berbahaya -> `soar-agent` men-sinkhole domain ke `0.0.0.0` pada `/etc/hosts`.

---

## BUKTI CEPAT AUDIT & PAGINATION (>1.000 EVENT)

```bash
curl -fsS -H "Authorization: Bearer $FLEET_COMMAND_TOKEN" "http://127.0.0.1:8080/api/audit?verify=1" | head -c 400
curl -fsS -H "Authorization: Bearer $FLEET_COMMAND_TOKEN" "http://127.0.0.1:8080/api/events/history?limit=10&offset=1050" | head -c 400
```

## BERSIH-BERSIH PASCA-DEMO

```bash
sudo sed -i '/soar-sinkhole/d;/WAZUH-SOAR-SINKHOLE/d' /etc/hosts
rm -f ~/Downloads/malware-demo.com ~/Downloads/demoreview-script.sh ~/Downloads/foto-liburan.jpg
```
