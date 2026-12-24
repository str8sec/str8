# Pemetaan MITRE ATT&CK — SOAR Open-Source

Pemetaan **teknik MITRE ATT&CK** ke playbook/workflow n8n dalam sistem SOAR ini.
Bertujuan untuk membuktikan cakupan deteksi & respons secara terstruktur (bukan klaim informal).

**Referensi:** [attack.mitre.org](https://attack.mitre.org/) — Enterprise Matrix v15.1 (2026-09-02)

---

## 1. Ringkasan Cakupan

| Playbook | Fase ATT&CK | Teknik yang Dipetakan | Status |
|----------|-------------|----------------------|--------|
| **Deteksi Malware** (FIM + VT) | TA0002 Execution, TA0005 Defense Evasion, TA0001 Initial Access | T1204.002, T1059, T1027, T1036, T1070.004 (mode Wazuh) | ✅ Aktif |
| **Deteksi Phishing** (URL + GSB/URLScan) | TA0001 Initial Access | T1566.002, T1189 | ✅ Aktif |
| **Proaktif Phishing** (URLhaus feed) | TA0001 Initial Access (preventif) | T1566.002 | ✅ Aktif |
| **Deteksi LOLBin Chain & Pre-Encryption** (Sysmon ProcessCreate) | TA0002 Execution, TA0003 Persistence, TA0005 Defense Evasion, TA0040 Impact | T1059.001, T1059.006, T1218.005, T1218.010, T1218.011, T1105, T1140, T1197, T1547.001, T1053.005, T1490 | ✅ Aktif (Azure Sentinel & Sigma adaptation) |

### 1.1 Tindakan Pertahanan (MITRE D3FEND)

ATT&CK mengkatalogkan teknik **penyerang**. Tindakan sistem ini sendiri dipetakan ke [D3FEND](https://d3fend.mitre.org/), pasangan ATT&CK untuk teknik pertahanan.

| Kemampuan sistem | Teknik D3FEND |
|------------------|---------------|
| Pemantauan file (FIM) | **D3-FIM** File Integrity Monitoring |
| Lookup hash (VT/MalwareBazaar/MISP) | **D3-FHRA** File Hash Reputation Analysis |
| Lookup URL (GSB/URLScan/URLhaus) | **D3-URA** URL Reputation Analysis |
| Sensor process-chain | **D3-PSA** Process Spawn Analysis |
| Karantina file | **D3-CQ** Content Quarantine |
| Pemulihan file dari karantina | **D3-RF** Restore File |
| Sinkhole domain via `/etc/hosts` | **D3-DNSDL** DNS Denylisting (padanan terdekat: pemblokiran di resolver host, bukan di trafik DNS) |
| File canary anti-ransomware | **D3-DF** Decoy File |
| Health monitor | **D3-SDM** System Daemon Monitoring |

> **Koreksi 2026-12-24:** versi sebelumnya memetakan karantina/sinkhole ke T1484 dan T1070.004, FIM ke T1005, dan health monitor ke T1499. Itu keliru karena keempatnya teknik penyerang, bukan tindakan respons. T1070.004 tetap dipetakan sebagai **deteksi** lewat rule bawaan Wazuh 553 (*File deleted*), hanya pada mode Wazuh (`WAZUH_ENABLED=true`).

---

## 2. Pemetaan Detail per Playbook

### 2.1 Deteksi Malware (`deteksi-malware.json`)

| Komponen | Teknik MITRE | Keterangan |
|----------|-------------|------------|
| **FIM (File Integrity Monitoring)** | **T1204.002** — User Execution: Malicious File | FIM mendeteksi file jatuh ke disk (Downloads/) → pemicu pipeline |
| | **T1059** — Command and Scripting Interpreter | Ekstensi .sh/.ps1/.bat/.py terdeteksi sebagai risky → jalur review |
| | **T1070.004** — Indicator Removal: File Deletion | Rule Wazuh 553 mendeteksi file terhapus; hanya mode Wazuh, `soar-agent` tidak melaporkan penghapusan selain file canary |
| **VT Hash Lookup** | **T1027** — Obfuscated Files or Information | Hash VT mencocokkan pola malware yang dikenal (meski diobfuskasi) |
| | **T1036** — Masquerading | File tanpa ekstensi tapi executable (G2 magic-byte) tertangkap |
| **Auto-Isolate (CRITICAL)** | Respons: **D3-CQ** Content Quarantine | AR `!quarantine-file` mengkarantina file → mencegah eksekusi lebih lanjut |
| **HITL Review (HIGH/MEDIUM)** | — | Tombol Isolasi/Abaikan di Telegram → keputusan analis tercatat (F: audit-trail) |
| **G2: Exec-bit Detection** | **T1036.005** — Masquerading: Match Legitimate Name or Location | File tanpa ekstensi + execute bit →dideteksi sebagai risky |

**Jalur eksekusi:**
```
FIM alert (Wazuh) → Filter noise → Ekstrak hash → Cek cache VT
  ├─ [cache hit] → Rangkum Hasil → Cek Ancaman → AR/Notif
  └─ [cache miss] → Scan VirusTotal API → Rangkum Hasil → ...
```

### 2.2 Deteksi Phishing (`deteksi-phishing.json`)

| Komponen | Teknik MITRE | Keterangan |
|----------|-------------|------------|
| **URL Detection (log akses)** | **T1566.002** — Phishing: Spearphishing Link | Wazuh logcollector mendeteksi URL berbahaya di log akses |
| **GSB Lookup** | **T1189** — Drive-by Compromise | Google Safe Browsing verifikasi URL sebagai phishing/malware |
| **URLScan.io** | **T1189** — Drive-by Compromise | Screenshot + verdict untuk URL tidak dikenal GSB |
| **Auto-Block Domain** | Respons: **D3-DNSDL** DNS Denylisting | AR `!block-domain` → sinkhole domain ke 0.0.0.0 di /etc/hosts |
| **HITL (suspicious/unverified)** | — | Tombol Blokir/Abaikan di Telegram → keputusan analis |

**Jalur eksekusi:**
```
URL alert (Wazuh) → Filter URL → Ekstrak → Cek cache URL
  ├─ [cache hit] → Rangkum → Cek Ancaman → AR/Notif
  └─ [cache miss] → GSB Lookup ──┐
                                  ├─ Rangkum → ...
               URLScan Submit ────┘
```

### 2.3 Deteksi LOLBin Chain (`process-chain-rules.xml` + Sysmon)

| Komponen | Teknik MITRE | Keterangan |
|----------|-------------|------------|
| **Sysmon Event ID 1 (ProcessCreate)** | **T1059.001** — PowerShell | Wazuh agent baca eventchannel Sysmon → decoder native Wazuh → rules 110001-110004 |
| **cmd -> PowerShell Hidden** | **T1059.001** — PowerShell | Rule 110002: cmd.exe spawn powershell dengan WindowStyle Hidden (detonasi batch file) |
| **Full Chain: cmd -> ps hidden -> python** | **T1059.006** — Python, **T1059.001** — PowerShell | Rule 110003: chain 3 tingkat dari %TEMP% (seperti video Any.Run) |
| **Script Interpreter dari Temp** | **T1059** — Command and Scripting Interpreter | Rule 110004: python/mshta/cscript/wscript dari folder user-writable |
| **Masquerading LOLBin** | **T1036.005** — Match Legitimate Name or Location | Rule 110005: svchost.exe/lsass.exe dari lokasi tidak wajar |
| **Office App Spawn Shell** | **T1566.001** — Spearphishing Attachment, **T1204.002** — Malicious File | Rule 110006: winword/excel/powerpnt spawn cmd/powershell (malicious document) |
| **Regsvr32/Rundll32 URL Abuse** | **T1218.010** — Regsvr32, **T1218.011** — Rundll32 | Rule 110007: Squiblydoo — regsvr32/rundll32 muat dari URL/temp |
| **Script Dropper dari Temp** | **T1059** — Command and Scripting Interpreter | Rule 110008: .bat/.cmd/.vbs/.ps1 dari user-temp |
| **Certutil Ingress & Decode Dropper** | **T1105** (Ingress Tool Transfer), **T1140** (Deobfuscate/Decode) | Rule 110033/110034: certutil -urlcache / -split / -decode untuk unduh payload (adaptasi Azure Sentinel) |
| **BITSAdmin Background Transfer** | **T1197** (BITS Jobs), **T1105** (Ingress Tool Transfer) | Rule 110035/110036: bitsadmin /transfer untuk unduh background payload (adaptasi Azure Sentinel) |
| **Mshta Inline/Remote Script Execution** | **T1218.005** (Mshta Abuse) | Rule 110037/110038: mshta eksekusi inline atau remote script URL/javascript/vbscript (adaptasi Azure Sentinel) |
| **Ransomware Inhibit System Recovery** | **T1490** (Inhibit System Recovery) | Rule 110039/110040: vssadmin delete shadows / wmic shadowcopy delete / bcdedit recoveryenabled no / wbadmin (adaptasi Azure Sentinel & SigmaHQ) |
| **Persistence: Registry Run Keys** | **T1547.001** (Registry Run Keys / Startup Folder) | Rule 110041/110042: reg.exe add ...\CurrentVersion\Run mengarah ke direktori user-writable (adaptasi Azure Sentinel & SigmaHQ) |
| **Persistence: Scheduled Tasks** | **T1053.005** (Scheduled Task) | Rule 110043/110044: schtasks.exe /create mengeksekusi payload dari direktori user-writable (adaptasi Azure Sentinel & SigmaHQ) |

**Respons chain (n8n, tanpa AR otomatis):** alert 110001-110099 masuk cabang
khusus workflow Deteksi Malware (skip VT, AI chain-aware, Telegram). AR
sengaja dimatikan untuk chain karena LOLBin = binary sah (takedown
powershell.exe = bunuh sistem). Respons = analis via Telegram.

### 2.4 Proaktif Phishing (`proaktif-phishing.json`)

| Komponen | Teknik MITRE | Keterangan |
|----------|-------------|------------|
| **URLhaus Feed** | **T1566.002** — Phishing: Spearphishing Link | Feed publik URLhaus CSV → deteksi URL belum sempat diklik |
| **GSB Verification** | **T1189** — Drive-by Compromise | Verifikasi URL terhadap GSB sebelum blokir |
| **Auto-Block** | Respons: **D3-DNSDL** DNS Denylisting | `!block-domain` ke agent via Wazuh API |

---

## 3. Matrix Coverage (visual)

```
                        MITRE ATT&CK Enterprise — Coverage Map
                        
INITIAL ACCESS    EXECUTION        PERSISTENCE       DEFENSE EVASION   IMPACT
─────────────     ─────────        ───────────       ───────────────   ──────
T1566.002 ●●●     T1204.002 ●●     T1547.001 ●       T1027 ●           T1490 ●
(Phishing Link)   (Malicious File) (Run Keys)        (Obfuscation)     (Inhibit Recovery)
T1566.001 ●       T1059 ●●●        T1053.005 ●       T1036 ●●●
(Attachment)      (Scripting)      (Scheduled Task)  (Masquerading)
T1189 ●●          T1059.001 ●●                       T1140 ●
(Drive-by)        (PowerShell)                       (Deobfuscate)
                  T1059.006 ●                        T1105 ●●
                  (Python)                           (Ingress Transfer)
                  T1218.010 ●                        T1197 ●
                  (Regsvr32)                         (BITS Jobs)
                  T1218.011 ●                        T1070.004 ●
                  (Rundll32)                         (File Deletion)
                  T1218.005 ●
                  (Mshta)
```

**Legend:** ● = 1 playbook, ●● = 2 playbook, ●●● = 3+ playbook

---

## 4. Gap Coverage (belum tercakup)

Teknik ATT&CK yang **belum** ditangani oleh sistem ini (bukan kelemahan desain — batasan scope TA):

| Teknik | Fase | Alasan belum dicakup |
|--------|------|---------------------|
| T1566.001 (Spearphishing Attachment) | Initial Access | Belum ada deteksi email proxy/log mail (G3) |
| T1071 (Application Layer Protocol) | Command & Control | Tidak ada network traffic analysis |
| T1486 (Data Encrypted for Impact) | Impact | Mitigasi saat ini fokus pada fase pre-encryption (T1490) + canary file di agent Rust |

**Catatan:** Teknik T1490 (Inhibit System Recovery), T1547.001 (Registry Run Keys), dan T1053.005 (Scheduled Task) telah berhasil dicakup melalui adaptasi aturan deteksi dari Azure Sentinel & SigmaHQ pada `scripts/process-chain-rules.xml` (rules 110039–110044). Teknik T1059.001 (PowerShell) dan T1059.006 (Python) dicakup oleh deteksi LOLBin Chain via Sysmon.

---

## 5. Konsistensi dengan SPR/Sicherheitstechnik

| Aspek | SOAR ini | Pembanding ( Shuffle / Demisto ) |
|-------|----------|----------------------------------|
| **Fase tercakup** | IA, Execution, Defense Evasion, Impact | Sama (tergantung playbook) |
| **Jumlah teknik** | 20 teknik/sub-teknik ATT&CK | Tergantung integrasi |
| **Automated vs Manual** | Auto-isolate (≥20 malicious) + HITL | Auto/manual tergantung playbook |
| **Explainability** | ✅ Alasan keputusan + self-aware | ❌ Black-box (kebanyakan) |
| **Audit trail** | ✅ Callback handler catat keputusan analis | Tergantung config |

---

## 6. Cara Memperluas Coverage

1. **G3 — Phishing Email:** Tambah Wazuh rule untuk log mail/proxy → extract attachment hash → pipeline malware. Cakup: T1566.001, T1204.001.
2. **G4 — Deteksi Perilaku (auditd):** Rule auditd untuk execve mencurigakan → enrich VT → HITL. Cakup: T1059, T1053, T1204.002.
3. **Multi-sinyal (B):** Tambah MalwareBazaar/MISP sebagai sinyal kedua. Perkuat keyakinan tanpa menambah teknik baru.

---

*Pemetaan ini bersifat **snapshot** — perlu diupdate setiap kali playbook berubah atau teknik ATT&CK baru ditambahkan.*
*Referensi lengkap: `docs/ilmiah/PERBANDINGAN-PENELITIAN.pdf`*
