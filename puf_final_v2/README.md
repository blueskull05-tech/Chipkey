# SRAM-PUF Device Authentication over HTTPS

An ESP32 proves its identity to a cloud server using a 256-bit derived key that is **not persisted in the ESP32's flash**. At startup, the firmware reconstructs the key from a 256-bit no-init RTC-memory sample using an extended BCH fuzzy extractor and HKDF-SHA-256, then authenticates over **HTTPS** using single-use nonces and HMAC-SHA-256. During registration, the server receives and stores the key in `cloud.db` for symmetric HMAC verification.

---

## 1. Architecture & Authentication Flow

```
Cold Boot (ESP32 WROOM-32)
  ├─ 1. Read 256-bit RTC_NOINIT_ATTR SRAM start-up state
  ├─ 2. Error-correct with NVS Helper Data (Extended BCH(256,k,t))
  ├─ 3. Derive 256-bit KEY via HKDF-SHA-256 & verify PUFFE-check tag
  └─ 4. Connect Wi-Fi & verify Cloud Server CA (server_ca.h) over TLS 1.2+
         │
         ├── GET  /api/poll?device_id=ID         (10 s server challenge, limited by source IP)
         ├── POST /api/poll?device_id=ID        (PUF-key HMAC proof; challenge is one-use)
         ├── GET  /api/nonce?device_id=ID        (128-bit CSPRNG nonce, 30 s TTL, rate-limited)
         ├── POST /api/auth                      (HMAC-SHA256(KEY, "ID:nonce") -> 15 min Bearer token)
         └── POST /api/telemetry | GET /api/data (authorized by Bearer token)
```

### Key Cryptographic & Security Features
* **No PUF Key Stored on Chip:** Only public helper data (`P = w ⊕ c`) and Wi-Fi/cloud settings are stored in NVS; the derived key exists only in RAM while powered.
* **Extended BCH(256, *k*, *t*) Fuzzy Extractor:** Uses BCH(255, *k*, *t*) over GF(2⁸) plus an overall parity bit to protect all 256 PUF bits without padding or block splitting.
* **Fail-Closed HTTPS with CA Validation:** [`cloud/tls.py`](cloud/tls.py) creates a private CA and auto-renews leaf certificates for `localhost` and all local IPv4 addresses (valid from `1970-01-01` for ESP32s without an RTC, with IPs embedded as both `IPAddress` and `DNSName` SANs for mbedTLS 2.x). The firmware rejects plain HTTP and refuses to connect if `server_ca.h` is missing.
* **Replay, Brute-Force & Flood Controls:** Authentication nonces are burned atomically in SQLite on first use and expire in 30 s. Five bad proofs within a minute throttle only that source IP for five minutes; other IPs can still authenticate the device. Polling uses a server-issued, single-use challenge with a 10 s expiry, and challenge creation is rate-limited to 300/minute/source IP. The limiters are process-local.
* **Security Headers:** All API and HTML responses include `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and `Cache-Control: no-store`.

---

## 2. Folder Layout

```
puf_final_v2/
├── README.md                      Complete setup, usage, API & anti-cloning guide (this file)
├── EVALUATOR_GUIDE.md             Fresh-user reproduction steps and short demo storyboard
├── RESULTS_SUMMARY.md             Preliminary hardware results and claim boundaries
├── cloud/
│   ├── server.py                  Flask + SQLite API and web server (port 5000)
│   ├── tls.py                     Private CA, leaf cert auto-issuance, non-blocking TLS & server_ca.h generator
│   ├── test_server.py             Unit tests for registration, auth, IP throttles, rate limits, telemetry & TLS
│   ├── requirements.txt           Python dependencies (flask, cryptography)
│   ├── dashboard.html             /            Control center (Overview, Devices, Register, Challenge test, Events)
│   ├── puf_dashboard.html         /puf         PUF lab (hardware rig, capture, BCH enrollment, Device setup)
│   ├── attacks.html               /attacks     Attack demo (2D visualizer, 8 live attack suites, wire inspector, JSON export)
│   ├── device.html                /device/<id> Per-device live telemetry & charts
│   ├── static/ui.css, ui.js       Shared blue-palette design system, dark/light theme, toasts, HTTPS chip
│   └── certs/                     Auto-generated on first run (ca.crt, ca.key, server.crt, server.key)
├── firmware/
│   ├── devkit_bridge/
│   │   └── devkit_bridge.ino      ESP32 DevKit V1 USB <-> WROOM-32 UART bridge (high-Z TX when idle)
│   └── puf_auth/
│       ├── puf_auth.ino           ESP32 WROOM-32 firmware (capture & run modes, BCH, HKDF, HTTPS)
│       └── server_ca.h            Auto-written by cloud/server.py (CA certificate for TLS verification)
├── cloning_demo/
│   ├── README.md                  Step-by-step 2-ESP32 anti-cloning & attack demo guide
│   ├── HARDWARE_ATTACKS.md        Detailed guide for 6 hardware/physical-layer attacks
│   ├── PUF_Auth_Attack_Demo.postman_collection.json  Ready-to-import Postman collection
│   ├── clone_esp_flash.ps1        PowerShell script to dump/clone flash (esptool) or helper data (serial)
│   └── run_attacks.py             Automated live network attack script (standard-library Python only)
├── puf_checkerboard.png           16x16 PUF checkerboard visualization (observed Cycle #1)
└── puf_validation_graphs.png      4-panel validation charts from observed ESP32 hardware logs
```

---

## 3. Hardware Wiring (DevKit Bridge + Relay + WROOM-32)

The DevKit V1 bridges USB serial to the WROOM-32 and parks its TX pin in high-impedance (`INPUT`) when idle so it **never back-powers** the WROOM-32 through UART during relay power cuts.

| From | To | Notes |
|---|---|---|
| WROOM `TX0` | DevKit `RX2` (`GPIO16`) | Relays WROOM boot logs & PUF responses |
| DevKit `TX2` (`GPIO17`) | WROOM `RX0` (`RX`) | Driven only while sending `HELPER`/`CFG` commands |
| DevKit `GPIO4` | *(Unconnected)* | `IDLE_TX_PIN` where UART2 TX is parked when idle |
| WROOM `GND` | DevKit `GND` | Common ground |
| Relay Output | WROOM `VIN` / `5V` | WROOM powered **only** via USB relay; WROOM USB unplugged except for flashing |

*(If your DevKit lacks RX2/TX2 labels, update `RX_PIN`, `TX_PIN`, and `IDLE_TX_PIN` at the top of [`devkit_bridge.ino`](firmware/devkit_bridge/devkit_bridge.ino).)*

---

## 4. Complete Setup & Live Demo Steps

### Step 1 — Start the Cloud Server First
```powershell
cd puf_final_v2/cloud
pip install -r requirements.txt
python server.py
```
* Copy the **Admin token** printed in the terminal.
* Verify `TLS: wrote the CA into firmware/puf_auth/server_ca.h`.
* Allow TCP port `5000` in Windows Firewall. Find your laptop's Wi-Fi IP with `ipconfig`.
* Open **https://localhost:5000** in Chrome or Edge (`localhost` is required for WebSerial/WebHID). To remove the browser certificate warning, click **CA certificate** in the top bar and install it:
  * **Windows:** `certutil -addstore -user Root puf-auth-ca.crt`
  * **macOS:** Double-click `puf-auth-ca.crt` → Keychain → *Always Trust*
  * **Linux/Chrome:** Settings → Privacy & Security → Manage certificates → Authorities → Import

### Step 2 — Flash Both Boards (After Step 1)
1. Flash [`devkit_bridge.ino`](firmware/devkit_bridge/devkit_bridge.ino) onto the **DevKit V1** (only needed once).
2. Turn the relay OFF, plug in the **WROOM-32** USB, flash [`puf_auth.ino`](firmware/puf_auth/puf_auth.ino) (with the newly generated `server_ca.h`), then unplug the WROOM-32 USB.
3. *(For the 2-ESP32 cloning demo, flash the exact same `puf_auth.ino` onto **ESP2** as well.)*

### Step 3 — Capture & Enroll in PUF Lab (`https://localhost:5000/puf`)
1. Click **Link Serial Bridge** and **Pair Power Relay**, then power ON the target (**Power On**).
2. Set cycles (e.g. `20` for a quick demo, or `100` for formal evaluation) and off-time `>= 3.5` s, then click **Start automatic capture**. *(Clicking **Cold reboot once** or **Start automatic capture** automatically switches the target into `capture` mode without needing an extra power cycle.)*
3. Export the enrollment CSV if collecting evaluation data.
4. Open the **Fuzzy extractor** tab, select the BCH strength (default `t=18`) and an odd enrollment count (e.g. `19`), and click **Enroll and derive key**.
5. Keep **Save helper to ESP32 on download** checked and click **Download helper data** (saves `helper_data.json` and writes `HELPER` + fresh salt to the ESP32's NVS).
6. *(Optional holdout repeatability check)* Click **Clear readings**, click **Load helper from ESP32**, set cycles to `50`, and click **Start automatic capture**—the dashboard excludes enrollment samples and reports the true holdout reproduction rate.

### Step 4 — Register & Go Online (`Device setup` tab)
1. Open the **Device setup** tab, enter your 2.4 GHz Wi-Fi SSID/password, server URL (`https://<laptop-Wi-Fi-IP>:5000`), Device ID (`esp32-001`), and admin token.
2. Click **Register in cloud & go online** (registers the key in the cloud, pushes `mode=run` config, and sets `registered=1`).
3. Power OFF the target for ~4 s, then power ON. Expected serial output:
   `PUF: key reproduced` → `WiFi connected` → `Cloud: connected, polling` → `AUTH OK` → `Telemetry: sending`.

### Step 5 — Watch Live Authentication & Telemetry (`https://localhost:5000`)
* **Control center (`/`):** Paste the admin token and press **Enter** (or **Connect**). In **Overview**, select `esp32-001` and click **Start challenge** to watch the 4-step handshake tracker and 30 s nonce countdown.
* **Devices tab:** View online/IP-throttled/blocked status, key fingerprint, and administrative controls (**Open page**, **Start challenge**, **Block/Unblock**, **Clear IP throttle**, **Delete**).
* **Device page (`/device/esp32-001`):** View authenticated telemetry cards, live charts, and handshake timing.
* **Attack demo (`/attacks`):** Run all 8 live software & protocol attacks with the **2D Attack Visualizer**, inspect every `GET /api/nonce` and `POST /api/auth` HTTP request/response by clicking any row, and export `puf_attack_report.json`.

### Step 6 — Postman Attack Demonstration (Optional)
1. In Postman: **Import** [`cloning_demo/PUF_Auth_Attack_Demo.postman_collection.json`](cloning_demo/PUF_Auth_Attack_Demo.postman_collection.json).
2. In **Settings → Certificates → CA Certificates → ON**, select `cloud/certs/ca.crt` (keeping SSL verification **ON**).
3. Under the collection's **Variables** tab, paste your `admin_token` and save (`Ctrl+S`).
4. Send **`1c. Get Challenge Nonce`** (auto-saves `{{nonce}}`), then **`1d. Wrong HMAC`** (`401 bad-response`), or use **Run** with 6 iterations to demonstrate lockout protection.

---

## 5. Anti-Cloning & Attack Demonstration (2 ESP32s)

Use **ESP1 (Original, registered as `esp32-001`)** and **ESP2 (second board)** to run the attack scenarios. Treat the listed hardware outcomes as hypotheses until you record them on your boards; the network wrong-key test is a protocol simulation, not a physical clone-PUF trial.

### Experiment 1: Flash and Helper Transfer (ESP1 → ESP2)

**Option A — 4 MB UART Bootloader Flash Copy (`esptool`):**
```powershell
cd puf_final_v2/cloning_demo

# 1. Dump all 4 MB of flash (firmware + NVS helper data + Wi-Fi/cloud config) from ESP1's USB port:
.\clone_esp_flash.ps1 -Action dump -Port COM3 -OutFile esp1_full_flash.bin

# 2. Unplug ESP1, plug ESP2 into USB, and flash ESP1's exact image onto ESP2:
.\clone_esp_flash.ps1 -Action flash -Port COM4 -InFile esp1_full_flash.bin
```
This is a serial bootloader flash read/write, not a chip-off or SOIC-clip read. Unplug ESP2's USB, place ESP2 on the relay, and cold-boot it.

**Option B — Helper Data & Config Clone via PUF Lab / Serial (no `esptool` needed):**
1. Put **ESP2** on the relay (`capture` mode).
2. In **PUF lab** (`/puf`) → **Fuzzy extractor** → **Load helper JSON** → select ESP1's `helper_data.json` → **Download helper data** (with **Save helper to ESP32 on download** checked).
   *(Or run `.\clone_esp_flash.ps1 -Action clone-helper -Port COM6 -HelperJson path\to\helper_data.json -DeviceId esp32-001 -Ssid "YOUR_WIFI" -Password "YOUR_PASS" -Server "https://192.168.1.10:5000"`.)* The script redacts the password from its serial transcript, but the command-line argument may remain in PowerShell history/process details; use a private lab session.
3. Power-cycle ESP2 (OFF 4 s → ON).

**Hypothesis to test:** ESP2 may fail to reconstruct ESP1's enrolled key when its startup SRAM response differs beyond the decoder's correction capability. Capture the actual serial output, verified cold-boot conditions, raw Hamming distances, and whether authentication succeeds or fails. A successful reconstruction is a result to investigate and report, not something to discard. Do not infer uniqueness or unclonability from one board pair.

### Attacks 2–9: Live Network & Protocol Attacks (`run_attacks.py`)

Run all automated attacks (uses Python's standard library only—no `pip` dependencies):
```powershell
cd puf_final_v2/cloning_demo
python run_attacks.py --url https://localhost:5000 --device-id esp32-001 --admin-token YOUR_ADMIN_TOKEN --attack all --unlock-after
```
Or run individual attacks:
```powershell
python run_attacks.py --attack impersonate      # Random wrong-key protocol simulation; not a physical clone test
python run_attacks.py --admin-token TOKEN --attack bruteforce  # 5 bad proofs -> source-IP throttle; cleared automatically
python run_attacks.py --attack replay --device-key <64-hex>  # Attack 4: Replay used nonce -> 401 replayed
python run_attacks.py --attack telemetry        # Attack 5: Spoof telemetry without Bearer token -> 401
python run_attacks.py --attack poll             # Attack 8: Poll hijacking / heartbeat spoofing -> 401
python run_attacks.py --admin-token TOKEN --attack register-tamper  # Attack 9: Forged key_check / info -> 400
```

### Attack Scenarios and Expected Controls

| # | Attack / experiment | Expected control or measurement | How to Show |
|---|---|---|---|
| **1** | **Flash / Helper Transfer** | Measure whether the second tested board reconstructs the enrolled key; do not assume a particular Hamming distance. | Flash/helper copy followed by verified cold boots |
| **2** | **Wrong-Key Impersonation** | A random test key fails the target's HMAC check (`401 bad-response`); this does not test a physical PUF clone. | `run_attacks.py --attack impersonate` |
| **3** | **Key Guessing / Brute-Force** | Five bad proofs throttle the requesting IP for five minutes (`429`); other IPs remain usable. | `run_attacks.py --admin-token TOKEN --attack bruteforce` |
| **4** | **Sniffing & Replay Attack** | TLS encrypts transit; nonces are burned atomically on first use (`401 replayed`). | `run_attacks.py --attack replay` (or click **② POST response** twice) |
| **5** | **Unauthorized Telemetry** | `POST /api/telemetry` requires a valid Bearer token from a passed handshake (`401`). | `run_attacks.py --attack telemetry` |
| **6** | **Rogue Cloud / MITM** | Firmware is designed to require HTTPS and validate the configured CA; confirm rejection in a wrong-CA hardware run. | Configure a test server with an untrusted CA and record the ESP32 result |
| **7** | **Warm-Reset / Back-Power SRAM Retention** | `puf_dashboard.html` rejects non-`POWERON`/`BROWNOUT` resets and flags missing UART silence; `puf_auth.ino` zeros `pufCopy`. | Leave USB plugged in or press `EN` during capture |
| **8** | **Poll Hijacking / Heartbeat Spoof** | Poll requires a short-lived server challenge, a valid HMAC, and a one-use proof. | `run_attacks.py --attack poll` |
| **9** | **Helper / `key_check` Tampering** | ESP32 checks `PUFFE-check` locally; server validates `key_check`, `info`, and blocks `?replace=1` on blocked devices (`409`). | `run_attacks.py --attack register-tamper` |
| **10** | **Stolen Token After Replace/Block** | Re-enrolling (`?replace=1`), blocking, or deleting atomically purges all `tokens` and open `nonces`. | Copy token in **Challenge test**, click **Block**, reuse token → `401` |

---

## 6. Hardware Attacks & Observed Validation Data

* **Hardware & Physical-Layer Attack Guide:** See [`cloning_demo/HARDWARE_ATTACKS.md`](cloning_demo/HARDWARE_ATTACKS.md) for detailed procedures covering:
  1. Direct SPI flash readout (verifying `KEY` is absent from 4 MB flash dumps)
  2. UART snooping in `run` mode (`puf_bytes`/`KEY` never printed)
  3. Brownout / voltage glitching (`PUFFE-check` + `WiFi.mode(WIFI_OFF)` fail-closed)
  4. MAC address spoofing on identical hardware modules
  5. Temperature / voltage drift stress (`t=18` BCH error tolerance)
  6. Side-channel / DPA scope boundaries & production mitigations
* **Observed Hardware Baseline (ESP32-WROOM-32, 5 Cold Boots + `run` Mode):**
  * Mean Uniformity: **`50.00%`** (`[125, 126, 129, 130, 130]` / 256 bits), **`5 / 5`** distinct responses
  * Mean Pairwise Intra-HD: **`11.40 bits`** (`4.45%`, max `15` bits < `t=18`), **`233 / 256`** stable bits
  * `run`-mode reproductions: **`12`** and **`13`** bit errors corrected (`key_fp = c702960e3ec9`)
  * Visuals: [`puf_checkerboard.png`](puf_checkerboard.png) and [`puf_validation_graphs.png`](puf_validation_graphs.png)

## 7. Evaluator Evidence Checklist

For a fresh-user walkthrough and a short backup-demo storyboard, see [`EVALUATOR_GUIDE.md`](EVALUATOR_GUIDE.md). A bounded summary of the hardware values present in the saved chart is in [`RESULTS_SUMMARY.md`](RESULTS_SUMMARY.md); preserve raw captures and rail traces with future submissions.

| Claim | Evidence to Capture |
|---|---|
| SRAM responses vary across cold boots | Exported CSV (100 verified cycles), reset reason, independent rail-discharge evidence, unique-response count, uniformity %, mean pairwise HD, stable-bit count |
| Fuzzy extractor reproduces enrolled key | BCH `(256,k,t)`, enrollment count (`19`), separate holdout CSV (`50+` cycles), reproduction count & key-check result |
| Device authenticates over TLS | ESP32 serial `AUTH OK` log, server-side accepted event, configured CA/certificate details, and live telemetry on `/device/<id>`; the browser lock alone only proves browser-to-server TLS |
| Flash/helper transfer and network attack trials | Preserve the actual second-board reconstruction outcome and raw error trace, plus `run_attacks.py --attack all` output; distinguish physical-board measurements from protocol simulations |

---

## 8. REST API Reference

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /healthz` | Public | Health check (verifies SQLite connectivity, returns `{"status":"ok"}`) |
| `GET /api/poll?device_id=ID` | Public, rate-limited | Issues a one-use 10 s challenge; does not update device status or return jobs |
| `POST /api/poll?device_id=ID` | Device HMAC | Signed challenge updates heartbeat and returns `command: "none"` or `"authenticate"` |
| `GET /api/nonce?device_id=ID` | Device | Issues 128-bit single-use nonce (30 s TTL); 30 requests/source IP/minute |
| `POST /api/auth` | Device | Verifies `HMAC-SHA256(key, "<id>:<nonce>")`, burns nonce, returns 15 min Bearer token |
| `GET /api/data` | Bearer | Protected test endpoint |
| `POST /api/telemetry` | Bearer | Stores JSON telemetry (1–20 fields) for the token's device |
| `POST /api/register` | Admin | Registers device key + `PUFFE-check` tag (`?replace=1` to re-enroll) |
| `GET /api/devices`, `/api/stats`, `/api/events`, `/api/handshakes`, `/api/jobs` | Admin | Dashboard monitoring endpoints |
| `POST /api/devices/<id>/trigger\|unlock\|block\|unblock` | Admin | Trigger handshake, clear source-IP throttles, or block/unblock device |
| `DELETE /api/devices/<id>` | Admin | Permanently deletes device and all its keys, tokens, nonces, jobs, and logs |

---

## 9. Configuration (Optional Environment Variables)

| Variable | Default | Purpose |
|---|---|---|
| `CLOUD_ADMIN_TOKEN` | Generated → `admin_token.txt` | Admin password (`X-Admin-Token`) |
| `CLOUD_PORT` | `5000` | HTTPS/HTTP listen port |
| `CLOUD_HTTPS` | `1` | Set `0` for dashboard-only HTTP testing; `/api/*`, firmware, and UI reject plain HTTP |
| `CLOUD_HOSTS` | — | Comma-separated extra hostnames/IPs for the server certificate |
| `CLOUD_CERT`, `CLOUD_KEY`, `CLOUD_CA` | — | Custom TLS certificate, key, and CA PEM trusted by the ESP32; writes `server_ca.h` (re-flash required) |
| `CLOUD_DB` | `cloud.db` | SQLite database path |

---

## 10. Testing

Run the backend and TLS unit tests:
```powershell
cd puf_final_v2/cloud
python -m unittest discover -s . -p "test_*.py" -v
```

---

## 11. Troubleshooting & Known Threat-Model Limits
* **`server not reachable (-1)` on ESP32:** Check the Wi-Fi IP (`ipconfig`), Windows Firewall (TCP 5000), and ensure `server_ca.h` matches `cloud/certs/ca.crt` (if `certs/` was regenerated, re-flash `puf_auth.ino`).
* **Re-enrolling later:** In **PUF lab**, clicking **Cold reboot once** or **Start automatic capture** automatically switches the target back to `capture` mode immediately; or switch mode to `capture` in **Device setup** → **Send settings only**.
* **Key strength:** The HKDF output is 256 bits, but entropy is bounded by the PUF's measured min-entropy and the BCH code dimension (`k=131` at `t=18`). Each enrollment uses a fresh public random 128-bit HKDF salt.
* **Known demo limits:** Serial `CFG`/`HELPER` commands are unauthenticated (physical access allows switching to `capture` mode); ESP32 flash encryption and secure boot are not enabled; device keys are stored in plaintext in `cloud.db` for symmetric HMAC verification; failed-proof throttles and request rate limiters are per source IP and process-local.
