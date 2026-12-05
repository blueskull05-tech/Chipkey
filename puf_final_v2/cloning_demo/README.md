# Cloning & Attack Demonstration Guide (2 ESP32s)

This folder contains runnable scripts and step-by-step instructions to demonstrate to an evaluator **why cloning and impersonation fail** using two ESP32 WROOM-32 boards:
* **ESP1 (Original):** Enrolled, registered as `esp32-001`, and authenticating normally.
* **ESP2 (Second board):** A second ESP32 WROOM-32 used for the flash/helper-transfer experiment.

## Files in this folder
* [`clone_esp_flash.ps1`](clone_esp_flash.ps1) — Copies firmware/flash (via `esptool`) or `helper_data.json` + config (via serial) from **ESP1** to **ESP2**.
* [`run_attacks.py`](run_attacks.py) — Runs live network/protocol scenarios (random wrong-key proof, source-IP throttling, replay, and telemetry spoofing) against the cloud server using only Python's standard library.

---

## Prerequisite: Prepare ESP1 (Original)
1. Start the cloud server from `puf_final_v2/cloud`:
   ```powershell
   python server.py
   ```
2. Flash [`../firmware/puf_auth/puf_auth.ino`](../firmware/puf_auth/puf_auth.ino) onto **both** ESP1 and ESP2.
3. Connect **ESP1** via the DevKit bridge/relay, open `https://localhost:5000/puf`, and capture at least 20 cold boots for this short clone demonstration. In **Fuzzy extractor**, click **Enroll and derive key**, then **Download helper data** with **Save helper to ESP32 on download** checked; keep the saved `helper_data.json`. For reliability claims, use the larger holdout procedure in the main README.
4. In **Device setup**, click **Register in cloud & go online** as `esp32-001`.
5. Power-cycle ESP1 and confirm `Control center` (`https://localhost:5000`) shows `esp32-001` as **Online** with `AUTH OK`.

---

## Experiment 1: Flash and Helper Transfer (ESP1 → ESP2)

### Option A — UART Bootloader Flash Dump & Copy with `esptool`
This uses the ESP32 serial download bootloader to read and write the flash image. It is not a chip-off or SOIC-clip read:

1. Plug **ESP1** into USB (note its COM port, e.g. `COM5`):
   ```powershell
   .\clone_esp_flash.ps1 -Action dump -Port COM5 -OutFile esp1_full_flash.bin
   ```
2. Unplug ESP1, plug **ESP2** into USB (note its COM port, e.g. `COM6`), and write ESP1's exact flash image onto ESP2:
   ```powershell
   .\clone_esp_flash.ps1 -Action flash -Port COM6 -InFile esp1_full_flash.bin
   ```
3. Power-cycle **ESP2** (disconnect USB so it does a true cold boot on the relay, or press EN/power-cycle via relay) and watch the serial log in **PUF lab** (`/puf`).

### Option B — Helper Data & Config Clone via Serial (No `esptool` Needed)
1. Put **ESP2** on the relay (in `capture` mode).
2. In **PUF lab** (`/puf`) → **Fuzzy extractor** → **Load helper JSON** → select ESP1's `helper_data.json` → **Download helper data** (with **Save helper to ESP32 on download** checked).
3. Or push `helper_data.json` and settings directly over serial:
   ```powershell
   .\clone_esp_flash.ps1 -Action clone-helper -Port COM6 -HelperJson path\to\helper_data.json -DeviceId esp32-001 -Ssid "YOUR_WIFI" -Password "YOUR_PASS" -Server "https://192.168.1.10:5000"
   ```
4. Power-cycle **ESP2** (OFF 4 s → ON).

The script redacts the Wi-Fi password in its serial transcript, but a password passed as a PowerShell argument can still appear in shell history or process details. Use a private lab account/session and do not share command transcripts containing credentials.

### Hypothesis and Measurement
ESP2 may fail to reconstruct ESP1's enrolled key if its startup SRAM response differs beyond the decoder's correction capability. Record ESP2's actual serial output and raw Hamming distance over repeated verified cold boots. Do not predict an exact error count or assume failure. Record whether reconstruction succeeds or fails and whether the outcome changes with power-removal conditions; a second board and a small number of boots do not establish a population-wide uniqueness result.

---

## Attacks 2–5: Live Network & Protocol Attacks (`run_attacks.py`)

Run all network attacks against your running server (replace `YOUR_ADMIN_TOKEN` with the token printed by `server.py`):

```powershell
python run_attacks.py --url https://localhost:5000 --device-id esp32-001 --admin-token YOUR_ADMIN_TOKEN --attack all
```

Or run them one by one during your presentation:

### Attack 2: Random Wrong-Key Impersonation (`--attack impersonate`)
* **What happens:** The script generates a random test key, tests registration controls, and signs a real device nonce with that wrong key. It does not enroll or measure a second board's PUF.
* **Expected result:** `HTTP 401 {"reason": "bad-response"}` for the wrong-key proof. Use the physical helper-transfer trial above for a clone-board experiment.

### Attack 3: Wrong-Proof Rate Limit (`--attack bruteforce`)
* **What happens:** Sends five wrong HMAC responses from one source IP, then requests another nonce.
* **Expected result:** Each wrong response returns `401 bad-response`; the next nonce request from that source IP returns `429` for five minutes. Other IPs can still authenticate the device. The script requires an admin token and automatically clears the throttle after the demonstration.
* In `--attack all`, the impersonation attempt counts as one failed proof, so brute force sends four additional wrong proofs before checking the throttle.

### Attack 4: Sniffing & Replay Attack (`--attack replay`)
* **What happens:** Shows that even if a valid `(nonce, response)` pair were captured, replaying it a second time fails immediately because the server atomically burns nonces on first use.
* *(Note: Requires `--device-key <64-hex>` to perform one valid auth first, or run this interactively in **Control center** → **Challenge test** by clicking **② POST response** twice.)*

### Attack 5: Unauthorized Telemetry Injection (`--attack telemetry`)
* **What happens:** Attempts `POST /api/telemetry` without a token and with a forged Bearer token.
* **Expected result:** `HTTP 401 invalid or expired token: authenticate with a nonce first`. Nothing is written to `cloud.db` or shown on `/device/esp32-001`.

---

## Attack 6: Rogue Cloud Server / MITM
* **What happens:** An attacker sets up a fake Wi-Fi hotspot or rogue Flask server at the same IP without `certs/ca.key`.
* **Expected result:** [`puf_auth.ino`](../firmware/puf_auth/puf_auth.ino#L341) pins [`server_ca.h`](../firmware/puf_auth/server_ca.h) in `WiFiClientSecure` and refuses both `http://` and empty/mismatched CAs (fail-closed). The TLS handshake fails (`Cloud: server not reachable (-1)`), so ESP1 refuses to send nonces, HMACs, or telemetry to the fake server.

---

## Attacks 7–10: Additional Cloning & Tampering Scenarios

### Attack 7: Warm-Reset / Back-Power SRAM Retention Attack
* **What the attacker tries:** Triggers a software/EN reset instead of a full power loss (or leaves USB connected to back-power the WROOM) so `RTC_NOINIT_ATTR` SRAM retains stale values from the previous boot.
* **Why it fails:**
  * During enrollment, [`puf_dashboard.html`](../cloud/puf_dashboard.html) checks `Reset Reason` and rejects any non-cold boot (`SW`, `EXT`, `PANIC`, `DEEPSLEEP`), and flags if the DevKit did not observe UART silence (`WROOM is OFF`) or if consecutive responses are identical.
  * In `run` mode, [`puf_auth.ino`](../firmware/puf_auth/puf_auth.ino) copies `puf_bytes` once at the start of `setup()`, zeros `pufCopy` immediately after `deriveKey()`, and never prints PUF bits or keys.
* **How to demonstrate:** In **PUF lab** (`/puf`), leave WROOM USB plugged in (or press EN instead of cutting relay power) during a capture—the UI warns that power loss was not confirmed or rejects non-`POWERON`/`BROWNOUT` resets.

### Attack 8: Poll Challenge Replay (`--attack poll`)
* **What the attacker tries:** Requests a challenge and attempts to spoof a poll or replay its signed proof.
* **Why it fails:** `GET /api/poll` issues a 10-second server challenge. `POST /api/poll` requires `X-Device-Nonce` and `X-Device-Proof = HMAC-SHA256(key, "poll:<id>:<nonce>")`; the challenge is consumed once and expired challenges are rejected.
* **How to demonstrate:**
  ```powershell
  python run_attacks.py --url https://localhost:5000 --device-id esp32-001 --attack poll
  ```

### Attack 9: Helper-Data / Key-Check Tag Tampering (`--attack register-tamper`)
* **What the attacker tries:** Edits `helper_data.json` bits/salt or submits a forged `key_check` / non-BCH `info` label to `/api/register` (or tries `?replace=1` on a blocked device to unblock it).
* **Why it fails:**
  * On the ESP32, `deriveKey()` verifies `SHA-256("PUFFE-check" || key)` after BCH decoding—any tampered helper data fails with `PUF: key check FAILED`.
  * On the cloud, `POST /api/register` validates `key_check`, `info`, and `X-Admin-Token`, and blocks `?replace=1` if the device is currently `blocked` (`409`).
* **How to demonstrate:**
  ```powershell
  python run_attacks.py --url https://localhost:5000 --device-id esp32-001 --admin-token YOUR_ADMIN_TOKEN --attack register-tamper
  ```

### Attack 10: Stolen Session Token After Key Replacement or Block
* **What the attacker tries:** Reuses an old `Authorization: Bearer <token>` after the legitimate device is re-enrolled (`?replace=1`), blocked, or deleted.
* **Why it fails:** [`server.py`](../cloud/server.py) atomically deletes all active `tokens`, burns open `nonces`, and supersedes open `jobs` whenever a device is re-enrolled (`replace=1`), blocked, or deleted.
* **How to demonstrate:** Authenticate in **Challenge test** (copy the session token), click **Block** on `esp32-001` in **Devices**, then call `GET /api/data` or `POST /api/telemetry` with that token—it immediately returns `HTTP 401`.
