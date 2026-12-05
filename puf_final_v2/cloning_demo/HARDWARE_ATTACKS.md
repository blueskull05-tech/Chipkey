# Hardware & Physical-Layer Attack Guide (Detailed)

This guide contains six hardware-focused experiment plans for the ESP32 startup-state prototype using ESP1, ESP2, the DevKit bridge, and the relay. These are test plans, not evidence that the system resists the attacks. Record actual serial logs, board identifiers, power conditions, and outcomes before presenting results.

---

## 1. UART Bootloader Flash Dump and Helper Inspection

### Goal
Evaluate what is exposed by the supported ESP32 serial download-bootloader flash read. This is not a chip-off or SOIC-clip read, and absence of a key pattern in a dump is not proof that no secret representation exists.

### How to Demonstrate
1. Dump the accessible 4 MB flash through the ESP32 UART bootloader:
   ```powershell
   cd C:\Users\rithv\Downloads\PUF\puf_final_v2\cloning_demo
   .\clone_esp_flash.ps1 -Action dump -Port COM5 -OutFile esp1_full_flash.bin
   ```
2. Inspect the image with a binary-aware tool and document the exact regions and encodings searched. A text search for the displayed hex string will miss a key stored as raw bytes; even checking both encodings is only a limited check, not a proof of absence.
3. Show the configuration and public helper data that are stored, and distinguish observed bytes from assumptions:
* Inspecting NVS should identify the public helper bits (`P`), `salt`, `PUFFE-check` tag, and config (`esp32-001`). Distinguish those observed fields from an exhaustive claim that no encoding of the key exists anywhere in flash.
4. Flash `esp1_full_flash.bin` onto **ESP2** (`-Action flash`) and cold-boot ESP2 on the relay:
   * Record whether ESP2 fails reconstruction, passes the consistency check, or behaves differently. Do not present a predicted serial result as a measured one.

### Expected Control and Limits
* The firmware intends to reconstruct the key at boot from the no-init RTC memory sample and public helper data `P = w ⊕ c`; confirm the build and flash image before presenting this as a measured property.
* Under the idealized code-offset model, the helper data reveals `256-k` code constraints (`125` at the default setting). A security-strength claim still requires a conditional min-entropy analysis of the measured PUF response.

### Production Hardening
* Enable **ESP32 Flash Encryption** (`efuse`) so even Wi-Fi passwords and helper data in NVS are AES-encrypted on the SPI flash chip.

---

## 2. UART Snooping in `run` Mode (Wiretapping `TX0`)

### Goal
Check what an observer on serial TX can read during ordinary `run` mode, and state the limits of that observation.

### How to Demonstrate
1. Ensure **ESP1** is enrolled, registered, and set to **`run` mode**.
2. Connect **Link Serial Bridge** in **PUF lab** (or open Arduino Serial Monitor at `115200` baud on the DevKit bridge port—this is identical to tapping `WROOM TX0` with a logic analyzer or USB-UART adapter).
3. Power-cycle ESP1 (**Power Off** → wait 4 s → **Power On**).
4. Save the actual serial log from the run and show the output produced by this firmware build. Do not substitute an example log: reset reason, helper prefix, and status messages depend on the hardware and run.
   * In the current normal `run` path, `printResponse()` is skipped and the working copy is cleared after key derivation. The original `puf_bytes` region is not cleared, and unauthenticated serial provisioning commands remain enabled, so scope the claim to ordinary run-mode logging without physical serial reconfiguration.

### Expected Control and Limits
* In [`puf_auth.ino`](../firmware/puf_auth/puf_auth.ino#L465-L468), `runMode` skips `printResponse()`, runs `deriveKey()`, and immediately calls `memset(pufCopy, 0, sizeof pufCopy)` to wipe the SRAM copy from RAM.
* Only the public 8-hex prefix of `key_check` and the error-correction count are logged.

### Production Hardening (Demo Boundary)
* In this demo, `CFG`/`HELPER` serial commands remain enabled so you can re-enroll easily. In production: disable serial provisioning commands after factory enrollment, enable **Secure Boot v2 + Flash Encryption**, and blow **JTAG-disable eFuses**.

---

## 3. Brownout / Voltage Glitching Attack

### Goal
Measure observed behavior during controlled supply dips. Software checks and a key-consistency tag do not by themselves establish resistance to fault injection.

### How to Demonstrate
1. Keep **ESP1** running in `run` mode and watch the serial log in **PUF lab**.
2. Trigger a brief power dip / brownout:
   * Set **Power-off (s)** to `0.5` (too short for full SRAM decay, or briefly tap **Power Off** → **Power On** quickly, or momentarily loosen/re-seat the 5 V jumper).
3. Record reset reason, measured rail voltage, raw bit distance, decode result, key-check result, and whether the device authenticated. Do not assume which case will occur:
   * If the firmware reports a brownout reset or the measured rail dip coincides with a reset or changed SRAM sample:
     * **Case A (> `t` bits corrupted):** `PUF: too many bit errors...` → `PUF key not available: Wi-Fi stays OFF.`
     * **Case B (decodes to wrong codeword):** `PUF: key check FAILED (the stored helper data does not belong to this chip)` → `PUF key not available: Wi-Fi stays OFF.`
     * **Case C (valid `<= t` bits):** `deriveKey()` corrects the flips and produces the exact same verified `KEY`.

### Expected Control and Limits
* The firmware checks a candidate key against `SHA-256("PUFFE-check" || KEY)` before setting `keyOK = true`. This is useful fail-closed behavior; it is not proof that arbitrary glitches cannot bypass execution or verification.
* `setup()` enforces `if (cfg.registered && keyOK) connectWifi(); else WiFi.mode(WIFI_OFF);`—any failed or glitched key derivation disables Wi-Fi completely.

---

## 4. MAC Address Spoofing + Identical Hardware Module

### Goal
Evaluate whether authentication behavior follows the tested board's startup-state sample rather than a spoofable Wi-Fi MAC address.

### How to Explain / Demonstrate
1. Record the actual module markings and MAC addresses of ESP1 and ESP2; do not use example addresses as measured identifiers. Confirm both boards run the same firmware build.
2. Point out in [`server.py`](../cloud/server.py) and [`puf_auth.ino`](../firmware/puf_auth/puf_auth.ino):
   * Neither the server nor the firmware uses the Wi-Fi MAC address for authentication.
   * Authentication requires `HMAC-SHA256(KEY, "<device_id>:<nonce>")` where `KEY` comes exclusively from the chip's SRAM start-up state.
3. A MAC-spoofing test requires a separate firmware build and an actual run. If performed, report its output alongside the helper-transfer result; do not infer PUF separation from a MAC address alone.

---

## 5. Temperature / Voltage Drift Stress (Environmental Robustness)

### Goal
Measure whether the Extended BCH(256, *k*, *t=18*) fuzzy extractor reconstructs the enrolled key under tested environmental conditions, and document behavior when errors exceed the configured correction radius.

### How to Demonstrate
1. Put **ESP1** in `capture` mode in **PUF lab**, with ESP1's `helper_data.json` loaded in **Fuzzy extractor**.
2. Run the declared number of baseline cold boots and report the measured **Raw bit errors** with the exact denominator. Do not use expected bit-error ranges as results.
3. Use controlled, measured temperature points where possible. If only ambient conditions are available, label the run exploratory; do not use a thumb or hairdryer as a quantitative temperature control.
4. Show the evaluator:
* Report the measured changes in raw error counts and reproduction outcomes. The decoder's configured correction radius is `t`; do not claim environmental robustness unless the conditions and trials support it.

---

## 6. Side-Channel / Power Analysis (DPA & EM Probing — Theoretical Boundary)

### What It Is
An attacker places a small shunt resistor (e.g. `1–10 Ω`) in series with the ESP32's `VDD` pin (or an H-field EM probe over the SoC package) and records thousands of oscilloscope power traces while `extDecode()` and `hmac256()` execute, using **Differential Power Analysis (DPA)** to infer key bits.

### How to Address It with an Evaluator
* **Why it's out of scope for a prototype:** DPA requires specialized oscilloscope hardware, decapping/probe alignment, and thousands of synchronized traces on a single target.
* **Claim boundary:** This prototype has no side-channel evaluation or demonstrated DPA countermeasure. Hardware hashing, masking, random delays, decoupling, or shielding should not be presented as guarantees without a design review and measurements on the actual implementation.
