"""
Live attack demonstration script for the SRAM-PUF cloud server.
Uses only the Python standard library (no pip packages required).

Examples:
  python run_attacks.py --url https://localhost:5000 --device-id esp32-001 --attack impersonate
  python run_attacks.py --url https://localhost:5000 --device-id esp32-001 --admin-token TOKEN --attack all
"""
import argparse
import hashlib
import hmac
import json
import os
import secrets
import ssl
import urllib.error
import urllib.request


def make_ssl_context(ca_path, insecure):
    if insecure:
        ctx = ssl._create_unverified_context()
        return ctx
    if ca_path and os.path.exists(ca_path):
        return ssl.create_default_context(cafile=ca_path)
    return ssl.create_default_context()


def http_json(url, method="GET", body=None, headers=None, ctx=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Accept": "application/json"}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {"raw": raw}
        return e.code, parsed


def attack_impersonate(base, did, admin_token, ctx):
    print("\n=== Attack 2: Random Wrong-Key Impersonation Against", did, "===")
    print("  This generates a random test key; it does not read or enroll a physical clone PUF.")
    wrong_key = secrets.token_hex(32)
    chk = hashlib.sha256(b"PUFFE-check" + bytes.fromhex(wrong_key)).hexdigest()
    reg_body = {
        "device_id": did,
        "key": wrong_key,
        "key_check": chk,
        "info": "SRAM-PUF-FE-v4|BCH(256,131,t=18)",
    }

    # 1) Try registering without admin token
    code, j = http_json(f"{base}/api/register", "POST", reg_body, ctx=ctx)
    print(f"  [1] Register without admin token -> HTTP {code}: {j}")

    # 2) Try registering with admin token (without ?replace=1)
    if admin_token:
        code, j = http_json(
            f"{base}/api/register",
            "POST",
            reg_body,
            headers={"X-Admin-Token": admin_token},
            ctx=ctx,
        )
        print(f"  [2] Register duplicate device_id -> HTTP {code}: {j}")

    # 3) Fetch a real nonce for the target and sign with a random wrong key
    code, j = http_json(f"{base}/api/nonce?device_id={did}", ctx=ctx)
    if code != 200:
        print(f"  [3] Nonce request -> HTTP {code}: {j}")
        return False
    nonce = j["nonce"]
    sig = hmac.new(bytes.fromhex(wrong_key), f"{did}:{nonce}".encode(), hashlib.sha256).hexdigest()
    code, j = http_json(
        f"{base}/api/auth",
        "POST",
        {"device_id": did, "nonce": nonce, "response": sig},
        ctx=ctx,
    )
    print(f"  [3] Auth with random wrong key  -> HTTP {code}: {j}")
    return code == 401 and j.get("reason") == "bad-response"


def attack_bruteforce(base, did, admin_token, unlock_after, ctx, initial_failures=0):
    print("\n=== Attack 3: Key Guessing / Source-IP Throttle ===")
    if initial_failures:
        print(f"  Counting {initial_failures} wrong HMAC attempt(s) from the preceding demo attack.")
    try:
        for i in range(initial_failures + 1, 6):
            code, j = http_json(f"{base}/api/nonce?device_id={did}", ctx=ctx)
            if code != 200:
                print(f"  Attempt {i} nonce -> HTTP {code}: {j}")
                break
            nonce = j["nonce"]
            fake_sig = secrets.token_hex(32)
            code, j = http_json(
                f"{base}/api/auth",
                "POST",
                {"device_id": did, "nonce": nonce, "response": fake_sig},
                ctx=ctx,
            )
            print(f"  Attempt {i}/5 wrong HMAC -> HTTP {code}: {j}")

        code, j = http_json(f"{base}/api/nonce?device_id={did}", ctx=ctx)
        print(f"  Source-IP throttle check (should be 429) -> HTTP {code}: {j}")
    finally:
        if unlock_after and admin_token:
            code, j = http_json(
                f"{base}/api/devices/{did}/unlock",
                "POST",
                headers={"X-Admin-Token": admin_token},
                ctx=ctx,
            )
            print(f"  [--unlock-after] Cleared source-IP throttle for {did} -> HTTP {code}: {j}")


def attack_replay(base, did, device_key, ctx):
    print("\n=== Attack 4: Replay Attack on Single-Use Nonce ===")
    if not device_key:
        print("  Skipped: pass --device-key <64-hex> to demonstrate replaying a valid handshake,")
        print("  or click 'POST response' twice in Control center -> Challenge test.")
        return False
    code, j = http_json(f"{base}/api/nonce?device_id={did}", ctx=ctx)
    if code != 200:
        print(f"  Nonce request -> HTTP {code}: {j}")
        return False
    nonce = j["nonce"]
    sig = hmac.new(bytes.fromhex(device_key), f"{did}:{nonce}".encode(), hashlib.sha256).hexdigest()
    payload = {"device_id": did, "nonce": nonce, "response": sig}

    code1, j1 = http_json(f"{base}/api/auth", "POST", payload, ctx=ctx)
    print(f"  [1] Original auth   -> HTTP {code1}: status={j1.get('status')}")

    code2, j2 = http_json(f"{base}/api/auth", "POST", payload, ctx=ctx)
    print(f"  [2] Replayed auth   -> HTTP {code2}: {j2}")
    return code1 == 200


def attack_telemetry(base, ctx):
    print("\n=== Attack 5: Unauthorized Telemetry Spoofing ===")
    code1, j1 = http_json(f"{base}/api/telemetry", "POST", {"temperature_c": 99.9}, ctx=ctx)
    print(f"  [1] No Bearer token     -> HTTP {code1}: {j1}")

    code2, j2 = http_json(
        f"{base}/api/telemetry",
        "POST",
        {"temperature_c": 99.9},
        headers={"Authorization": "Bearer forged_token_12345"},
        ctx=ctx,
    )
    print(f"  [2] Forged Bearer token -> HTTP {code2}: {j2}")


def attack_poll(base, did, device_key, ctx):
    print("\n=== Attack 8: Poll Challenge / Heartbeat Replay ===")
    url = f"{base}/api/poll?device_id={did}"
    code1, j1 = http_json(url, ctx=ctx)
    print(f"  [1] Get short-lived server challenge -> HTTP {code1}: {j1}")
    if code1 != 200:
        return
    nonce = j1["nonce"]
    code_no, j_no = http_json(url, "POST", headers={}, ctx=ctx)
    print(f"  [2] Poll without HMAC proof -> HTTP {code_no}: {j_no}")

    fake_proof = secrets.token_hex(32)
    code2, j2 = http_json(
        url,
        "POST",
        headers={"X-Device-Nonce": nonce, "X-Device-Proof": fake_proof},
        ctx=ctx,
    )
    print(f"  [3] Poll with wrong HMAC    -> HTTP {code2}: {j2}")

    if device_key:
        challenge_code, challenge = http_json(url, ctx=ctx)
        if challenge_code != 200:
            print(f"  [3] Challenge request failed -> HTTP {challenge_code}: {challenge}")
            return
        n = challenge["nonce"]
        sig = hmac.new(bytes.fromhex(device_key), f"poll:{did}:{n}".encode(), hashlib.sha256).hexdigest()
        hdrs = {"X-Device-Nonce": n, "X-Device-Proof": sig}
        c_ok, j_ok = http_json(url, "POST", headers=hdrs, ctx=ctx)
        print(f"  [4] Valid poll              -> HTTP {c_ok}: {j_ok}")
        c_rep, j_rep = http_json(url, "POST", headers=hdrs, ctx=ctx)
        print(f"  [5] Replayed poll           -> HTTP {c_rep}: {j_rep}")


def attack_register_tamper(base, did, admin_token, ctx):
    print("\n=== Attack 9: Forged Key-Check / Tampered Helper Registration ===")
    if not admin_token:
        print("  Skipped: pass --admin-token <token> to test tampered registration payloads.")
        return
    hdrs = {"X-Admin-Token": admin_token}
    bad_chk = {
        "device_id": f"{did}-tamper",
        "key": "ab" * 32,
        "key_check": "00" * 32,
        "info": "SRAM-PUF-FE-v4|BCH(256,131,t=18)",
    }
    code1, j1 = http_json(f"{base}/api/register", "POST", bad_chk, headers=hdrs, ctx=ctx)
    print(f"  [1] Mismatched key_check tag  -> HTTP {code1}: {j1}")

    bad_info = {
        "device_id": f"{did}-tamper",
        "key": "ab" * 32,
        "key_check": hashlib.sha256(b"PUFFE-check" + bytes.fromhex("ab" * 32)).hexdigest(),
        "info": "FAKE-SCHEME|NO-BCH",
    }
    code2, j2 = http_json(f"{base}/api/register", "POST", bad_info, headers=hdrs, ctx=ctx)
    print(f"  [2] Invalid construction info -> HTTP {code2}: {j2}")


def main():
    p = argparse.ArgumentParser(description="Demonstrate PUF authentication and protocol attacks against the cloud.")
    p.add_argument("--url", default="https://localhost:5000", help="Cloud server base URL")
    p.add_argument("--device-id", default="esp32-001", help="Target registered device ID")
    p.add_argument("--admin-token", default="", help="Admin token (for duplicate-register / unlock checks)")
    p.add_argument("--device-key", default="", help="Optional 64-hex key for automated replay demo")
    p.add_argument("--ca", default=os.path.join(os.path.dirname(__file__), "..", "cloud", "certs", "ca.crt"),
                   help="Path to cloud CA certificate")
    p.add_argument("--insecure", action="store_true", help="Skip TLS verification")
    p.add_argument("--unlock-after", action="store_true", help="Unlock device after brute-force demo")
    p.add_argument(
        "--attack",
        choices=["all", "impersonate", "bruteforce", "replay", "telemetry", "poll", "register-tamper"],
        default="all",
    )
    args = p.parse_args()

    if args.attack in ("all", "bruteforce") and not args.admin_token:
        p.error("--admin-token is required for all/bruteforce so the source-IP throttle can be cleared afterward")

    base = args.url.rstrip("/")
    ctx = make_ssl_context(args.ca, args.insecure)

    failures = 0
    if args.attack in ("all", "impersonate"):
        failures = int(attack_impersonate(base, args.device_id, args.admin_token, ctx))
    if args.attack in ("all", "replay"):
        if attack_replay(base, args.device_id, args.device_key, ctx):
            failures = 0
    if args.attack in ("all", "telemetry"):
        attack_telemetry(base, ctx)
    if args.attack in ("all", "poll"):
        attack_poll(base, args.device_id, args.device_key, ctx)
    if args.attack in ("all", "register-tamper"):
        attack_register_tamper(base, args.device_id, args.admin_token, ctx)
    if args.attack in ("all", "bruteforce"):
        attack_bruteforce(base, args.device_id, args.admin_token, args.unlock_after or args.attack in ("all", "bruteforce"), ctx, failures)


if __name__ == "__main__":
    main()
