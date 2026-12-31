#!/usr/bin/env python3
"""Query the OPlus component-OTA v3 endpoint for a firmware package.

Requires requests, cryptography and a region public key (tools/pubkey_in.txt
or OTA_PUBKEY_IN). Override the endpoint with --server or OTA_SERVER.

Example:
  python3 tools/ota_query.py 'RMX3851_16.0.5.1300(EX01)' \
    --model RMX3851IN --android Android16.0 --coloros ColorOS16 --region IN
"""
import argparse
import base64
import hashlib
import json
import os
import sys
import time

try:
    import requests
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.serialization import load_der_public_key
except ImportError as exc:
    raise SystemExit(f"Missing dependency: {exc}. Install requests and cryptography.") from exc

DEFAULT_SERVER = "https://component-otapc-in.allawnos.com/update/v3"
NEGOTIATION = "1615896309308"


def load_pubkey(path=None):
    value = os.environ.get("OTA_PUBKEY_IN", "").strip()
    if value:
        return value
    candidates = []
    if path:
        candidates.append(path)
    candidates.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "pubkey_in.txt"))
    for candidate in candidates:
        if os.path.exists(candidate):
            with open(candidate) as handle:
                return handle.read().strip()
    raise SystemExit("Missing OTA public key: set OTA_PUBKEY_IN or pass --pubkey.")


def aes_ctr(data, key, iv):
    cipher = Cipher(algorithms.AES(key), modes.CTR(iv))
    encryptor = cipher.encryptor()
    return encryptor.update(data) + encryptor.finalize()


def query(
    fw_version,
    model,
    android_version="Android16.0",
    coloros_version="ColorOS16",
    region="IN",
    seed=None,
    reqmode="manual",
    mode="0",
    gray="0",
    pubkey_path=None,
    server=None,
):
    now_ms = int(time.time() * 1000)
    prefix = "_".join(fw_version.split("_")[:2])
    imei_val = seed or "000000000000000"
    devid = hashlib.sha256(imei_val.encode()).hexdigest()
    body = {
        "language": "en-EN",
        "romVersion": prefix,
        "otaVersion": fw_version,
        "androidVersion": android_version,
        "colorOSVersion": coloros_version,
        "model": model,
        "productName": model,
        "operator": "unknown",
        "uRegion": region,
        "trackRegion": region,
        "imei": imei_val,
        "imei1": imei_val,
        "mode": mode,
        "registrationId": "unknown",
        "deviceId": devid,
        "version": "3",
        "type": "1",
        "otaPrefix": prefix,
        "isRealme": "1",
        "time": str(now_ms),
        "canCheckSelf": "0",
        "gray": gray,
        "reqMode": reqmode,
    }
    headers = {
        "language": "en-EN",
        "romVersion": prefix,
        "otaVersion": fw_version,
        "androidVersion": android_version,
        "colorOSVersion": coloros_version,
        "model": model,
        "infVersion": "1",
        "operator": "unknown",
        "nvCarrier": "00011011",
        "uRegion": region,
        "trackRegion": region,
        "imei": imei_val,
        "imei1": imei_val,
        "deviceId": devid,
        "mode": reqmode,
        "channel": "pc",
        "version": "2",
        "Accept": "application/json",
        "User-Agent": "NULL",
    }
    key, iv = os.urandom(32), os.urandom(16)
    cipher = base64.b64encode(aes_ctr(json.dumps(body).encode(), key, iv)).decode()
    payload = json.dumps({"params": json.dumps({"cipher": cipher, "iv": base64.b64encode(iv).decode()})})
    pub = load_der_public_key(base64.b64decode(load_pubkey(pubkey_path)))
    protected = base64.b64encode(
        pub.encrypt(
            base64.b64encode(key),
            padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
        )
    ).decode()
    headers["protectedKey"] = json.dumps(
        {
            "SCENE_1": {
                "protectedKey": protected,
                "version": str(now_ms + 86400 * 1000),
                "negotiationVersion": NEGOTIATION,
            }
        }
    )
    response = requests.post(
        server or os.environ.get("OTA_SERVER", DEFAULT_SERVER),
        data=payload,
        headers={**headers, "Content-Type": "application/json"},
        timeout=30,
    )
    print("HTTP", response.status_code, response.text[:400], file=sys.stderr)
    data = response.json()
    if "body" not in data:
        print("keys:", list(data.keys()), file=sys.stderr)
        return data
    body_out = data["body"]
    if isinstance(body_out, str):
        body_out = json.loads(body_out)
    if "cipher" not in body_out:
        return body_out
    response_iv = base64.b64decode(body_out.get("iv", base64.b64encode(iv).decode()))
    decryptor = Cipher(algorithms.AES(key), modes.CTR(response_iv)).decryptor()
    plain = decryptor.update(base64.b64decode(body_out["cipher"])) + decryptor.finalize()
    return json.loads(plain)


def main():
    parser = argparse.ArgumentParser(description="Query OPlus component-OTA v3 for a firmware package.")
    parser.add_argument("firmware", help="Firmware version, e.g. 'RMX3851_16.0.5.1300(EX01)'")
    parser.add_argument("--model", required=True, help="OTA model string, e.g. RMX3851IN or CPH2689")
    parser.add_argument("--android", default="Android16.0", help="Android version string (default: Android16.0)")
    parser.add_argument("--coloros", default="ColorOS16", help="ColorOS version string (default: ColorOS16)")
    parser.add_argument("--region", default="IN", help="Region code (default: IN)")
    parser.add_argument("--seed", default=None, help="IMEI value to hash (default: 000000000000000)")
    parser.add_argument("--reqmode", default="manual", help="Request mode (default: manual; try client_auto)")
    parser.add_argument("--mode", default="0", help="Body mode value (default: 0)")
    parser.add_argument("--gray", default="0", help="Gray flag (default: 0)")
    parser.add_argument("--pubkey", default=None, help="Path to region public key (default: tools/pubkey_in.txt)")
    parser.add_argument("--server", default=None, help="OTA endpoint override (default: OTA_SERVER or IN endpoint)")
    args = parser.parse_args()
    result = query(
        args.firmware,
        args.model,
        android_version=args.android,
        coloros_version=args.coloros,
        region=args.region,
        seed=args.seed,
        reqmode=args.reqmode,
        mode=args.mode,
        gray=args.gray,
        pubkey_path=args.pubkey,
        server=args.server,
    )
    print(json.dumps(result, indent=1)[:16000])


if __name__ == "__main__":
    main()
