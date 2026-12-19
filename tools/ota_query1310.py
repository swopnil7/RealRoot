#!/usr/bin/env python3
"""Query OPlus component-OTA v3 (V2 protocol, per OTA-Pulse Request.kt/Crypto.kt/Data.kt).
Sends exactly Data.defaultBody keys. IN pubkey: env OTA_PUBKEY_IN or pubkey_in.txt."""
import base64, hashlib, json, sys, time, os
import requests
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import load_der_public_key
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SERVER = "https://component-otapc-in.allawnos.com/update/v3"
NEGOTIATION = "1615896309308"
PUBKEY_IN = os.environ.get("OTA_PUBKEY_IN", "")
if not PUBKEY_IN:
    for cand in (os.path.join(os.path.dirname(os.path.abspath(__file__)), "pubkey_in.txt"),
                 "/tmp/opencode/gt6/pubkey_in.txt"):
        if os.path.exists(cand):
            PUBKEY_IN = open(cand).read().strip(); break

def aes_ctr(data, key, iv):
    c = Cipher(algorithms.AES(key), modes.CTR(iv))
    e = c.encryptor()
    return e.update(data) + e.finalize()

def query(fw_version, model="RMX3851IN", seed=None):
    now_ms = int(time.time()*1000)
    prefix = "_".join(fw_version.split("_")[:2])
    imei_val = seed or "000000000000000"
    devid = hashlib.sha256(imei_val.encode()).hexdigest()
    body = {  # Data.defaultBody keys only (Request.getPayload)
        "language":"en-EN","romVersion":prefix,"otaVersion":fw_version,
        "androidVersion":"Android16.0","colorOSVersion":"ColorOS16",
        "model":model,"productName":model,"operator":"unknown",
        "uRegion":"IN","trackRegion":"IN","imei":imei_val,"imei1":imei_val,
        "mode":os.environ.get("OTA_MODE","0"),"registrationId":"unknown","deviceId":devid,
        "version":"3","type":"1","otaPrefix":prefix,"isRealme":"1","time":str(now_ms),
        "canCheckSelf":"0","gray":os.environ.get("OTA_GRAY","0"),"reqMode":os.environ.get("OTA_REQMODE","manual"),
    }
    headers = {  # Data.defaultHeaders keys only + version=2 + mode=reqMode
        "language":"en-EN","romVersion":prefix,"otaVersion":fw_version,
        "androidVersion":"Android16.0","colorOSVersion":"ColorOS16","model":model,
        "infVersion":"1","operator":"unknown","nvCarrier":"00011011",
        "uRegion":"IN","trackRegion":"IN","imei":imei_val,"imei1":imei_val,
        "deviceId":devid,"mode":os.environ.get("OTA_REQMODE","manual"),"channel":"pc","version":"2",
        "Accept":"application/json","User-Agent":"NULL",
    }
    key, iv = os.urandom(32), os.urandom(16)
    cipher = base64.b64encode(aes_ctr(json.dumps(body).encode(), key, iv)).decode()
    payload = json.dumps({"params": json.dumps({"cipher":cipher, "iv":base64.b64encode(iv).decode()})})
    pub = load_der_public_key(base64.b64decode(PUBKEY_IN))
    protected = base64.b64encode(pub.encrypt(base64.b64encode(key),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None))).decode()
    headers["protectedKey"] = json.dumps({"SCENE_1":{"protectedKey":protected,
        "version":str(now_ms+86400*1000), "negotiationVersion":NEGOTIATION}})
    r = requests.post(SERVER, data=payload, headers={**headers,"Content-Type":"application/json"}, timeout=30)
    print("HTTP", r.status_code, r.text[:400], file=sys.stderr)
    j = r.json()
    if "body" not in j:
        print("keys:", list(j.keys()), file=sys.stderr); return j
    b = j["body"]
    if isinstance(b, str):
        b = json.loads(b)
    if "cipher" not in b:
        return b
    resp_iv = base64.b64decode(b.get("iv", base64.b64encode(iv).decode()))
    dec = Cipher(algorithms.AES(key), modes.CTR(resp_iv)).decryptor()
    plain = dec.update(base64.b64decode(b["cipher"]))+dec.finalize()
    return json.loads(plain)

if __name__ == "__main__":
    fw = sys.argv[1] if len(sys.argv)>1 else "RMX3851_16.0.5.1300(EX01)"
    seed = sys.argv[2] if len(sys.argv)>2 else None
    out = query(fw, seed=seed)
    print(json.dumps(out, indent=1)[:16000])
