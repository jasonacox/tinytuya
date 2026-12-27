# Fresh metering from Zigbee sub-devices (protocol 31 over the app MQTT channel)

Some Zigbee plugs and breakers behind a Tuya gateway keep sending switch state and energy totals (`add_ele`), but they do not send fresh voltage, current or power on their own. Over LAN, `status()` returns the cached value, which may be hours old. In the Smart Life app the values do update, but only while that device's energy page is open.

This page explains why that happens, and how to get fresh values on demand without opening the app. It is based on the investigation in [#789](https://github.com/jasonacox/tinytuya/issues/789). This is **not** a TinyTuya feature. It uses the Smart Life app's private MQTT channel, which Tuya does not document and can change at any time.

## Summary

- The app's energy page sends a cloud command, `protocol:31`, to the **gateway** over the app's own MQTT session. In Tuya's SDK headers this is `PRO_MQ_QUERY_DP` ("cloud -> dev query dp stat").
- One `protocol:31` gets **one** reply. There is no "reporting window". While the page is open, the app simply sends the query again about every 5 seconds.
- You can send the same query from your own MQTT client and get fresh values. The reply also reaches a persistent LAN v3.5 session to the gateway as a normal report with the sub-device's `cid`. So you can send the query over MQTT and read the values over TinyTuya.

## What does not work (tested on a v3.5 Zigbee gateway)

| Attempt | Result |
| --- | --- |
| LAN `UPDATEDPS` (0x12) / `DP_QUERY_NEW` (0x10) with `{"cid":..., "dpId":[18,19,20]}` | cached values only, no fresh report |
| LAN `LAN_EXT_STREAM` (0x40) refresh | `lan pro not register` |
| Cloud OpenAPI (IoT Core) | no function for this: the sub-device `functions` are switch/countdown/relay/child_lock only |
| `protocol:102` over MQTT (SDK: "update sub-device wakeup flag") | no reply. In one test the device then ignored `protocol:31` for a few minutes |

## The app MQTT channel

The app keeps a TLS MQTT session open to the regional broker (EU: `m1.tuyaeu.com:8883`). It uses two topics, both keyed by the **gateway** device id:

- `smart/mb/out/<gateway_id>`: commands from the app
- `smart/mb/in/<gateway_id>`: reports to the app

Query (plaintext, before framing):

```json
{"protocol":31,"t":1798029582,"data":{"cid":["<node_id>"],"dpId":[18,19,20]}}
```

Reply on `smart/mb/in/<gateway_id>`, within about 1 second:

```json
{"protocol":4,"t":1798029584,"data":{"dps":{"20":2390},"cid":"<node_id>","type":"query"}}
```

`"type":"query"` marks a reply to a query. Reports the device sends on its own have no `type` field.

Notes from testing:

- `node_id` is the sub-device's `node_id` from the Cloud API (`get_device`). It is the same value TinyTuya uses as `cid`.
- `dpId` values come from the device thing model (`/v2.0/cloud/thing/{id}/model`). For these energy plugs: 18 = `cur_current`, 19 = `cur_power`, 20 = `cur_voltage`. Request the whole group `[18,19,20]`. A lone `[20]` got no reply in our tests.
- In our tests only DPs whose value **changed** came back. With no load, the reply carried only dp20 (voltage). Current and power stayed 0 and were not sent.
- Devices without metering DPs (for example a siren) never reply.
- To get a stream of values, repeat the query. The app does it about every 5 seconds. For monitoring, every 30–60 seconds is enough.

## Frame format

The format was reverse-engineered in [ha-danfoss-ally PR#71](https://github.com/aghulas/ha-danfoss-ally/pull/71) and confirmed against a capture of the Smart Life app.

```
header (12 bytes, also used as AES-GCM AAD):
  [0:3]   "2.3"            ASCII
  [3:7]   seq     uint32 BE
  [7:11]  origin  uint32 BE
  [11]    0x00
body:
  [12:24]  nonce (12-byte GCM IV)
  [24:-16] ciphertext
  [-16:]   GCM tag
cipher: AES-128-GCM, key = the gateway's localKey (UTF-8 bytes)
```

The body key is the **gateway's `localKey`**, the same `local_key` the Cloud API (and `tinytuya wizard`) gives you. Sub-devices share it. No session key is involved.

```python
import json, os, struct
from Crypto.Cipher import AES  # pycryptodome

def encode(body, key, seq, origin):
    hdr = b"2.3" + struct.pack(">II", seq, origin) + b"\x00"
    nonce = os.urandom(12)
    c = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    c.update(hdr)
    ct, tag = c.encrypt_and_digest(json.dumps(body, separators=(",", ":")).encode())
    return hdr + nonce + ct + tag

def decode(frame, key):
    hdr, nonce, ct, tag = frame[:12], frame[12:24], frame[24:-16], frame[-16:]
    c = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    c.update(hdr)
    return json.loads(c.decrypt_and_verify(ct, tag))
```

## MQTT credentials

The MQTT username and password are tied to a session. They are derived from a Smart Life / Tuya Smart **mobile-app** login, not from an IoT Platform (OpenAPI) project. The pure-Python [tuya-mobile](https://github.com/AboveColin/tuya-mobile) project does the signed login and derives the credentials. Without it, you can capture them once from the app. They expire, so a long-running client has to log in again.

> **Warning:** `tuya-mobile` is a small third-party project. It is not part of TinyTuya, and it needs your Smart Life login. Look over its code before giving it your account details.

Use your own account and your own devices. Because this is the app's private channel, a broker change or a changed app login can break it without notice.

## Typical setup

1. Keep a TinyTuya v3.5 session to the gateway, with the sub-devices registered as children (see `examples/zigbee_gateway.py`), and read reports as usual.
2. Run a small MQTT client that sends `protocol:31` for the sub-devices you need, as often as you need fresh values.
3. Each query produces one fresh report. It arrives both on `smart/mb/in/<gateway_id>` and on the LAN session.
