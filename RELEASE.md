# RELEASE NOTES

## Unreleased

### New features
* **Server**: set `TINYTUYA_API_KEY` to require a key for API calls, and `LISTEN_HOST` to choose the address the server listens on. The web page asks for the key once, and the MQTT gateway uses the same variable. Both are off by default. See [Limit Access](server/README.md#limit-access). Via [#827](https://github.com/jasonacox/tinytuya/pull/827) by @mkranjcic.

### Bug fixes
* **Cloud**: a missing region now raises `TypeError('Tuya Cloud region required')` instead of `AttributeError`. When Tuya Cloud denies a device list request or its reply is lost, `getdevices()` returns an error instead of crashing or returning a short list, and the MAC address lookup no longer raises. Via [#807](https://github.com/jasonacox/tinytuya/pull/807) by @mkranjcic.
* **Cloud**: `getmapping()` now remembers that a product has no data points (error 2009) instead of asking Tuya Cloud again every time. Via [#821](https://github.com/jasonacox/tinytuya/pull/821) by @mkranjcic.
* **Cloud**: requests to Tuya Cloud no longer wait forever. After 15 seconds without a reply, or when there is no connection, calls return an error that says Tuya Cloud can't be reached. They raised a `requests` exception before, so check the returned error if your code caught that. Set `Cloud(timeout=...)` to change the limit. Via [#826](https://github.com/jasonacox/tinytuya/pull/826) by @mkranjcic.
* **Protocol v3.5**: a frame too short to hold a return code now raises `DecodeError` and is skipped, so a good reply behind it is still read. It raised `struct.error`, which dropped the connection and sent the command again. Decrypting empty data now raises `ValueError` with every crypto library. Via [#811](https://github.com/jasonacox/tinytuya/pull/811) by @mkranjcic.
* **ClimateDevice & TowelRailHeaterDevice**: `set_target_temperature()` now returns an error for `None`, booleans, `nan`, `inf` and other values that are not a number, instead of raising an exception, sending them or silently ignoring them. For a valid temperature it returns the reply from the device. Via [#818](https://github.com/jasonacox/tinytuya/pull/818) by @mkranjcic.
* **Setup Wizard**: a Tuya Cloud error that is not plain text is now shown instead of raising `TypeError`. Via [#814](https://github.com/jasonacox/tinytuya/pull/814) by @mkranjcic.
* **Device**: when a v3.2 or newer device sends JSON that is not an object, such as `null` or a list, `status()` and `receive()` now return error 900 with the text in `invalid_json`. Some of these gave error 904 and others were returned as they were. A reply whose `data` is not an object is returned as it is instead of as error 904. Via [#812](https://github.com/jasonacox/tinytuya/pull/812) by @mkranjcic.
* **Device & Monitor**: a v3.1 to v3.4 reply with a wrong checksum (CRC32 or HMAC) is now rejected and read again, like a v3.5 reply. It was only logged before. Via [#824](https://github.com/jasonacox/tinytuya/pull/824) by @mkranjcic.
* **IRRemoteControlDevice & RFRemoteControlDevice**: `receive_button()` and `rf_receive_button()` now wait up to the device's socket timeout at a time instead of always 1 second, so they reconnect less often while waiting for a button. Via [#808](https://github.com/jasonacox/tinytuya/pull/808) by @mkranjcic.
* **Scanner**: polling a v3.5 device no longer misses its status when the device sends an empty reply and the status together. Via [#820](https://github.com/jasonacox/tinytuya/pull/820) by @mkranjcic.
* **ThermostatDevice**: an empty sensor list (DP 122 or 125 to 128) in a response no longer raises `TypeError`, so `status()` and `receive()` still update the other values. Via [#813](https://github.com/jasonacox/tinytuya/pull/813) by @socaseinpoint.
* **RFRemoteControlDevice**: `send_command()` no longer carries values over from an earlier call or changes the caller's `data`. Via [#823](https://github.com/jasonacox/tinytuya/pull/823) by @mkranjcic.
* **Scanner**: a malformed broadcast (not a JSON object, or without a valid `gwId`) no longer stops the scan with `TypeError`, and `snapshot()` and `snapshotjson()` no longer fail on a device without a name. Via [#815](https://github.com/jasonacox/tinytuya/pull/815) by @mkranjcic.
* **Command line**: `--name` no longer fails when a device in `devices.json` has no name, and `get --dps` now reports a missing value when the reply has no data points. Via [#816](https://github.com/jasonacox/tinytuya/pull/816) by @mkranjcic.
* **PresenceDetectorDevice**: an error, empty, or partial response no longer raises an exception. Values the device did not report are `None`, and `status()` returns as soon as it has a complete response instead of waiting 5 more seconds. Via [#817](https://github.com/jasonacox/tinytuya/pull/817) by @mkranjcic.
* **Server (p19)**: a failed cloud sync no longer replaces `devices.json` and its local keys with the error, and the control panel, the console, `/numdevices`, and `/stats` show why it failed. Found and first fixed by @caioffs in [#782](https://github.com/jasonacox/tinytuya/pull/782). Requests that arrive while devices are being discovered no longer fail with `RuntimeError`. Via [#825](https://github.com/jasonacox/tinytuya/pull/825) by @mkranjcic.
* **ThermostatDevice**: `setValue()` and `setValues()` no longer raise `TypeError` when `parseValue()` returns `False` for an unknown or invalid key; `setValue()` returns `False`, and `setValues()` validates all keys first and returns `False` without sending or queuing partial updates if any key is invalid or the dictionary is empty. Via [#809](https://github.com/jasonacox/tinytuya/pull/809) by @mkranjcic.
* **BulbDevice**: `colour_hsv()` and `colour_rgb()` now return `None` when the bulb does not report its colour, and `set_brightness()` returns error 906. All three raised `TypeError`. Via [#822](https://github.com/jasonacox/tinytuya/pull/822) by @mkranjcic.
* **IRRemoteControlDevice**: `pulses_to_base64()` no longer raises `struct.error`, and `pulses_to_hex()` no longer stores a wrong time, for codes with a gap longer than 65535 microseconds, such as those of some air conditioners. The gap is cut to 65535, the longest time these formats can hold. Via [#830](https://github.com/jasonacox/tinytuya/pull/830) by @jhonnycry, fixes [#829](https://github.com/jasonacox/tinytuya/issues/829) reported by @acturcato.
* **AtorchTemperatureControllerDevice**: `get_temp()`, `get_state()`, and `get_energy_consumption()` now accept and forward `status_data` so they do not issue extra `status()` queries, and all getters return `None` when the data does not include the value, such as after an error or in a partial update. Via [#810](https://github.com/jasonacox/tinytuya/pull/810) by @mkranjcic.
* **WiFiDualMeterDevice**: added `get_frequency_calibration()`; `get_value('122')` raised `KeyError`. `print_all()` now skips values the meter does not report instead of raising `KeyError`. Via [#819](https://github.com/jasonacox/tinytuya/pull/819) by @mkranjcic.
* **BulbDevice**: `colour_rgb()` and `hexvalue_to_rgb()` now round to the nearest value on Type B bulbs instead of cutting the decimals. Most colours came back slightly too dark, for example `(9, 9, 9)` after `set_colour(10, 10, 10)`. Via [#833](https://github.com/jasonacox/tinytuya/pull/833) by @leninworld.

## v1.22.1 - Connection & Device Fixes

### Bug fixes
* **WiFiDualMeterDevice**: the `get_*()` methods now read the `status_data` passed to them instead of querying the device again. `print_all()` no longer sends an extra status query for every value it prints, and also prints the current calibration of channel B. Via [#802](https://github.com/jasonacox/tinytuya/pull/802) by @omarmohelal.
* **XenonDevice**: `_send_receive()` now closes a dead socket when `_recv_all()` raises `ConnectionClosedError` (e.g., when a device closes an idle persistent connection) instead of looping on the closed socket, while keeping the existing `DecodeError` retry path for corrupt frames. Via [#797](https://github.com/jasonacox/tinytuya/pull/797) by @mkranjcic.
* **BulbDevice**: `set_scene()` no longer raises `KeyError` on Type A bulbs, where the scene number is part of the mode DP. Via [#794](https://github.com/jasonacox/tinytuya/pull/794) by @omarmohelal.
* **BulbDevice**: `white_percentage()` no longer raises `AttributeError`. It and the `get_*_percentage()` methods return `None` for a value the bulb does not report, such as colour temperature, instead of raising `TypeError`. Via [#800](https://github.com/jasonacox/tinytuya/pull/800) by @mkranjcic.
* **IRRemoteControlDevice**: `pulses_to_head_key()` no longer gives the time of the one bit and another time the same symbol (`$`) in a type 2 head. Codes whose mark and zero space differ (Sharp, JVC, many air conditioners) came out with wrong pulse times, so the device sent a different signal. `pronto_to_head_key()` uses the same function. Via [#792](https://github.com/jasonacox/tinytuya/pull/792) by @Claniel.
* **Device**: `set_timer()` now returns an error when it cannot detect the timer data point because `status()` returned nothing or no data points. It raised `TypeError` or `IndexError` before. Via [#801](https://github.com/jasonacox/tinytuya/pull/801) by @mkranjcic.
* **Cloud mapping units**: units containing an `f` or `c` are no longer rewritten as temperatures (`cm` became `°Cm`, `sec` became `se°C`). Only a bare `f`, `c`, `°f` or `°c` is converted. Via [#796](https://github.com/jasonacox/tinytuya/pull/796) by @omarmohelal.
* **Scanner**: sockets are now closed when a scan fails to bind a port, ends early or is interrupted. Via [#799](https://github.com/jasonacox/tinytuya/pull/799) by @mkranjcic.
* **RFRemoteControlDevice**: `rf_send_key()` now sends every key of a list or tuple. Each one was stored as `key1`, so only the last was sent. Via [#795](https://github.com/jasonacox/tinytuya/pull/795) by @omarmohelal.
* **Monitor**: close orphaned sockets when a device is removed or replaced mid-reconnect, and re-queue a replacement device with the same ID if it disconnects before the stale attempt finishes. `add()` now waits for a reconnect that is still running on the same device object, so the two no longer close each other's socket or mix up session keys. Via [#798](https://github.com/jasonacox/tinytuya/pull/798) by @mkranjcic.
* **Persistent connections**: the first command after a device closed an idle connection is no longer lost. With `nowait=True` it returned as if sent, and when the device had pushed a last status before closing, that old status came back as the reply. A closed connection is now replaced before sending, and anything unread on it is dropped. On Windows and macOS a close behind an unread status is still not noticed. For [#559](https://github.com/jasonacox/tinytuya/issues/559) (analysis by @csch10). Via [#804](https://github.com/jasonacox/tinytuya/pull/804) by @massari90.
* **SoriaInverterDevice**: `get_full_report()` now reports a zero reading as `0` instead of `None`, for example DC volts and amps while the panels produce nothing. `None` still means the value was not in the report. Via [#803](https://github.com/jasonacox/tinytuya/pull/803) by @omarmohelal.
* **ThermostatDevice**: `schedule.setPeriod()` no longer raises `TypeError` when an unused period is filled using a period name or a time such as `'8:30'`, and `period['heatto'] = 18` no longer raises `IndexError`. Via [#805](https://github.com/jasonacox/tinytuya/pull/805) by @omarmohelal.

### Documentation
* **Zigbee metering**: how to get fresh power, voltage and current readings from Zigbee sub-devices behind a gateway. Via [#791](https://github.com/jasonacox/tinytuya/pull/791) by @dnepromell.
* **`status()`**: explains when it returns `None`, and that this does not mean success. Via [#793](https://github.com/jasonacox/tinytuya/pull/793).
* **IR codes**: the README links the community IR code library by @acturcato. Via [#787](https://github.com/jasonacox/tinytuya/pull/787).
* **Reviews**: `AGENTS.md` requires a critical review before each merge. Via [#790](https://github.com/jasonacox/tinytuya/pull/790).

## v1.22.0 - Clean Socket Shutdown & Preserved Spaces

### New features
* **Payloads: opt-in `preserve_spaces`**: the new `preserve_spaces` constructor option and `set_preserve_spaces(True)` keep spaces inside payload JSON (string values, and gateway sub-device ids like `15 87 03 B7` that some RF bridges use and that fail with `devid not found` when stripped), compacting only the separators; the default still removes every space. IR/RF Contrib sends now serialize their nested command compactly, so their bytes are the same either way. Via [#777](https://github.com/jasonacox/tinytuya/pull/777) by @empeee.

### Bug fixes
* **`set_socketPersistent(False)` ends a blocked read**: it now shuts the socket down before closing it, so a `receive()` blocked in another thread returns `None` at once instead of waiting out the connection timeout and then reconnecting (on macOS it can still take until the timeout, without reconnecting). On a non-persistent device, a call that is only listening (a `receive()`, or a command that already got its ACK) now ends without reconnecting when another thread closes its socket. Via [#779](https://github.com/jasonacox/tinytuya/pull/779) by @luukvisser.
* **Wizard: `-no-broadcasts` now applies to the poll step**: `wizard(discover=False)` and `python -m tinytuya wizard -no-broadcasts` now pass `discover` on to `poll_and_display()`, so the poll no longer listens for UDP broadcasts. Via [#781](https://github.com/jasonacox/tinytuya/pull/781) by @Nitefawkes, fixes [#780](https://github.com/jasonacox/tinytuya/issues/780).

### Development
* **CI**: the pinned pylint is now 4.1.4. Via [#778](https://github.com/jasonacox/tinytuya/pull/778).

## v1.21.2 - Bulb Type Fix

### Bug fixes
* **BulbDevice**: `set_bulb_type()` now applies the bulb type's brightness range and colour format. Before, `set_white()`, `set_brightness()`, `set_colourtemp()` and the percentage helpers raised `ValueError` after a manual `set_bulb_type()`, and Type A/C bulbs were sent hsv16 colours. Via [#775](https://github.com/jasonacox/tinytuya/pull/775) by @imsurya26.

### Development
* **CI**: tests also run on Windows and macOS (Python 3.12). Via [#774](https://github.com/jasonacox/tinytuya/pull/774) by @shirley-claw for [#742](https://github.com/jasonacox/tinytuya/issues/742).

## v1.21.1 - Force-Scan Fixes

### Bug fixes
* **Force-scan identifies v3.4 devices again**: since v1.20.0, force-scan's v3.5 hello replaced the nonce the v3.4 reply is checked against, so a v3.4 device was never identified, even with the right key, and every key was retried on every scan. With the pyaes backend (no AES-GCM), force-scan crashed with `NotImplementedError` when it reached v3.4 key negotiation; it now skips the 3.5 hello there. Via [#770](https://github.com/jasonacox/tinytuya/pull/770) by @jasonacox.
* **Force-scan no longer repeats failed key negotiations**: each v3.4/3.5 key attempt is a new connection and session negotiation, and repeated failures were reported to lock devices until power-cycled. A key that failed at an IP is not tried there again for an hour (within one process), so such a device can show `Skipped` for up to an hour. The key saved with that IP is tried first. A stray print of raw device data on each rejected key now needs debug on. Via [#770](https://github.com/jasonacox/tinytuya/pull/770) by @jasonacox for [#581](https://github.com/jasonacox/tinytuya/issues/581) (forensics by @MarkCupitt, reported by @hluhome).
* **Scanner output**: when a device isn't found but another device now answers at its saved IP (the router reassigned the address), the device listing from `python -m tinytuya devices` and the Wizard now says `No Response - saved IP now used by <other device>` instead of a bare `No Response`. Connecting to that saved IP fails with a confusing key, version or payload error (914/904), because a different device answers there. Sub-devices are skipped (they share their gateway's IP). Via [#769](https://github.com/jasonacox/tinytuya/pull/769) by @jasonacox.

## v1.21.0 - Send Retry Control, Silent-Device Discovery & Server Security Fix

### Security
* **API server (p18)**: the control panel's static file handler now refuses paths outside `server/web`. Before, a request such as `/../tinytuya.json` or `//etc/passwd` could read files outside the web folder, including the Tuya Cloud credentials and device local keys. Upgrade if anyone else can reach your server (it listens on all interfaces, port 8888). Via [#767](https://github.com/jasonacox/tinytuya/pull/767) by @jasonacox.

### New features
* **Send retries**: a new `send_retry_limit` constructor option and `set_sendRetryLimit()` limit how often a payload is re-sent after a receive timeout. `0` sends each payload exactly once (`set_multiple_values()` also skips its one-DP-at-a-time fallback), so a toggle can't be applied twice when a reply is lost. The default keeps today's behavior. Via [#754](https://github.com/jasonacox/tinytuya/pull/754) by @jasonacox-sam, reported by @ploutosservices in [#753](https://github.com/jasonacox/tinytuya/issues/753).
* **Scanner: find devices that don't broadcast**: `scan`, `devices` and `wizard` now also poll each `devices.json` device that wasn't heard over UDP, once, at its saved IP, so silent devices (some v3.5 meters, or devices across a VLAN) appear as *Configured IP* results; devices that don't answer add about 3 seconds and are listed in the scan summary (skip with `-no-poll-configured`). Library calls opt in with `poll_configured=True`. Via [#735](https://github.com/jasonacox/tinytuya/pull/735) by @merodahero.
* **Per-device debug logging**: log lines from device methods are prefixed with the device ID and each log record carries a `device_id` attribute, so output from several devices (e.g. Home Assistant or Monitor setups) can be told apart without changing logger names. Logger names, handlers and existing formatters are untouched. See [#746](https://github.com/jasonacox/tinytuya/issues/746), with the original idea from @uzlonewolf in [#300](https://github.com/jasonacox/tinytuya/pull/300), implemented by @kochj23 in [#758](https://github.com/jasonacox/tinytuya/pull/758).

### Bug fixes
* **Scanner robustness**: a malformed `devices.json` row (missing `id` or `key`, or not an object) no longer crashes a scan or the `devices` listing, Ctrl-C on the first loop pass no longer raises `NameError`, and the scanner no longer reads from a socket a device replaced while reconnecting. Via [#750](https://github.com/jasonacox/tinytuya/pull/750), from fixes by @merodahero in [#735](https://github.com/jasonacox/tinytuya/pull/735).
* **Scanner output**: a device that drops the connection mid-poll no longer prints a Python traceback during a scan. It's still reported as `Send Poll failed`, and the traceback goes to the debug log. Via [#765](https://github.com/jasonacox/tinytuya/pull/765) by @jasonacox.
* **Scanner socket errors**: a device that drops the connection while the scanner is talking to it (common for v3.4/3.5 devices during a force scan) now times out that device instead of aborting the whole scan. A force-scan send that failed once is also retried correctly instead of raising `AttributeError`. Via [#766](https://github.com/jasonacox/tinytuya/pull/766) by @jasonacox.
* **BulbDevice**: `set_hsv()` and `set_colour()` no longer crash on rgb8 (Type A) bulbs when given float values. Via [#755](https://github.com/jasonacox/tinytuya/pull/755) by @kochj23.
* **Cloud logs**: `getdevicelog(size=...)` above 100 now keeps paging until it has the requested number of rows, instead of stopping after one 100-row page. Via [#756](https://github.com/jasonacox/tinytuya/pull/756) by @kochj23.
* **Cloud token refresh**: a request retried after a token refresh is now signed over the un-encoded query, so retried calls with a comma in a query value (such as `getdevicelog()` event types) no longer fail with a bad signature. Via [#757](https://github.com/jasonacox/tinytuya/pull/757) by @kochj23.
* **Gateways**: `receive()` on a gateway now returns the result dict for an update queued for another child, not a `(child, result)` tuple. Via [#759](https://github.com/jasonacox/tinytuya/pull/759) by @kochj23.
* **Payloads**: `generate_payload()` no longer modifies the device's cached command template, so the DPs from one `set_value()` can't leak into a later command (v3.4/3.5 and Zigbee children). Via [#761](https://github.com/jasonacox/tinytuya/pull/761) by @kochj23.
* **API server (p17)**: the `tuyalisten` UDP discovery thread survives a transient network error instead of stopping for good, so v3.5 devices are found again after an outage without a server restart. Via [#726](https://github.com/jasonacox/tinytuya/pull/726) by @mschlenstedt and [#727](https://github.com/jasonacox/tinytuya/pull/727) by @jasonacox-sam.

### Python support and packaging
* **Python support**: TinyTuya now requires Python 3.10 or newer, and CI adds Python 3.15. Python 3.7, 3.8 and 3.9 are end-of-life and no longer run on GitHub's current runners. `setup.py` declares `python_requires=">=3.10"`, so pip on older Pythons keeps installing v1.20.0. Via [#748](https://github.com/jasonacox/tinytuya/pull/748) by @jasonacox.
* **Packaging**: the license is declared as an SPDX expression (PEP 639), which removes the setuptools deprecation warning. Building from source now needs setuptools 77 or newer (pip fetches it automatically). Via [#762](https://github.com/jasonacox/tinytuya/pull/762) by @kochj23.

### Documentation
* **PROTOCOL.md**: documents the camera signalling observed on LAN v3.3 command `0x20` (via [#763](https://github.com/jasonacox/tinytuya/pull/763) by @pastukhov), and the v3.5 control-flow diagram renders again (via [#725](https://github.com/jasonacox/tinytuya/pull/725) by @jasonacox).
* **README**: current steps to renew the Tuya IoT Core trial, reported by @Tybion in [#736](https://github.com/jasonacox/tinytuya/issues/736). Via [#737](https://github.com/jasonacox/tinytuya/pull/737) by @jasonacox-sam.

### Development
* **CI**: one workflow runs the tests on every supported Python and crypto backend with a pinned pylint ([#741](https://github.com/jasonacox/tinytuya/pull/741); action updates in [#740](https://github.com/jasonacox/tinytuya/pull/740) by @katsugtgz and [#752](https://github.com/jasonacox/tinytuya/pull/752)). New tests drive the real wire path for v3.1–3.5 and the Cloud client, hold the code to API.md and AGENTS.md, and CI fails if coverage drops below 34% ([#751](https://github.com/jasonacox/tinytuya/pull/751)).
* **AGENTS.md**: contributor guidance for PR scope, logging, the scanner, async and test fixtures, and the policy that showing keys is intentional in this diagnostic tool. Via [#744](https://github.com/jasonacox/tinytuya/pull/744) and [#749](https://github.com/jasonacox/tinytuya/pull/749) by @jasonacox.

## v1.20.0 - Monitor Reliability, Security & Bug Fixes

Release rollup. The **Monitor reliability** changes below ship in this PR; the
**session crypto hardening** and **bug-fix** bullets come from their own PRs and
are listed here so the release changelog is complete.

### Monitor (experimental) reliability
* **Monitor now owns reconnection.** Monitored devices are forced to fail fast on send errors (`socketRetryLimit = 0`) so a broken connection can no longer (a) block the single reactor thread inside the device's own retry/connect loop for tens of seconds, stalling every other monitored device, or (b) silently open a replacement socket the selector never watches — which previously caused a device to stop delivering updates with no disconnect ever reported (Linux/epoll) or spin in an error-log loop (Windows/select). See [#713](https://github.com/jasonacox/tinytuya/issues/713).
* Heartbeat and queued-command send failures are now detected (vanished socket) and routed through the disconnect → auto-reconnect path.
* Command dispatch is gated on selector registration state rather than `device.socket`, closing a race where a queued command could be sent on a socket the connector thread was still mid-handshake on.
* The auto-reconnect connector thread uses an interruptible wait for its backoff, so `stop()` returns promptly instead of blocking up to `reconnect_backoff` seconds, and can no longer let a duplicate connector thread start.
* Devices are unregistered from the selector by their stored fd (not the possibly-closed socket), and the command proxy only injects `nowait=True` for methods that accept it. Retry limits are restored when a device is removed or the Monitor is stopped.
* Added the first offline unit tests for `Monitor` (fail-fast retry ownership, disconnect detection, command gating, proxy `nowait` handling).
* **Note:** marshalling `add()`/`remove()` selector mutations onto the reactor thread remains a known follow-up for the [#713](https://github.com/jasonacox/tinytuya/issues/713) refactor.

### Session crypto hardening (see security PR)
* AES-GCM message nonces and the v3.4/v3.5 session-key client nonce now use `os.urandom` instead of a time-derived/constant value, eliminating nonce/IV reuse under a session key. Wire-compatible.
* 6699/GCM frames that fail their authentication tag are rejected instead of being passed on as raw ciphertext.

### Bug fixes (see bug-fix PR)
* Cloud token-refresh retry preserves the query string; Cloud helpers return error dicts instead of raising on failed/empty responses.
* `set_timer()` selects the timer DP numerically; timeout errors report `ERR_TIMEOUT`; `received_wrong_cid_queue` is bounded; truncated frames raise `DecodeError`; `error_json()` handles unknown codes; `BulbDevice` rgb8 hue offset fixed; scanner no longer mutates caller dicts; and more.

## v1.19.0 - Monitor Class, IPv6, and Community Fixes

* **New Feature: `Monitor` class** — Single-thread, multi-device status monitoring using `selectors` (`select`/`poll`/`epoll`). Watch any number of Tuya devices on one OS thread with callback-driven updates (`on_status`, `on_connect`, `on_disconnect`), automatic heartbeats, gateway/cid routing, thread-safe command queue, and optional `auto_reconnect`. No `asyncio`, no per-device threads, no new dependencies. See `examples/monitor_example.py` and `examples/monitor_poll_example.py`. Implements the [proposal by @3735943886](https://github.com/jasonacox/tinytuya/pull/649#issuecomment-4628381086) via [#712](https://github.com/jasonacox/tinytuya/pull/712) by @jasonacox-sam. **Note:** `Monitor` is an experimental class. See [#713](https://github.com/jasonacox/tinytuya/issues/713) for feedback and future refactoring plans.
* **IPv6/NAT64 support**: Device connection addresses now support IPv6 and NAT64 translations. Fixes connection failures on IPv6-only or dual-stack networks via [#718](https://github.com/jasonacox/tinytuya/pull/718) by @Kasoo.
* **Cloud API fix**: `PUT` and `DELETE` requests now use the correct HTTP method instead of being sent as `POST`. Fixes Cloud API calls that silently failed on certain endpoints via [#717](https://github.com/jasonacox/tinytuya/pull/717) by @vladulus.
* **BulbDevice fix**: `set_brightness_percentage()` and `set_colourtemp_percentage()` now call `detect_bulb()` before reading `value_max`, preventing `AttributeError` on newly created `BulbDevice` instances. Adds regression test via [#714](https://github.com/jasonacox/tinytuya/pull/714) by @jasonacox-sam.
* **API server**: Updated `server.py` with improvements via [#715](https://github.com/jasonacox/tinytuya/pull/715) by @mkerni.
* **Contrib: FloorFanDevice**: New device class for Comfort Zone floor standing tower fan (CZTF423S) via [#711](https://github.com/jasonacox/tinytuya/pull/711) by @cmoates.
* **Contrib**: Updated `testcontrib.py` and `Contrib/README.md` to use the preferred import pattern.

## v1.18.1 - IR Learn Frame Fix

* core: Added `MAX_PAYLOAD_LENGTH` constant (default 1440 bytes) in `tinytuya/core/const.py` to replace the hardcoded 1000-byte ceiling in `parse_header()`. Enables local IR learn frame capture from devices with larger payloads such as AC IR blasters. Fixes [#708](https://github.com/jasonacox/tinytuya/issues/708) via [#709](https://github.com/jasonacox/tinytuya/pull/709) by @ostjen.

## v1.18.0 - Format Handling and UX Improvements

* `devices.json` format: All loading paths (library, CLI, scanner, wizard, API server) now support both a flat `[{...}]` list and the `{"devices": [{...}]}` wrapped-dict format via a new centralized `load_devicefile()` helper. Fixes [#532](https://github.com/jasonacox/tinytuya/issues/532) via [#700](https://github.com/jasonacox/tinytuya/pull/700) by @uzlonewolf and @jasonacox.
* API server: Added `isRegistered()` / `deviceError()` helpers to distinguish "Device offline" from "Device ID not found" in error responses.
* Cloud: Preserve device mappings on transient Cloud API failure in `getdevices()` so a temporary outage no longer wipes the local device map by @jasonacox in [#692](https://github.com/jasonacox/tinytuya/pull/692).
* IRRemoteControlDevice: Raise `RuntimeError` on undetected `control_type` in `send_command()` instead of silently failing by @jasonacox-sam in [#698](https://github.com/jasonacox/tinytuya/pull/698).
* Contrib: New examples for `IRRemoteControlDevice` by @uzlonewolf in [#699](https://github.com/jasonacox/tinytuya/pull/699).
* Contrib: Revert deprecated `Contrib/__init__.py` by @uzlonewolf in [#686](https://github.com/jasonacox/tinytuya/pull/686).
* Docs: Clarify `set_version()` example — 3.3 is not the required version by @jasonacox-sam in [#695](https://github.com/jasonacox/tinytuya/pull/695).
* Scanner: Improved messaging for devices with no IP address — now clearly indicates the device may be battery-powered or sleeping and that local control is not supported, instead of the generic "Error: No IP found" by @jasonacox in [#689](https://github.com/jasonacox/tinytuya/pull/689).
* Wizard: When the Tuya Cloud API returns a "permission deny" error (or error code 1010), the wizard now prints a targeted hint suggesting the user check their IoT Core service subscription at https://iot.tuya.com by @jasonacox in [#689](https://github.com/jasonacox/tinytuya/pull/689).
* README: Added troubleshooting notes clarifying battery-powered device limitations and warning against aggressive polling intervals that can cause devices to drop or reset their connection.
* CLI: Refactored device-control functions into a new `cli.py` module to keep `__main__.py` focused on argument parsing and dispatch by @uzlonewolf in [#689](https://github.com/jasonacox/tinytuya/pull/689).
* CLI: New `monitor` command — connects to a device with a persistent socket, prints the initial status, then listens for async updates with a heartbeat every 12 s and a full status refresh every 30 s by @uzlonewolf in [#689](https://github.com/jasonacox/tinytuya/pull/689).
* CLI: New `version` subcommand — `tinytuya version` prints the installed TinyTuya version.
* CLI: New `help` subcommand — `tinytuya help` prints a detailed usage summary with examples for all commands. Running `tinytuya` with no arguments also shows the full help.
* CLI (`on`, `off`, `set`, `get`, `monitor`): `--id` and `--name` are now mutually exclusive and one is **required** (previously both were optional). `--version` omitted now triggers an auto-scan instead of silently defaulting to v3.3 by @uzlonewolf in [#689](https://github.com/jasonacox/tinytuya/pull/689).
* CLI (`on`, `off`, `set`, `get`, `monitor`): Improved handling of device local keys that contain special shell characters (`$`, `#`, `=`, `:`, `!`) - re: [#688](https://github.com/jasonacox/tinytuya/issues/688) by @jasonacox in [#689](https://github.com/jasonacox/tinytuya/pull/689):
  * If `--key` is omitted and the key is not found in `devices.json`, the CLI now **prompts interactively** for the key. Input at a terminal prompt bypasses shell interpretation entirely, so no quoting or escaping is needed.
  * Added **key length validation** — Tuya local keys are always exactly 16 characters. If the resolved key is the wrong length (the most common symptom of a shell-escaping problem), a clear error is printed with platform-specific quoting tips for Linux/Mac and Windows CMD.

## v1.17.6 - RFRemoteControlDevice Bug Fixes

* Contrib: Fix `RFRemoteControlDevice` - three bugs that each independently caused `rfstudy_send` commands to be silently ignored by the device by @kongo09 in https://github.com/jasonacox/tinytuya/pull/684:
  * `rf_decode_button`: fix missing `()` on `base64.b64decode` call — previously always returned `None`.
  * `send_command`: build correct `rfstudy_send` payload (`feq` as int instead of `study_feq` as string, add `mode`/`rate` fields, inject `ver` into each key dict); study/exit commands are unaffected.
  * `rf_send_button`: do not forward `study_feq` into `feq`; `feq=0` tells the device to use the frequency embedded in the code itself.
* Adds regression tests for all three fixes.

## v1.17.5 - CLI Device Control

* Extended the command line interface with new device control and listing commands.
  * `list` – List all devices from `devices.json` as a formatted table (default) or JSON (`--json`).
  * `on` / `off` – Turn a device switch on or off, with optional `--dps N` to target a specific switch index (default: 1).
  * `set` – Write a value to a DPS index (`--dps N --value VALUE`).
  * `get` – Read device status; omit `--dps` for full status JSON or supply `--dps N` to retrieve a single plain scalar value.
* All control commands (`on`, `off`, `set`, `get`) accept `--id ID` or `--name NAME` to identify the target device. When `--name` is used, the device ID is resolved via a case-insensitive lookup in `devices.json`.
* Missing credentials (`--key`, `--ip`, `--version`) are automatically filled in from the matching `devices.json` entry.
* Updated `API.md` and `README.md` to document all new commands and flags.

* Contrib: Add `SoriaInverterDevice`, a new community-contributed module to support SORIA solar micro-inverters by @Markourai in https://github.com/jasonacox/tinytuya/pull/680

* CoverDevice: Major rewrite to support 8 different device command types with automatic detection (credit for discovery: @make-all):
  * Type 1: `["open", "close", "stop", "continue"]` - Most curtains, blinds, roller shades (DEFAULT)
  * Type 2: `[true, false]` - Simple relays, garage doors, locks
  * Type 3: `["0", "1", "2"]` - String-numeric position/state
  * Type 4: `["00", "01", "02", "03"]` - Zero-prefixed numeric position/state
  * Type 5: `["fopen", "fclose"]` - Directional binary (no stop)
  * Type 6: `["on", "off", "stop"]` - Switch-lexicon
  * Type 7: `["up", "down", "stop"]` - Vertical-motion (lifts, hoists)
  * Type 8: `["ZZ", "FZ", "STOP"]` - Vendor-specific (Abalon-style, older standard)
* Added `continue_cover()` method for device types that support it (Types 1 and 4)
* Added `set_cover_type(type_id)` method to manually override auto-detection
* Added `DEFAULT_COVER_TYPE` constant set to Type 1 (most comprehensive)
* Device type is automatically detected on first command using priority ordering based on real-world frequency:
  * Priority: Type 1 (most common) → Type 8 (second most common, older standard) → Type 3 → others
  * Common DPS IDs: 1 (most common), 101 (second most common), 4 (dual-curtain second curtain)
* Defaults to Type 1 if detection fails for best compatibility

## v1.17.4 - Cloud Config

- Cloud: Add `configFile` option to the Cloud constructor, allowing users to specify the config file location (default remains 'tinytuya.json') by @blackw1ng in https://github.com/jasonacox/tinytuya/pull/640

## v1.17.3 - Colorama Optional

* This update makes the colorama dependency optional for the tinytuya library, allowing it to function without colorama while gracefully disabling color output. This will help with memory lor dependency limited platforms. Update by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/637. 

## v1.17.2 - BulbDevice Fix

* Add Singapore datacenter, update BulbDevice for non-bulb devices again by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/625

## v1.17.1 - Fix BulbDevice

* Fix BulbDevice for non-bulb devices. This will allow BulbDevice to be used even for non-bulb devices, e.g. turn_on() & turn_off(), by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/620.

## v1.17.0 - BulbDevice Rewrite

* Rewrite BulbDevice and rework set_multiple_values() @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/617
* Tool updates: pcap parse fix, new broadcast relay by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/612
* Fix initialization bug with python2 (embedded devices) by @Ircama in https://github.com/jasonacox/tinytuya/pull/615

BulbDevice Example Usage

```python
import time
import random
import tinytuya

d = tinytuya.BulbDevice(DEVICEID, address=DEVICEIP, local_key=DEVICEKEY, version=DEVICEVERS, persist=True)

# BASIC FUNCTIONS
print('Basic Tests')
d.set_colour(255,127,63)           # Set to orange
d.set_white_percentage(100.0, 0.0) # 100% brightness, 0% colour temperature
d.set_brightness_percentage(100)   # 100% brightness

# MUSIC MODE
print("Music Mode")
d.set_mode('music')
d.set_socketPersistent( True )
# Devices respond with a command ACK, but do not send DP updates.
# Setting the 2 options below causes it to wait for a response but
#   return immediately after an ACK.
d.set_sendWait( None )
d.set_retry( False )
for x in range(100):
    red = random.randint(0,255)
    green = random.randint(0,255)
    blue = random.randint(0,255)
    if (x % 6 == 0):
        # extend every 6 beat
        d.set_music_colour( d.MUSIC_TRANSITION_FADE, red, green, blue )
        time.sleep(2)
    else:
        # Jump!
        d.set_music_colour( d.MUSIC_TRANSITION_JUMP, red, green, blue )
        time.sleep(0.1) # the bulbs seem to get upset if updates are faster than 0.1s (100ms)

# SCENE MODE
if d.bulb_has_capability(d.BULB_FEATURE_SCENE_DATA):
    d.set_mode('scene')
    print('String based scenes compatible smartbulb detected.')
    # Example: Color rotation 
    print('Switch to Scene 7 - Color Rotation')
    d.set_scene( 7, '464602000003e803e800000000464602007803e803e80000000046460200f003e803e800000000464602003d03e803e80000000046460200ae03e803e800000000464602011303e803e800000000')
```

## v1.16.3 - Cloud Error Handling

* Add error handling in Cloud getdevices() function for edge case where old devices.json has corrupt or malformed device entries.
* Server p14 update: Add main loop logic to try to recover when exception occurs.

## v1.16.2 - Invalid JSON Handling

* Handle invalid binary data in the JSON from the device better by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/607 re: #606

## v1.16.1 - Scanner Error Handling

* Adds error handling for cases when the scanner broadcasts fails by @x011 in https://github.com/jasonacox/tinytuya/pull/585 and @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/587

## v1.16.0 - Code Refactoring

* This update refactors core.py by splitting it up into smaller, more logical files. It puts it in a `core` directory, so existing code that imports from `tinytuya.core` should be unaffected.
* Add Contrib support for Electric Blankets such as Goldair GPFAEB-Q by @leodenham in https://github.com/jasonacox/tinytuya/pull/528
* Add IoT core service renewal info to the setup wizard in the README by @lorumic in https://github.com/jasonacox/tinytuya/pull/558
* Contributing with a new device ColorfulX7Device by @CheAhMeD in https://github.com/jasonacox/tinytuya/pull/568
* Add WiFi Dual Meter device by @ggardet in https://github.com/jasonacox/tinytuya/pull/569
* Refactoring: split up core.py by @tringenbach in https://github.com/jasonacox/tinytuya/pull/575
* fix: update tests.py to pass, add to github workflow by @tringenbach in https://github.com/jasonacox/tinytuya/pull/576

## v1.15.1 - Scanner Fixes

* Fix scanner broadcast attempting to bind to the wrong IP address, introduced in v1.15.0

## v1.15.0 - Scanner Fixes

* Fix force-scanning bug in scanner introduced in last release and add broadcast request feature to help discover Tuya version 3.5 devices by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/511.
* Server p12 updates:
    * Added "Force Scan" button to cause server to run a network scan for devices not broadcasting.
    * Minor updates to UI for a cleaner title and footer to accommodate button.
    * Added logic to allow settings via environmental variables.
    * Add broadcast request to local network for version 3.5 devices. 
    * Fix bug with cloud sync refresh that was losing device mappings.
    * Added "Cloud Sync" button to poll cloud for updated device data.

## v1.14.0 - Command Line Updates

* PyPI 1.14.0 rewrite of main to use argparse and add additional options by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/503
* Add support for `pipx install tinytuya` as raised by @felipecrs in https://github.com/jasonacox/tinytuya/issues/500 allowing for easier CLI use.
* Note possible breaking change: Running `tinytuya` by itself will now produce a "Usage" page instead of running a scan.  Use `tinytuya scan` or `python -m tinytuya scan`.
* Updated docs to explain timeout as raised by @GamerPeggun in https://github.com/jasonacox/tinytuya/issues/501

## v1.13.2 - Contrib Updates

* Add example for XmCosy+ RGBW patio string lights by @bikerglen in https://github.com/jasonacox/tinytuya/pull/445
* Fix case when the number of colors in the colors list is not exactly six by @bikerglen in https://github.com/jasonacox/tinytuya/pull/446
* Adding support for Presence Detector Device by @mrioan in https://github.com/jasonacox/tinytuya/pull/451
* Makes some tweaks to the recently-added Contrib/PresenceDetectorDevice by @mrioan and Deprecates `Contrib/__init__.py` by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/466
* Add a note about QR code scanning with Dark Reader to the README [#463](https://github.com/jasonacox/tinytuya/issues/463) by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/466
* Add option to specify port in XenonDevice class by @unit-404 in https://github.com/jasonacox/tinytuya/pull/468

## v1.13.1 - Cryptography Version

* PyPI 1.13.1
* Require pyca/cryptography>=3.1 or fallback to PyCryptodome
* Add `tools/fake-v35-device.py` script to tools
* Allow pyca/cryptography to GCM decrypt without the tag (makes it match PyCryptodome) by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/424

## v1.13.0 - Crypto Library Update

* PyPI 1.13.0
* Updates AESCipher() to make it a bit easier to add additional crypto libraries. It also adds pyca/cryptography as the default. By @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/423
* Fixes issue with tinytuya.find_device() for v3.1 devices and the infinite loop in Contrib/IRRemoteControlDevice.py (Closes #403).
* Officially removes Python 2.7 support.

## v1.12.11 - Bug Fix for _get_socket()

* PyPI 1.12.11
* Fix local variable collision in `_get_socket()` exception handling for device offline conditions.

## v1.12.10 - Various Updates

* PyPI 1.12.10
* Various updates inspired by recent issues by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/397 - Updates to scanner, added error code and helpful troubleshooting messages, make connection/key errors more descriptive, added socketRetryLimit (`connection_retry_limit`) and socketRetryDelay (`connection_retry_limit`) to Device constructor args.
* [[MQTT Gateway for Server](https://github.com/jasonacox/tinytuya/blob/master/server/mqtt/mqtt_gateway.py)] Fixed endless loop causing 100% cpu usage by @michaelmittermair in https://github.com/jasonacox/tinytuya/pull/390


## v1.12.9 - Import Issue with urllib3

* PyPI 1.12.9
* Add graceful handling of issue where urllib3 v2.0 causes `ImportError: urllib3 v2.0 only supports OpenSSL 1.1.1+` error. See https://github.com/jasonacox/tinytuya/issues/377 & https://github.com/jasonacox/tinytuya/pull/379.
* Fix bug in Cloud getdevices() that can error with older `devices.json` versions as raised in https://github.com/jasonacox/tinytuya/issues/381 & https://github.com/jasonacox/tinytuya/pull/382
* [[Server](https://github.com/jasonacox/tinytuya/tree/master/server)] Mapping for DP IDs by @mschlenstedt in https://github.com/jasonacox/tinytuya/pull/353 and https://github.com/jasonacox/tinytuya/pull/363
* [[MQTT Gateway for Server](https://github.com/jasonacox/tinytuya/blob/master/server/mqtt/mqtt_gateway.py)] by @mschlenstedt in https://github.com/jasonacox/tinytuya/pull/364, https://github.com/jasonacox/tinytuya/pull/367 and https://github.com/jasonacox/tinytuya/pull/366
* Add Contrib support for Inverter Heat Pump such as Fairland IPHR55 by @valentindusollier in https://github.com/jasonacox/tinytuya/pull/368

## v1.12.8 - Device DP Mapping

* PyPI 1.12.8
* [[Server](https://github.com/jasonacox/tinytuya/tree/master/server)] - Use {DeviceName} instead of {DeviceID} alternatively for API commands by @mschlenstedt in https://github.com/jasonacox/tinytuya/pull/352
* Wizard - New Cloud functions to download DP Name mappings by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/356

Example device from UPDATED `devices.json` showing new *"mapping"* data:

```json
    {
        "name": "Smart Plug",
        "id": "01234567890abcdef012",
        "key": "abcdef0123456789",
        "mac": "aa:bb:cc:dd:33:11",
        "uuid": "01234567890abcdef012",
        "category": "cz",
        "product_name": "WP1-Smart Socket",
        "product_id": "iXfg9AQVUPhlfyGw",
        "biz_type": 18,
        "model": "WP1/10A/\u5e26\u8ba1\u91cf/gosund",
        "sub": false,
        "icon": "https://images.tuyaus.com/smart/icon/1472009231_0.png",
        "mapping": {
            "1": {
                "code": "switch",
                "type": "Boolean",
                "values": {}
            },
            "4": {
                "code": "cur_current",
                "type": "Integer",
                "values": {
                    "unit": "mA",
                    "min": 0,
                    "max": 30000,
                    "scale": 0,
                    "step": 1
                }
            },
            "5": {
                "code": "cur_power",
                "type": "Integer",
                "values": {
                    "unit": "W",
                    "min": 0,
                    "max": 50000,
                    "scale": 1,
                    "step": 1
                }
            },
            "6": {
                "code": "cur_voltage",
                "type": "Integer",
                "values": {
                    "unit": "V",
                    "min": 0,
                    "max": 5000,
                    "scale": 1,
                    "step": 1
                }
            },
            "2": {
                "code": "countdown_1",
                "type": "Integer",
                "values": {
                    "unit": "s",
                    "min": 0,
                    "max": 86400,
                    "scale": 0,
                    "step": 1
                }
            }
        },
        "ip": "10.20.30.40",
        "version": "3.1"
    }
```

## v1.12.7 - Status Bug Fix

* PyPI 1.12.7
* Fix bug in `detect_available_dps()` to resolve issue where `status()` call for smartbulbs would randomly cause devices to turn off by @xgustavoh in https://github.com/jasonacox/tinytuya/pull/345

## v1.12.6 - Minor Fixes

* PyPI 1.12.6
* Cloud - Bug Fix KeyError: 'has_more' by @Liborsaf in https://github.com/jasonacox/tinytuya/pull/342
* Add Contrib support for IR+RF devices such as the S11 by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/343

## v1.12.5 - Scanner Update

* PyPI 1.12.5
* Remove requirement for PyCryptodome in scanner (allows pyaes for devices < 3.5) by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/332
* Added AES library details to debug output.
* README update - Add link to Moonraker support project by @teejo75 in https://github.com/jasonacox/tinytuya/pull/335
* Misc minor updates by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/336: Normalize ability/ablilty in scanner https://github.com/jasonacox/tinytuya/issues/333 - Fix examples/getstatus.py - Cloud device list and Content-Type update https://github.com/jasonacox/tinytuya/issues/324 - Rework examples/async_send_receive.py

## v1.12.4 - Wizard Scan for ID

* PyPI 1.12.4
* Adds option allowing wizard to scan for a Device ID by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/331 - Related to Tuya IoT permission denied issue https://github.com/jasonacox/tinytuya/issues/330 and https://github.com/jasonacox/tinytuya/issues/323

## v1.12.3 - Fix Cloud Device List

* PyPI 1.12.3
* Fix fan_run_time typo in Contrib/ThermostatDevice by @elockman in https://github.com/jasonacox/tinytuya/pull/326
* Cloud device list and Content-Type update by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/324 Bug Fix for https://github.com/jasonacox/tinytuya/issues/323

## v1.12.2 - Gateway/Sub-device Update

* PyPI 1.12.2
* Gateway/sub-device updates, payload_dict reworked, and `subdev_query()` added by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/308
* Add [tools/pcap_parse.py](https://github.com/jasonacox/tinytuya/tree/master/tools) by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/311
* [[Server](https://github.com/jasonacox/tinytuya/tree/master/server)] Formatted data into tables and added version information.

## v1.12.1 - Cloud & Wizard Updates

* PyPI 1.12.1
* [[tinytuya.Cloud](https://github.com/jasonacox/tinytuya#tuya-cloud-access)] Added cloud `sendcommand()` parameter for URI by @Syrooo in https://github.com/jasonacox/tinytuya/pull/303
* Wizard and [tinytuya.Cloud](https://github.com/jasonacox/tinytuya#tuya-cloud-access) - Fetch the device list a 2nd time to make sure we have the local key by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/306 - Updated internal `_get_all_devices()` and  `_update_device_list()`

## v1.12.0 - Zigbee Gateway Updates

* PyPI 1.12.0
* Improve detect_available_dps() function by @nyok92 in https://github.com/jasonacox/tinytuya/pull/294
* Tighten up parent device detection in the Wizard by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/296
* Updates for Zigbee Gateway sub-device usage by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/298

## v1.11.0 - Cloud Device Listing

* PyPI 1.11.0
* Simplification and cleanup of math functions in core and IRRemoteControlDevice by @gstein in https://github.com/jasonacox/tinytuya/pull/291
* Rework Cloud device list fetching by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/289 includes new `tuya-raw.json` (backward compatible).

Additional data in tuya-raw.json:

```json
    "file": {
        "name": "tuya-raw.json",
        "description": "Full raw list of Tuya devices.",
        "account": "xxxxxxxxxxxxxxxxxxxx",
        "date": "2023-03-04T19:50:08.879865",
        "tinytuya": "1.11.0"
    }
```

## v1.10.3 - Cloud Updates

* PyPI 1.10.3
* Fix params leak in getdevicelog() as discovered by @klightspeed and @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/219
* Log message formatting by @johnno1962 in https://github.com/jasonacox/tinytuya/pull/285
* Add Cloud IR example, updated docs, and allow an optional initial token to Cloud by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/288


## v1.10.2 - Bug Fix for ThermostatDevice and Misc. Cleanup

* PyPI 1.10.2
* Fix Contrib.ThermostatDevice.SetSetpoint() by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/273
* Added command line -debug flag and code cleanup based on pylint by @jasonacox in https://github.com/jasonacox/tinytuya/pull/276

## v1.10.1 - Bug Fix for BulbDevice and Zigbee Devices

* PyPI 1.10.1
* Fix _process_message() missing parameters discovered via issue https://github.com/jasonacox/tinytuya/issues/266 by @jasonacox in https://github.com/jasonacox/tinytuya/pull/267
* Removed bulb attribute conditional blocking in BulbDevice set_colour(), set_hsv() and set_colourtemp() as some devices do not correctly report capabilities. Conditional provides debug warning message instead by @jasonacox in https://github.com/jasonacox/tinytuya/issues/265

## v1.10.0 - Tuya Protocol v3.5 Device Support / Scanner Rewrite

* PyPI 1.10.0
* Tuya Protocol v3.5 Support by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/256 https://github.com/jasonacox/tinytuya/pull/257 & https://github.com/jasonacox/tinytuya/pull/259
* [[tinytuya.Cloud](https://github.com/jasonacox/tinytuya#tuya-cloud-access)] Updated getdevicelog() to handle fetching more when "has_next" is True by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/236
* [[Server](https://github.com/jasonacox/tinytuya/tree/master/server)] Added delayed-off & help function to server by @cowboy3d in https://github.com/jasonacox/tinytuya/pull/242 & https://github.com/jasonacox/tinytuya/pull/243
* [[Server](https://github.com/jasonacox/tinytuya/tree/master/server)] Added ability to modify device dps using web browser by @cowboy3d in https://github.com/jasonacox/tinytuya/pull/244
* Added nowait parameter to status() and split message parsing into separate function by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/253
* [[Scanner](https://github.com/jasonacox/tinytuya#network-scanner)] Complete rewrite of the scanner for speed improvements and allowing force-scanning of IP ranges by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/252 https://github.com/jasonacox/tinytuya/pull/254 https://github.com/jasonacox/tinytuya/pull/261 & https://github.com/jasonacox/tinytuya/pull/262

```
TinyTuya [1.10.0]

Usage:

    python -m tinytuya <command> [<max_time>] [-nocolor] [-force [192.168.0.0/24 192.168.1.0/24 ...]] [-h]

      wizard         Launch Setup Wizard to get Tuya Local KEYs.
      scan           Scan local network for Tuya devices.
      devices        Scan all devices listed in devices.json file.
      snapshot       Scan devices listed in snapshot.json file.
      json           Scan devices listed in snapshot.json file [JSON].
      <max_time>     Maximum time to find Tuya devices [Default=18]
      -nocolor       Disable color text output.
      -force         Force network scan for device IP addresses.  Auto-detects network range if none provided.
      -no-broadcasts Ignore broadcast packets when force scanning.
      -h             Show usage.
```

## v1.9.1 - Minor Bug Fix for Cloud

* PyPI 1.9.1
* Fix logging for Cloud `_gettoken()` to prevent extraneous output. #229

## v1.9.0 - Zigbee Gateway Support

* PyPI 1.9.0
* Add support for subdevices connected to gateway by @LesTR in https://github.com/jasonacox/tinytuya/pull/222
* Rework Zigbee Gateway handling to support multiple devices with persistent connections by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/226
* Add support for newer IR devices, and several IR format converters by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/228
* Rework Cloud log start/end times, and update documentation by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/229

```python
import tinytuya

# Zigbee Gateway support uses a parent/child model where a parent gateway device is
#  connected and then one or more children are added.

# Configure the parent device
gw = tinytuya.Device( 'eb...4', address=None, local_key='aabbccddeeffgghh', persist=True, version=3.3 )

print( 'GW IP found:', gw.address )

# Configure one or more children.  Every dev_id must be unique!
zigbee1 = tinytuya.OutletDevice( 'eb14...w', cid='0011223344556601', parent=gw )
zigbee2 = tinytuya.OutletDevice( 'eb04...l', cid='0011223344556689', parent=gw )

print(zigbee1.status())
print(zigbee2.status())
```

## v1.8.0 - Expanded Cloud Functions

* PyPI 1.8.0
* Add AtorchTemperatureController by @Poil in https://github.com/jasonacox/tinytuya/pull/213
* Add new Cloud functions to fetch device logs from TuyaCloud (`getdevicelog(id)`), make generic cloud request with custom URL and params (`cloudrequest(url, ...)`) and fetch connection status (`getconnectstatus(id)`) by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/219
* Update README for new Cloud functions, and tighter deviceid error checking by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/220

```python
import tinytuya
import json

c = tinytuya.Cloud()
r = c.getdevicelog( '00112233445566778899' )
print( json.dumps(r, indent=2) )
```

## v1.7.2 - Fix Contrib Devices Bug

* PyPI 1.7.2
* Restore reference to 'self' in __init__() functions by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/207
* Misc updates to find_device(), wizard, and repr(device) by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/196
* Added socketRetryDelay as parameter instead of fixed value = 5. by @erathaowl in https://github.com/jasonacox/tinytuya/pull/199


## v1.7.1 - Auto-IP Detection Enhancement

* PyPI 1.7.1
* Add Climate device module and simple example for portable air conditioners by @fr3dz10 in https://github.com/jasonacox/tinytuya/pull/189 and https://github.com/jasonacox/tinytuya/pull/192
* Constructor and documentation updates by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/188
* Get local key from devices.json if not provided by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/187
* Rework device finding for auto-IP detection, and unpack_message() retcode fix by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/186
* Standardize indentation for code snippets in the README by @TheOnlyWayUp in https://github.com/jasonacox/tinytuya/pull/184

```python
d = tinytuya.OutletDevice( '0123456789abcdef0123' )
```

## v1.7.0 - Tuya Protocol v3.4 Device Support

* PyPI 1.7.0
* Add support for v3.4 protocol Tuya devices by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/179
* API change with `_send_receive()` - now takes care of the packing and encrypting so it can re-encode whenever the socket is closed and reopened, and _get_socket() now takes care of negotiating the session key (v3.4)
* Optimize detect_available_dps() by @pawel-szopinski in https://github.com/jasonacox/tinytuya/pull/176
* Update ThermostatDevice by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/174
* Add Pronto/NEC/Samsung IR code conversion functions to IRRemoteControlDevice by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/173
* Added DoorbellDevice by @JonesMeUp in https://github.com/jasonacox/tinytuya/issues/162 
* Added ability to set version on constructor for more intuitive use:

```python
d = tinytuya.OutletDevice(
    dev_id='xxxxxxxxxxxxxxxxxxxxxxxx',
    address='x.x.x.x',
    local_key='xxxxxxxxxxxxxxxx',
    version=3.4)

print(d.status())
```

## v1.6.6 - Updated Payload Dictionary and Command List

* PyPI 1.6.6
* Added support for v3.2 protocol Tuya devices
* Added SocketDevice by @Felix-Pi in https://github.com/jasonacox/tinytuya/pull/167
* Skip DPS detection for 3.2 protocol devices if it has already been set by @pawel-szopinski in https://github.com/jasonacox/tinytuya/pull/169

```python
# Example usage of community contributed device modules
from tinytuya.Contrib import SocketDevice

socket = SocketDevice('abcdefghijklmnop123456', '172.28.321.475', '1234567890123abc', version=3.3)

print(socket.get_energy_consumption())
print(socket.get_state())
```

## v1.6.5 - Updated Payload Dictionary and Command List

* PyPI 1.6.5
* Reworked payload_dict and realigned the command list to match [Tuya's API](https://github.com/tuya/tuya-iotos-embeded-sdk-wifi-ble-bk7231n/blob/master/sdk/include/lan_protocol.h) by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/166
* Changed socket.send() to socket.sendall() in _send_receive() by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/166
* Created TuyaSmartPlug-example.py by @fajarmnrozaki in https://github.com/jasonacox/tinytuya/pull/163 and https://github.com/jasonacox/tinytuya/pull/165

## v1.6.4 - IRRemoteControlDevice and Read Improvements

* PyPI 1.6.4
* Separates read retries from send retries by @uzlonewolf #158
* IRRemoteControlDevice - New community contributed device module for IR Remote Control devices by @ClusterM in https://github.com/jasonacox/tinytuya/pull/160 - See example: [examples/IRRemoteControlDevice-example.py](https://github.com/jasonacox/tinytuya/blob/master/examples/Contrib/IRRemoteControlDevice-example.py)

```python
# Example usage of community contributed device modules
from tinytuya import Contrib

ir = Contrib.IRRemoteControlDevice( 'abcdefghijklmnop123456', '172.28.321.475', '1234567890123abc' )
```

## v1.6.2 - Cloud, TuyaMessage & ThermostatDevice Improvements

* PyPI 1.6.2
* Add getconnectstatus() function to Cloud class by @Paxy in https://github.com/jasonacox/tinytuya/pull/151
* Improve TuyaMessage Header processing for mulit-payload messages by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/153
* More verbose debug logging on decode error by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/155
* Add schedule editing to [Contrib/ThermostatDevice](https://github.com/jasonacox/tinytuya/blob/master/tinytuya/Contrib/ThermostatDevice.py) and various fixes by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/157

## v1.6.1 - ThermostatDevice - User Contributed Device Module

* PyPI 1.6.1
* Cloud - Fix bug in `getdevices()` to import device mac addresses (same as wizard).
* Break the Outlet/Cover/Bulb/Cloud modules out into separate files by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/142
* Fix logging calls in XenonDevice.detect_available_dps by @pkasprzyk in https://github.com/jasonacox/tinytuya/pull/144
* [TinyTuya API Server](https://github.com/jasonacox/tinytuya/tree/master/server#tinytuya-api-server) - Add Cloud API syncing with auto-retry by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/147
* [TinyTuya API Server](https://github.com/jasonacox/tinytuya/tree/master/server#tinytuya-api-server) - List registered but offline devices via `/offline` and web UI.
* ThermostatDevice - First community contributed device module ThermostatDevice by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/146 - See example: [examples/ThermostatDevice-example.py](https://github.com/jasonacox/tinytuya/blob/master/examples/Contrib/ThermostatDevice-example.py)

```python
# Example usage of community contributed device modules
from tinytuya import Contrib

thermo = Contrib.ThermostatDevice( 'abcdefghijklmnop123456', '172.28.321.475', '1234567890123abc' )
```


## v1.6.0 - Colorama for Terminal Color

* PyPI 1.6.0
* Add [colorama](https://github.com/tartley/colorama) terminal color capability for all platforms including MS Windows and stdout redirects
* Fix to allow setting socket options to existing open sockets by @uzlonewolf in https://github.com/jasonacox/tinytuya/pull/140
* BETA: Started standalone TinyTuya API Server ([see here](https://github.com/jasonacox/tinytuya/tree/master/server#tinytuya-api-server)). No change to core library.

## v1.5.0 - Add 'nowait' Option to Commands

* PyPI 1.5.0
* Added an optional 'nowait' boolean setting (True/False) to functions to allow sending commands without waiting for a device response. (Issue #74)
* Clean up code to address pylint warnings. (PR #135)

```python
# Example use of nowait option
d.turn_on(nowait=True)
d.set_colour(r, g, b, nowait=True)
d.set_value(201, '9AEmAvQBJgL0ASYCQAYmAkAGJgJABiY', nowait=True)  # send IR command
d.set_value(25, '010e0d0000000000000003e803e8', nowait=True)      # set scene
```

## v1.4.0 - Updated Scanner Functions

* PyPI 1.4.0 - Minor Update to APIs (additional arguments and elements)
* Debug - Updated debug output for payloads to formatted hexadecimal (pull request #98)
* Scan - Terminal color fix for 3.1 devices.
* Error Handling added for `set_timer()` function (Issue #87)
* Add wizard capability to pull mac addresses from TuyaPlatform in devices.json (Issue #117)
* Add wizard `-force` option to perform network scan for device IP addresses (Issue #117)
* Separated scan functions into `scanner.py` file.
* NEW: Added command line functions for scanning:
    * `devices` - Display and poll all registered devices for status (using devices.json). This will force a network scan for IP address changes and will create snapshot.json.
    * `snapshot` - Display and poll all devices as listed snapshot.json. This assume IP address are the same as the last snapshot.
    * `json` - Same as snapshot but respond with a JSON payload.

```bash
# Run wizard using brute force scan for IP addresses
python -m tinytuya wizard -force

# New Interactive Command Line Options
python -m tinytuya devices
python -m tinytuya snapshot

# Non-Interactive poll with JSON response
python -m tinytuya json

```

## v1.3.1 - TuyaCloud API Support

* PyPi Version 1.3.1
* Added TuyaCloud token expiration detection and renewal logic (Issue #94)

## v1.3.0 - TuyaCloud API Support

* PyPi Version 1.3.0
* Code format cleanup and readability improvements (pull request #91)
* Upgrade - Add TuyaCloud API support and functions (#87 #95)

```python
import tinytuya

c = tinytuya.Cloud(
        apiRegion="us", 
        apiKey="xxxxxxxxxxxxxxxxxxxx", 
        apiSecret="xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 
        apiDeviceID="xxxxxxxxxxxxxxxxxxID")

# Display list of devices
devices = c.getdevices()
print("Device List: %r" % devices)

# Select a Device ID to Test
id = "xxxxxxxxxxxxxxxxxxID"

# Display DPS IDs of Device
result = c.getdps(id)
print("DPS IDs of device:\n", result)

# Display Status of Device
result = c.getstatus(id)
print("Status of device:\n", result)

# Send Command - This example assumes a basic switch
commands = {
	'commands': [{
		'code': 'switch_1',
		'value': True
	}, {
		'code': 'countdown_1',
		'value': 0
	}]
}
print("Sending command...")
result = c.sendcommand(id,commands)
print("Results\n:", result)
```

## v1.2.11 - Updated Scan and Wizard Retry Logic

* PyPi Version 1.2.11
* Added retries logic to `wizard` and `scan` to honor value set by command line or default to a value based on the number of devices (if known):

```bash
# Explicit value set via command line
python3 -m tinytuya wizard 50   # Set retry to 50 
python3 -m tinytuya scan 50     

# Use automatic computed value
python3 -m tinytuya wizard      # Compute a default
python3 -m tinytuya scan        

# Example output
TinyTuya (Tuya device scanner) [1.2.11]

[Loaded devices.json - 32 devices]

Scanning on UDP ports 6666 and 6667 for devices (47 retries)...
```

## v1.2.10 - Wizard Update for New Tuya Regions 

* PyPi Version 1.2.10
* Added ability to disable device auto-detect (default vs device22) via `d.disabledetect=True`.
* Wizard: Added new data center regions for Tuya Cloud: (Issues #66 #75)

Code | Region | Endpoint
-- | -- | --
cn | China Data Center | https://openapi.tuyacn.com
us | Western America Data Center | https://openapi.tuyaus.com
us-e | Eastern America Data Center | https://openapi-ueaz.tuyaus.com
eu | Central Europe Data Center | https://openapi.tuyaeu.com
eu-w | Western Europe Data Center | https://openapi-weaz.tuyaeu.com
in | India Data Center | https://openapi.tuyain.com

## v1.2.9 - Edge Case Device Support

* PyPi Version 1.2.9
* Added Error Handling in class Device(XenonDevice) for conditions where response is None (Issue #68)
* Added edge-case handler in `_decode_payload()` to decode non-string type decrypted payload (Issue #67)

## v1.2.8 - BulbDevice

* PyPi Version 1.2.8
* Added additional error checking for BulbDevice type selection
* Added TinyTuya version logging for debug mode
* Fix bug in scan when color=False (Issue #63)

## v1.2.7 - New Tuya Cloud IoT Setup Wizard

* PyPi Version 1.2.7
* Updated setup `wizard` to support new Tuya Cloud signing method (Issue #57)
* Added Bulb type C and manual setting function `set_bulb_type(type)` (PR #54)
* Wizard creates `tuya-raw.json` to record raw response from Tuya IoT Platform
* Fixed device22 bug on retry - Now returns ERR_DEVTYPE error, status() includes auto-retry (#56)

## v1.2.6 - Improved Error Handling

* PyPi Version 1.2.6
* Added `wizard` handling to capture and display Tuya API server error responses (PR #45)
* Added better error handling for BulbDevice `state()` function to not crash when dps values are missing in response (PR #46)
* Added async examples using `send()` and `receive()`
* Updated scan output to include device Local Key if known (PR #49 #50)
* Fixed print typo in examples/devices.py (PR #51)

## v1.2.5 - Send and Receive Functions

* PyPi Version 1.2.5
* Added raw mode `send()` and `receive()` function to allow direct control of payload transfers. Useful to monitor constant state changes via threads or continuous loops.  This example opens a Tuya device and watches for state changes (e.g. switch going on and off):

```python
import tinytuya

d = tinytuya.OutletDevice('DEVICEID', 'DEVICEIP', 'DEVICEKEY')
d.set_version(3.3)
d.set_socketPersistent(True)

print(" > Send Initial Query for Status < ")
payload = d.generate_payload(tinytuya.DP_QUERY)
d.send(payload)

while(True):
    # See if any data is available
    data = d.receive()
    print('Received Payload: %r' % data)

    # Send a keyalive heartbeat ping
    print(" > Send Heartbeat Ping < ")
    payload = d.generate_payload(tinytuya.HEART_BEAT)
    d.send(payload)
```

## v1.2.4 - DPS Detection and Bug Fixes

* PyPi Version 1.2.4
* Added detect_available_dps() function
* Fixed bug in json_error() function
* Updated instruction for using Tuya iot.tuya.com to run Wizard
* Added option to disable deviceScan() automatic device polling
* Added better error handling processing Tuya messages (responses) Issue #39
* Fixed display bug in Wizard device polling to show correct On/Off state

## v1.2.3 - Dimmer and Brightness Functions

* PyPi Version 1.2.3
* Added `set_dimmer()` to OutletDevice class.
* Added `set_hsv()` to BulbDevice class.
* Updated `set_brightness()` in BulbDevice to handle *white* and *colour* modes. Issue #30
* BulbDevice determines features of device and presents boolean variables `has_colour`, `has_brightness` and `has_colourtemp` to ignore requests that do not exist (returns error).

## v1.2.2 - Bug Fix for Bulb Functions

* PyPi Version 1.2.2
* Fix bug in set_white_percentage(): added missing self. PR #32
* Fixed set_white_percentage: colour temp was incorrectly computed for B type Bulbs. PR #33
* Moved setup **Wizard** out of module init to standalone import to save import load.

Command line mode is still the same:
```python
python3 -m tinytuya wizard
```

Import now requires additional import to run Wizard programmatically:
```python
import tinytuya
import tinytuya.wizard

tinytuya.wizard.wizard()

```

## v1.2.1 - Bug Fix for Command 0x12 UpdateDPS

* PyPi Version 1.2.1
* Fixed header for 0x12 Update DPS Command (see issue #8)

## v1.2.0 - Error Handling and Bug Fixes

* PyPi Version 1.2.0
* Now decrypting all TuyaMessage responses (not just status)
* Fixed `set_colour(r, g, b)` to work with python2
* Fixed `set_debug()` to toggle on debug logging (with color)
* Added handler for `device22` to automatically detect and `set_dpsUsed()` with available DPS values. 
* Added `set_socketTimeout(s)` for adjustable connection timeout setting (defaults to 5s)
* Added `set_sendWait(s)` for adjustable wait time after sending device commands
* Improved and added additional error handling and retry logic
* Instead of Exceptions, tinytuya responds with Error response codes (potential breaking change):

Example

```python
import tinytuya

tinytuya.set_debug(toggle=False, color=True)

d = tinytuya.OutletDevice('<ID>','<IP>','<KEY>')
d.set_version(3.3)
d.status()
```
```
{u'Payload': None, u'Err': u'905', u'Error': u'Network Error: Device Unreachable'}
```


## v1.1.4 - Update DPS (Command 18)

* PyPi Version 1.1.4
* Added `updatedps()` command 18 function to request device to update DPS values (Issue #8)
* Added `set_debug()` function to activate debug logging 
```python
import tinytuya
import time

tinytuya.set_debug(True)

d = tinytuya.OutletDevice('DEVICEID', 'IP', 'LOCALKEY')
d.set_version(3.3)

print(" > Fetch Status < ")
data = d.status()
time.sleep(5)

print(" > Request Update for DPS indexes 18, 19 and 20 < ")
result = d.updatedps([18, 19, 20])

print(" > Fetch Status Again < ")
data2 = d.status()

print("Before %r" % data)
print("After  %r" % data2)
```

## v1.1.3 - Automatic IP Lookup

* PyPi Version 1.1.3
* Updated device read retry logic for minimum response payload (28 characters) (Issue #17)
* Feature added to do automatic IP address lookup via network scan if _None_ or '0.0.0.0' is specified.  Example:
```python
    import tinytuya
    ID = "01234567890123456789"
    IP = None
    KEY = "0123456789012345"
    d = tinytuya.OutletDevice(ID,IP,KEY)
    d.status()
```

## v1.1.2 - Bug Fix or 3.1 Devices

* PyPi Version 1.1.2
* Bug Fix for 3.1 Devices using CONTROL command - updated to hexdigest[8:][:16]
* See Issue: #11


## v1.1.1 - BulbDevice Class Update

* PyPi Version 1.1.1
* Updated BulbDevice Class to support two types of bulbs with different DPS mappings and functions:
        - Type A - Uses DPS index 1-5 and represents color with RGB+HSV
        - Type B - Uses DPS index 20-27 (no index 1)
* Updated Colour Support -  Index (DPS_INDEX_COLOUR) is assumed to be in the format:
         - (Type A) Index: 5 in hex format: rrggbb0hhhssvv 
         - (Type B) Index: 24 in hex format: hhhhssssvvvv 
* New Functions to help abstract Bulb Type:
        - `set_white_percentage(brightness=100, colourtemp=0):`
        - `set_brightness_percentage(brightness=100):`
        - `set_colourtemp_percentage(colourtemp=100):`
        - `set_mode(mode='white'):`       # white, colour, scene, music
* Example Script https://github.com/jasonacox/tinytuya/blob/master/examples/bulb.py 

## v1.1.0 - Setup Wizard

* PyPi Version 1.1.0
* Added TinyTuya Setup Wizard to help users grab device *LOCAL_KEY* from the Tuya Platform.
* Added formatted terminal color output (optionally disabled with `-nocolor`) for interactive **Wizard** and **Scan** functions.

```python
python3 -m tinytuya wizard
```
s
## v1.0.5 - Persistent Socket Connections

* PyPi Version 1.0.5
* Updated cipher json payload to mirror TuyAPI - hexdigest from `[8:][:16]` to `[8:][:24]`
* Added optional persistent socket connection, NODELAY and configurable retry limit (@elfman03) #5 #6 #7
```python
    set_socketPersistent(False/True)   # False [default] or True
    set_socketNODELAY(False/True)      # False or True [default]	    
    set_socketRetryLimit(integer)      # retry count limit [default 5]
```
* Add some "scenes" supported by color bulbs (@elfman03) 
```python
    set_scene(scene):             # 1=nature, 3=rave, 4=rainbow
```

## v1.0.4 - Network Scanner

* PyPi Version 1.0.4
* Added `scan()` function to get a list of Tuya devices on your network along with their device IP, ID and VERSION number (3.1 or 3.3):
```
python3 -m tinytuya
```

## v1.0.3 - Device22 Fix

* PyPi Version 1.0.3
* Removed automatic device22 type selection.  The assumption that 22 character ID meant it needed dev_type device22 was discovered to be incorrect and there are Tuya devices with 22 character ID's that behave similar to default devices.  Device22 type is now available via a dev_type specification on initialization:
```
    OutletDevice(dev_id, address, local_key=None, dev_type='default')
    CoverDevice(dev_id, address, local_key=None, dev_type='default')
    BulbDevice(dev_id, address, local_key=None, dev_type='default')
```
* Added Tuya Command Types framework to definitions and payload dictionary per device type.
* Bug fixes (1.0.2):
    * Update SET to CONTROL command
    * Fixed BulbDevice() `__init__`

## v1.0.0 - Initial Release

* PyPi Version 1.0.0
