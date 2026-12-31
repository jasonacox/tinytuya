# TinyTuya API Server

![Docker Pulls](https://img.shields.io/docker/pulls/jasonacox/tinytuya)

The TinyTuya API Server provides a central service to access all your Tuya devices on your network.  It continually listens for Tuya UDP discovery packets and updates the database of active devices. It uses `devices.json` to poll the devices for status or change their state.

**BETA**: This is under active development. Please reach out if you have suggestions or wish to contribute~

API Functions - The server listens for GET requests on local port 8888:

```
    /help                                      - List all available commands
    /devices                                   - List all devices discovered with metadata   
    /device/{DeviceID}|{DeviceName}            - List specific device metadata
    /numdevices                                - List current number of devices discovered
    /status/{DeviceID}|{DeviceName}            - List current device status
    /set/{DeviceID}|{DeviceName}/{Key}/{Value} - Set DPS {Key} with {Value} 
    /turnon/{DeviceID}/{SwitchNo}              - Turn on device, optional {SwtichNo}
    /turnoff/{DeviceID}/{SwitchNo}             - Turn off device, optional {SwtichNo}
    /delayedoff/{DeviceID}|{DeviceName}/{SwitchNo}/{Seconds} 
                                               - Turn off device with a delay, optional {SwitchNo}/{Delay}
    /sync                                      - Fetches the device list and local keys from the Tuya Cloud API
    /cloudconfig/{apiKey}/{apiSecret}/{apiRegion}/{apiDeviceID}   
                                               - Sets the Tuya Cloud API login info
    /offline                                   - List of registered devices that are offline
```

Note! If you use {DeviceName} instead of {DeviceID}, make sure your Device Names are absolutely unique! Otherwise you will get funny results.

## Quick Start

This folder contains the `server.py` script that runs a simple python based webserver that makes the TinyTuya API calls.  Make sure the `device.json` file is the same directory where you start the server.

```bash
# Start Server - use Control-C to Stop
python3 server.py

# Start Server in Debug Mode
python3 server.py -d
```

```
TinyTuya (Server) [1.10.0t4]

[Loaded devices.json - 39 devices]

Starting threads...
 - API and UI Endpoint on http://localhost:8888
```

## Docker Container

1. Run the Server as a Docker Container listening on port 8888. Make sure your Tinytuya `devices.json` file is located in the directory where you start the container. Set `HOST` to the primary IP address of your docker host, otherwise a request to Force Scan the network will scan every possible docker IP network on your host.

    ```bash
    docker run \
        -d \
        -p 8888:8888 \
        -p 6666:6666/udp \
        -p 6667:6667/udp \
        -p 7000:7000/udp \
        --network host \
        -e DEBUGMODE='no' \
        -e HOST='192.168.0.100' \
        -v $PWD/devices.json:/app/devices.json \
        -v $PWD/tinytuya.json:/app/tinytuya.json \
        --name tinytuya \
        --restart unless-stopped \
        jasonacox/tinytuya
    ```

2. Test the Server

You can load the Web Interface to view all your devices: http://localhost:8888/

Additionally you can use the API server to poll or mange your Tuya devices with simple web service calls:

```bash
# Get Tuya Device Information
curl -i http://localhost:8888/numdevices
curl -i http://localhost:8888/devices
curl -i http://localhost:8888/device/{deviceID}
curl -i http://localhost:8888/status/{deviceID}

# Command Tuya Devices
curl -i http://localhost:8888/turnon/{deviceID}
curl -i http://localhost:8888/turnoff/{deviceID}
curl -i http://localhost:8888/set/{deviceID}/{key}/{value}
```

### Limit Access

By default, anyone on your network can use the server, including the local keys in `/devices`. Set one or both of these environment variables to limit that:

| Variable | What it does |
|---|---|
| `LISTEN_HOST` | The address to listen on. `127.0.0.1` allows this computer only. The default is every address. Don't set it to `127.0.0.1` in a container that uses `-p`, because the port could not be reached. |
| `TINYTUYA_API_KEY` | A password you choose. API calls must then send it. The web page asks for it once and remembers it in that browser. This is not your Tuya Cloud API key. |

```bash
LISTEN_HOST=127.0.0.1 TINYTUYA_API_KEY='choose-a-long-password' python3 server.py

curl -H 'X-API-Key: choose-a-long-password' http://localhost:8888/devices
```

The key is sent without encryption, so don't open the server to the internet. If you use the MQTT gateway, start it with the same `TINYTUYA_API_KEY`.

### Troubleshooting Help

Check the logs. If you see python errors, make sure you entered your credentials correctly in the `server.py` file.  If you didn't, edit that file and restart docker:

```bash
# See the logs
docker logs tinytuya

# Stop the server
docker stop tinytuya

# Start the server
docker start tinytuya
```

## Control Panel

The UI at http://localhost:8888 allows you to view and control the devices.

![image](https://github.com/jasonacox/tinytuya/assets/836718/e00a1f9a-48e2-400c-afa1-7a81799efa89)

![image](https://user-images.githubusercontent.com/836718/227736057-e5392c13-554f-457e-9082-43c4d41a98ed.png)

## Release Notes

### p19 - Safer Cloud Sync and Access Control

* A failed cloud sync no longer replaces `devices.json` and its local keys with the error. The control panel, the console, and `cloudsyncerror` in `/numdevices` and `/stats` now show why it failed. Found and first fixed by @caioffs in [#782](https://github.com/jasonacox/tinytuya/pull/782).
* Requests that arrive while devices are being discovered no longer fail with `RuntimeError`. Via [#825](https://github.com/jasonacox/tinytuya/pull/825) by @mkranjcic.
* New `TINYTUYA_API_KEY` and `LISTEN_HOST` settings, see [Limit Access](#limit-access). Via [#827](https://github.com/jasonacox/tinytuya/pull/827) by @mkranjcic.

### p18 - Static Files Stay Inside the Web Folder

* The control panel's static file handler now resolves each requested path and refuses anything outside `server/web`. Before, a request such as `/../tinytuya.json` or `//etc/passwd` could read files outside the web folder, including the cloud credentials and device keys. Via [#767](https://github.com/jasonacox/tinytuya/pull/767).

### p17 - Keep tuyalisten UDP Discovery Thread Alive

* Wrapped `send_discovery_request()` in a `try/except` block so transient network errors (e.g. `OSError` during a brief outage) no longer kill the UDP listener thread permanently. Protocol 3.5 devices are now rediscovered after network interruptions without requiring a server restart. Fixes #726. (Credit: @mschlenstedt)

### p16 - Device File and Error Handling

* Use centralized `tinytuya.load_devicefile()` to load `devices.json`, supporting both flat list and `{"devices": [...]}` wrapper formats. Fixes issue #532.
* Add `isRegistered()` and `deviceError()` helpers to distinguish "Device offline" from "Device ID not found" in API error responses.

### p15 - Cross-Platform Memory Stats

* Switched to using the `psutil` library for memory usage stats, making server.py fully cross-platform (Windows, macOS, Linux). Fixes issue #634.
* Memory usage is now reported on all platforms if `psutil` is installed; if not, the field is set to None.
* Added requirements to documentation and header: `pip install psutil tinytuya colorama requests`.

### p14 - Recovery Logic

* Add main loop logic to try to recover when exception occurs.

### p12 - Force Scan

* Added "Force Scan" button to cause server to run a network scan for devices not broadcasting.
* Minor updates to UI for a cleaner title and footer to accommodate button.
* Added logic to allow settings via environmental variables.
* Add broadcast request to local network for 3.5 devices. 
* Fix bug with cloud sync refresh losing device mappings.
* Added "Cloud Sync" button to poll cloud for updated device data.

### t11 - Minimize Container

* Reduce size of Docker container by removing rust build and using python:3.12-bookworm.
* Add signal handler for cleaner shutdown handling for `docker stop`.

### t10 - Remove Import

* Remove unused imports for Crypto.

### t9 - DeviceName Addition

* Use {DeviceName} instead of {DeviceID} alternatively for API commands

### t8 - Mappings

* Mapping for DP IDs in https://github.com/jasonacox/tinytuya/pull/353.

### t7 - Add Control by Name

* Use {`DeviceName`} in addition to {`DeviceID`} for API commands by @mschlenstedt in https://github.com/jasonacox/tinytuya/pull/352

```bash
# by DeviceID
$ curl http://localhost:8888/status/xxxxxxxxxxxxxxxxxx01
{"devId": "xxxxxxxxxxxxxxxxxx01", "dps": {"1": true, "9": 0}}

# by DeviceName
$ curl http://localhost:8888/status/Kitchen%20Light
{"devId": "xxxxxxxxxxxxxxxxxx01", "dps": {"1": true, "9": 0}}
$ curl http://localhost:8888/status/SmartBulb                                
{"devId": "xxxxxxxxxxxxxxxxxx02", "dps": {"20": true, "21": "white", "22": 1000, "24": "000003e803e8", "25":"07464602000003e803e800000000464602007803e803e80000000046460200f003e803e800000000464602003d03e803e80000000046460200ae03e803e800000000464602011303e803e800000000", "26": 0}}
```
