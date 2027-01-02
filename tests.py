#!/usr/bin/env python3

import logging

import unittest
try:
    from unittest.mock import MagicMock, patch  # Python 3
except ImportError:
    from mock import MagicMock, patch  # py2 use https://pypi.python.org/pypi/mock
import json
import struct

# Enable info logging to see version information
log = logging.getLogger('tinytuya')
logging.basicConfig()  # TODO include function name/line numbers in log
log.setLevel(level=logging.INFO)
log.setLevel(level=logging.DEBUG)  # Debug hack!

import weakref
import base64

import tinytuya
from tinytuya.Contrib.ClimateDevice import ClimateDevice
from tinytuya.Contrib.TowelRailHeaterDevice import TowelRailHeaterDevice
from tinytuya.Contrib.ThermostatDevice import ThermostatDevice
from tinytuya.Contrib.SoriaInverterDevice import SoriaInverterDevice
from tinytuya.Contrib.RFRemoteControlDevice import RFRemoteControlDevice
from tinytuya.Contrib.IRRemoteControlDevice import IRRemoteControlDevice
from tinytuya.Contrib.AtorchTemperatureControllerDevice import AtorchTemperatureControllerDevice
from tinytuya.Contrib.PresenceDetectorDevice import PresenceDetectorDevice
from tinytuya.Contrib.WiFiDualMeterDevice import WiFiDualMeterDevice
from tinytuya.core import message_helper as mh
from tinytuya.core.exceptions import DecodeError
from tinytuya.core.error_helper import ERR_CONNECT, ERR_JSON, ERR_PAYLOAD, ERR_TIMEOUT

LOCAL_KEY = '0123456789abcdef'

mock_byte_encoding = 'utf-8'


def get_results_from_mock(d):
    result_message_payload = d._send_receive.call_args[0][0]
    result_cmd = result_message_payload.cmd
    result_payload = json.loads(result_message_payload.payload.decode(mock_byte_encoding))
    result_payload["t"] = "" # clear "t"

    return result_cmd, result_payload

def build_mock_bulb(bulb):
    d = tinytuya.BulbDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY)
    if bulb == 'A':
        d.status = lambda nowait=False: {"devId":"DEVICE_ID","dps":{"1": False, "2":"none", "3": -1, "4": -1, "5":"00000000000000"}} # tell it which commands to support and which DPs need updating
    elif bulb == 'B':
        d.status = lambda nowait=False: {"devId":"DEVICE_ID","dps":{"20": False, "21":"none", "22": -1, "23": -1, "24":"000000000000"}} # tell it which commands to support and DPs need updating
    elif bulb == 'C':
        d.status = lambda nowait=False: {"devId":"DEVICE_ID","dps":{"1": False, "2": -1}} # tell it which commands to support and which DPs need updating
    else:
        raise ValueError("Unknown bulb type %r" % bulb)

    #d.set_bulb_type(bulb) # tell it which commands to support
    d.detect_bulb(d.status()) # tell it which commands to support

    d.set_version(3.1)
    d._send_receive = MagicMock(return_value={})
    return d

class TestXenonDevice(unittest.TestCase):
    def test_set_timer(self):
        # arrange
        d = tinytuya.OutletDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY)
        d.set_version(3.1)
        mock_response = {"devId":"DEVICE_ID","dps":{"1":False,"2":0}}
        d._send_receive = MagicMock(return_value=mock_response)

        # act
        d.set_timer(6666)

        # gather results
        result_cmd, result_payload = get_results_from_mock(d)

        # expectations
        expected_cmd = tinytuya.CONTROL
        expected_payload = {"uid":"DEVICE_ID_HERE","devId":"DEVICE_ID_HERE","t":"","dps":{"2":6666}}

        # assert
        self.assertEqual(result_cmd, expected_cmd)
        self.assertDictEqual(result_payload, expected_payload)

    def test_set_timer_picks_numeric_max_dp(self):
        # regression: DP keys must be selected numerically, not lexicographically
        # ("9" > "102" as strings, but 102 > 9 as ints)
        d = tinytuya.OutletDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY)
        d.set_version(3.1)
        # status() supplies the DPS the timer selection scans
        d.status = lambda nowait=False: {"devId":"DEVICE_ID","dps":{"1":False,"9":0,"102":0}}
        d._send_receive = MagicMock(return_value={"devId":"DEVICE_ID","dps":{"1":False,"9":0,"102":0}})

        # act
        d.set_timer(6666)

        # gather results
        result_cmd, result_payload = get_results_from_mock(d)

        # assert the timer targeted DP "102", not "9"
        self.assertEqual(result_cmd, tinytuya.CONTROL)
        self.assertDictEqual(result_payload, {"uid":"DEVICE_ID_HERE","devId":"DEVICE_ID_HERE","t":"","dps":{"102":6666}})

    def test_set_timer_guards_none_status_and_empty_dps(self):
        d = tinytuya.OutletDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY)
        d.set_version(3.1)
        d._send_receive = MagicMock()

        d.status = lambda nowait=False: None
        result = d.set_timer(6666)
        self.assertEqual((result['Err'], result['Payload']), (str(ERR_JSON), 'set_timer: empty response'))

        for no_dps in ({"devId": "DEVICE_ID", "dps": {}}, {"devId": "DEVICE_ID"}):
            d.status = lambda nowait=False: no_dps
            result = d.set_timer(6666)
            self.assertEqual((result['Err'], result['Payload']), (str(ERR_JSON), 'set_timer: no data points'))

        err_status = {"Error": "timeout", "Err": "902"}
        d.status = lambda nowait=False: err_status
        self.assertEqual(d.set_timer(6666), err_status)

        d._send_receive.assert_not_called()

    def test_set_status(self):
        # arrange
        d = tinytuya.OutletDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY)
        d.set_version(3.1)
        d._send_receive = MagicMock(return_value={"devId":"DEVICE_ID","dps":{"1":False,"2":0}})

        # act
        d.set_status(True, 1)

        # gather results
        result_cmd, result_payload = get_results_from_mock(d)

        # expectations
        expected_cmd = tinytuya.CONTROL
        expected_payload = {"dps":{"1":True},"uid":"DEVICE_ID_HERE","t":"","devId":"DEVICE_ID_HERE"}

        # assert
        self.assertEqual(result_cmd, expected_cmd)
        self.assertDictEqual(result_payload, expected_payload)

    def test_status(self):
        # arrange
        d = tinytuya.OutletDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY)
        d.set_version(3.1)
        d._send_receive = MagicMock(return_value={"devId":"DEVICE_ID","dps":{"1":False,"2":0}})

        # act
        d.status()

        # gather results
        result_cmd, result_payload = get_results_from_mock(d)

        # expectations
        expected_cmd = tinytuya.DP_QUERY
        expected_payload = {"devId": "DEVICE_ID_HERE", "gwId": "DEVICE_ID_HERE", "uid": "DEVICE_ID_HERE", "t": ""}

        # assert
        self.assertEqual(result_cmd, expected_cmd)
        self.assertDictEqual(result_payload, expected_payload)

    def test_generate_payload_does_not_mutate_template(self):
        # v3.4+/zigbee templates contain a nested "data" dict; a shallow copy let
        # the DPs of one command leak into the cached template and later payloads
        d = tinytuya.OutletDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.4)
        d.generate_payload(tinytuya.CONTROL, {'1': True})
        self.assertEqual(d.payload_dict[tinytuya.CONTROL]['command']['data'], {})
        msg = d.generate_payload(tinytuya.CONTROL)
        self.assertNotIn('dps', json.loads(msg.payload.decode('utf-8'))['data'])

    def test_payload_strips_spaces_by_default(self):
        # historical behavior, kept as the default: every space is removed,
        # including inside string values and a sub-device cid
        gw = tinytuya.Device('GATEWAY_ID', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        child = tinytuya.Device('CHILD_ID', cid='15 87 03 B7', parent=gw)
        self.assertFalse(child.preserve_spaces)
        payload = child.generate_payload(tinytuya.CONTROL, {'5': 'hello world'}).payload
        self.assertNotIn(b' ', payload)
        self.assertEqual(json.loads(payload)['cid'], '158703B7')
        self.assertEqual(json.loads(payload)['dps'], {'5': 'helloworld'})

    def test_preserve_spaces_keeps_keys_and_values(self):
        gw = tinytuya.Device('GATEWAY_ID', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        child = tinytuya.Device('CHILD_ID', cid='15 87 03 B7', parent=gw)
        child.set_preserve_spaces(True)
        payload = child.generate_payload(tinytuya.CONTROL, {'5': 'hello world'}).payload
        self.assertEqual(json.loads(payload)['cid'], '15 87 03 B7')
        self.assertEqual(json.loads(payload)['dps'], {'5': 'hello world'})
        # still no whitespace between JSON tokens
        self.assertNotIn(b', ', payload)
        self.assertNotIn(b': ', payload)

    def test_preserve_spaces_constructor_option(self):
        d = tinytuya.Device('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3, preserve_spaces=True)
        self.assertTrue(d.preserve_spaces)
        d.set_preserve_spaces(False)
        self.assertFalse(d.preserve_spaces)

    def test_preserve_spaces_same_bytes_without_spaces_in_values(self):
        # payloads with no spaces inside keys or values are byte-identical in both modes
        for version in (3.1, 3.3, 3.4, 3.5):
            with self.subTest(version=version), patch.object(_xenon_mod.time, 'time', return_value=1700000000):
                d = tinytuya.Device('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=version)
                for command, data in ((tinytuya.CONTROL, {'1': True, '2': 50, '3': 'white'}),
                                      (tinytuya.DP_QUERY, None), (tinytuya.HEART_BEAT, None)):
                    d.set_preserve_spaces(False)
                    stripped = d.generate_payload(command, data).payload
                    d.set_preserve_spaces(True)
                    self.assertEqual(d.generate_payload(command, data).payload, stripped)

    def test_set_colour_A(self):
        # arrange
        d = build_mock_bulb('A')

        # act
        d.set_colour(255,127,63)

        # gather results
        result_cmd, result_payload = get_results_from_mock(d)

        print(result_cmd, result_payload)

        # expectations
        expected_cmd = tinytuya.CONTROL
        # expected_payload = {"dps":{"2":"colour", "5":"ffffff000000ff"}, "devId":"DEVICE_ID_HERE","uid":"DEVICE_ID_HERE", "t": ""}
        expected_payload = {"dps":{"1": True, "2":"colour", "5":"ff7f3f0014c0ff"}, "devId":"DEVICE_ID_HERE","uid":"DEVICE_ID_HERE", "t": ""}

        # assert
        self.assertEqual(result_cmd, expected_cmd)
        self.assertDictEqual(result_payload, expected_payload)

    def test_set_colour_B(self):
        # arrange
        d = build_mock_bulb('B')

        # act
        d.set_colour(255,127,63)

        # gather results
        result_cmd, result_payload = get_results_from_mock(d)

        print(result_cmd, result_payload)

        # expectations
        expected_cmd = tinytuya.CONTROL
        # expected_payload = {"dps":{"2":"colour", "5":"ffffff000000ff"}, "devId":"DEVICE_ID_HERE","uid":"DEVICE_ID_HERE", "t": ""}
        expected_payload = {"dps":{"20": True, "21":"colour", "24":"001402f003e8"}, "devId":"DEVICE_ID_HERE","uid":"DEVICE_ID_HERE", "t": ""}

        # assert
        self.assertEqual(result_cmd, expected_cmd)
        self.assertDictEqual(result_payload, expected_payload)

    def test_set_white_A(self):
        # arrange
        d = build_mock_bulb('A')

        # act
        d.set_white_percentage(100,100)

        # gather results
        result_cmd, result_payload = get_results_from_mock(d)

        print(result_cmd, result_payload)

        # expectations
        expected_cmd = tinytuya.CONTROL
        # expected_payload = {"dps":{"2":"colour", "5":"ffffff000000ff"}, "devId":"DEVICE_ID_HERE","uid":"DEVICE_ID_HERE", "t": ""}
        expected_payload = {"dps":{'1': True, '2': 'white', '3': 255, '4': 255}, "devId":"DEVICE_ID_HERE","uid":"DEVICE_ID_HERE", "t": ""}

        # assert
        self.assertEqual(result_cmd, expected_cmd)
        self.assertDictEqual(result_payload, expected_payload)

    def test_set_white_B(self):
        # arrange
        d = build_mock_bulb('B')

        # act
        d.set_white_percentage(100,100)

        # gather results
        result_cmd, result_payload = get_results_from_mock(d)

        # expectations
        expected_cmd = tinytuya.CONTROL
        # expected_payload = {"dps":{"2":"white", "3": 255, "4": 255}, "devId": "DEVICE_ID_HERE","uid": "DEVICE_ID_HERE", "t": ""}
        expected_payload = {"dps":{'20': True, "21":"white", "22": 1000, "23": 1000}, "devId": "DEVICE_ID_HERE","uid": "DEVICE_ID_HERE", "t": ""}

        # assert
        self.assertEqual(result_cmd, expected_cmd)
        self.assertDictEqual(result_payload, expected_payload)

    def test_set_brightness_C(self):
        # arrange
        d = build_mock_bulb('C')

        # act
        d.set_brightness_percentage(100)

        # gather results
        result_cmd, result_payload = get_results_from_mock(d)

        # expectations
        expected_cmd = tinytuya.CONTROL
        # expected_payload = {"dps":{"2":"white", "3": 255, "4": 255}, "devId": "DEVICE_ID_HERE","uid": "DEVICE_ID_HERE", "t": ""}
        expected_payload = {"dps":{'1': True, "2": 255}, "devId": "DEVICE_ID_HERE","uid": "DEVICE_ID_HERE", "t": ""}

        # assert
        self.assertEqual(result_cmd, expected_cmd)
        self.assertDictEqual(result_payload, expected_payload)

    def test_set_bulb_type(self):
        d = tinytuya.BulbDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY)
        d.status = lambda nowait=False: {"devId":"DEVICE_ID","dps":{"1": False, "2": 90}} # tell it which commands to support and which DPs need updating
        d.set_bulb_type('C') # tell it which commands to support
        d.set_version(3.1)
        d._send_receive = MagicMock(return_value={})

        # act
        d.turn_on()

        # gather results
        result_cmd, result_payload = get_results_from_mock(d)

        # expectations
        expected_cmd = tinytuya.CONTROL
        expected_payload = {"dps":{'1': True}, "devId": "DEVICE_ID_HERE","uid": "DEVICE_ID_HERE", "t": ""}

        # assert
        self.assertEqual(result_cmd, expected_cmd)
        self.assertDictEqual(result_payload, expected_payload)

    def test_set_bulb_type_value_defaults(self):
        # set_bulb_type() must apply the type's value range and colour format, not the -1/hsv16 placeholders
        for bulb_type, vmin, vmax, fmt in (('A', 25, 255, 'rgb8'), ('B', 10, 1000, 'hsv16'), ('C', 25, 255, 'rgb8')):
            d = tinytuya.BulbDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY)
            d.set_bulb_type(bulb_type)
            self.assertEqual((d.dpset['value_min'], d.dpset['value_max'], d.dpset['value_hexformat']), (vmin, vmax, fmt))
        d.set_version(3.1)
        d._send_receive = MagicMock(return_value={})
        d.set_white(vmax, 0)
        _, result_payload = get_results_from_mock(d)
        self.assertEqual(result_payload['dps']['2'], vmax)

    def test_set_bulb_capabilities_keeps_value_overrides(self):
        # a later partial set_bulb_capabilities() must not reset value_* overrides given to set_bulb_type()
        d = tinytuya.BulbDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY)
        d.set_bulb_type('B', {'value_max': 255, 'value_hexformat': 'rgb8'})
        d.set_bulb_capabilities({'colourtemp': None})
        self.assertEqual((d.dpset['value_min'], d.dpset['value_max'], d.dpset['value_hexformat']), (10, 255, 'rgb8'))
        self.assertIsNone(d.dpset['colourtemp'])

    def test_not_a_bulb(self):
        d = tinytuya.BulbDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY)
        d.status = lambda nowait=False: {"devId":"DEVICE_ID","dps":{"1": False}} # tell it which commands to support and which DPs need updating
        #d.set_bulb_type('C') # tell it which commands to support
        d.set_version(3.1)
        d._send_receive = MagicMock(return_value={})

        # act
        d.turn_on()

        # gather results
        result_cmd, result_payload = get_results_from_mock(d)

        # expectations
        expected_cmd = tinytuya.CONTROL
        expected_payload = {"dps":{'1': True}, "devId": "DEVICE_ID_HERE","uid": "DEVICE_ID_HERE", "t": ""}

        # assert
        self.assertEqual(result_cmd, expected_cmd)
        self.assertDictEqual(result_payload, expected_payload)

    def test_set_scene_A(self):
        # Type A bulbs have no scene data DP: the scene number is part of the mode DP
        d = build_mock_bulb('A')
        d.set_bulb_type('A')

        d.set_scene(3)

        result_cmd, result_payload = get_results_from_mock(d)
        self.assertEqual(result_cmd, tinytuya.CONTROL)
        self.assertDictEqual(result_payload['dps'], {'2': 'scene_3'})

    def test_percentage_raises_when_unconfigured(self):
        # Regression test: calling *_percentage() before bulb detection,
        # with nowait=True and no cached status, should raise RuntimeError
        # instead of silently computing with value_max=-1.
        d = tinytuya.BulbDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY)
        d.set_version(3.3)
        # No detect_bulb() called, no cached status available
        d.cached_status = MagicMock(return_value=None)

        with self.assertRaises(RuntimeError):
            d.set_brightness_percentage(50, nowait=True)
        with self.assertRaises(RuntimeError):
            d.set_white_percentage(50, 50, nowait=True)
        with self.assertRaises(RuntimeError):
            d.set_colourtemp_percentage(50, nowait=True)

    def test_white_percentage_returns_brightness_and_colourtemp_percentages(self):
        d = build_mock_bulb('B')
        state = {'is_on': True, 'mode': 'white', 'brightness': 500, 'colourtemp': 250}
        self.assertEqual(d.white_percentage(state=state), (50.0, 25.0))

        d.status = MagicMock(return_value={'dps': {'20': True, '21': 'white', '22': 500, '23': 250}})
        self.assertEqual(d.white_percentage(), (50.0, 25.0))
        d.status.assert_called_once_with()

    def test_white_percentage_is_none_for_values_the_bulb_does_not_report(self):
        d = build_mock_bulb('B')
        d.status = MagicMock(return_value={'dps': {'20': True, '21': 'white', '22': 500}})
        self.assertEqual(d.white_percentage(), (50.0, None))
        self.assertIsNone(d.get_colourtemp_percentage())

        d.status = MagicMock(return_value={'dps': {'20': True, '21': 'colour'}})
        self.assertEqual(d.white_percentage(), (None, None))

    def test_colour_returns_none_when_colour_dp_is_none(self):
        d = build_mock_bulb('B')
        d.status = MagicMock(return_value={'dps': {'20': True, '21': 'white'}})
        self.assertIsNone(d.colour_hsv())
        self.assertIsNone(d.colour_rgb())
        self.assertIsNone(d.colour_hsv(state={'colour': None}))

    def test_set_brightness_when_colour_dp_is_none(self):
        d = build_mock_bulb('B')
        d.status = MagicMock(return_value={'dps': {'20': True, '21': 'colour'}})
        d.set_hsv = MagicMock()
        result = d.set_brightness(500)
        self.assertEqual(result['Err'], str(tinytuya.ERR_STATE))
        d.set_hsv.assert_not_called()


class TestDecodePayloadNonDict(unittest.TestCase):
    def _make_v34_device(self):
        d = tinytuya.OutletDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY)
        d.set_version(3.4)
        return d

    def _encrypt_v34(self, raw_bytes):
        return mh.AESCipher(LOCAL_KEY.encode('latin1')).encrypt(raw_bytes, use_base64=False)

    def test_decode_payload_non_dict_json(self):
        d = self._make_v34_device()
        for raw in (b'null', b'123', b'true', b'["data"]'):
            with self.subTest(raw=raw):
                result = d._decode_payload(self._encrypt_v34(raw))
                self.assertIsInstance(result, dict)
                self.assertEqual(result['Err'], str(ERR_JSON))
                self.assertEqual(result['invalid_json'], raw.decode())

    def test_decode_payload_non_dict_data_field(self):
        d = self._make_v34_device()
        cases = [
            (b'{"data": null}', {'data': None}),
            (b'{"data": 123}', {'data': 123}),
            (b'{"data": ["dps"]}', {'data': ['dps']}),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                result = d._decode_payload(self._encrypt_v34(raw))
                self.assertEqual(result, expected)
                self.assertNotIn('dps', result)

    def test_decode_payload_v34_promotes_dps(self):
        d = self._make_v34_device()
        result = d._decode_payload(self._encrypt_v34(b'{"data": {"dps": {"1": true}}}'))
        self.assertEqual(result['dps'], {'1': True})
        self.assertEqual(result['data'], {'dps': {'1': True}})

    def test_process_message_with_children_non_dict(self):
        gw = self._make_v34_device()
        child = tinytuya.OutletDevice('CHILD_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, cid='child1', parent=gw)
        self.assertIn('CHILD_ID_HERE', gw.children)
        self.assertIs(gw.children['CHILD_ID_HERE'], child)

        for raw in (b'null', b'123', b'["data"]'):
            with self.subTest(raw=raw):
                msg = mh.TuyaMessage(1, 0x08, 0, self._encrypt_v34(raw), 0, True, mh.H.PREFIX_55AA_VALUE, False)
                result = gw._process_message(msg)
                self.assertIsInstance(result, dict)
                self.assertEqual(result['Err'], str(ERR_JSON))
                self.assertEqual(result['invalid_json'], raw.decode())

        msg = mh.TuyaMessage(1, 0x08, 0, self._encrypt_v34(b'{"data": null}'), 0, True, mh.H.PREFIX_55AA_VALUE, False)
        self.assertEqual(gw._process_message(msg), {'data': None})


def build_mock_rf():
    d = RFRemoteControlDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, control_type=1)
    d.set_version(3.3)
    d.set_value = MagicMock()
    return d


class TestRFRemoteControlDevice(unittest.TestCase):
    def test_rf_send_key_list_sends_every_key(self):
        d = build_mock_rf()
        keys = ['aa01', {'code': 'bb02', 'delay': 0, 'intervals': 0, 'times': 3}]

        d.rf_send_key(keys, [0] * 12, [0] * 12, [0] * 8, [0] * 24, [0] * 29, [0] * 11)

        command = json.loads(d.set_value.call_args[0][1])
        self.assertEqual(command['key1']['code'], 'aa01')
        self.assertEqual(command['key2']['code'], 'bb02')

    def test_rf_decode_button_returns_dict(self):
        # Bug 1: rf_decode_button was missing the () call on base64.b64decode,
        # causing it to always return None instead of the decoded JSON dict.
        sample = {"study_feq": "433", "ver": "2"}
        encoded = base64.b64encode(json.dumps(sample).encode()).decode()

        result = RFRemoteControlDevice.rf_decode_button(encoded)

        self.assertIsNotNone(result, "rf_decode_button returned None — function was not called")
        self.assertDictEqual(result, sample)

    def test_rf_send_button_payload_structure(self):
        # Bug 2: send_command('rfstudy_send', ...) was building the wrong payload:
        #   - used 'study_feq' (string) instead of 'feq' (int)
        #   - omitted 'mode' and 'rate' fields
        #   - omitted 'ver' inside each key dict
        # Bug 3: rf_send_button was forwarding study_feq from the decoded button into
        #   feq, but feq must always be 0 so the device uses the frequency embedded in
        #   the code. Passing the actual frequency value selects a different chip path.
        d = build_mock_rf()

        # Use a button that has study_feq set to a non-zero value to confirm it is
        # NOT forwarded into the payload's feq field.
        button_data = {"study_feq": "433", "ver": "2"}
        base64_code = base64.b64encode(json.dumps(button_data).encode()).decode()

        d.rf_send_button(base64_code)

        call_args = d.set_value.call_args
        dp = call_args[0][0]
        payload = json.loads(call_args[0][1])

        self.assertEqual(dp, RFRemoteControlDevice.DP_SEND_IR)
        self.assertEqual(payload['control'], 'rfstudy_send')

        self.assertIn('feq', payload, "payload missing 'feq' (was 'study_feq')")
        self.assertNotIn('study_feq', payload, "payload must not contain 'study_feq' for rfstudy_send")
        self.assertIsInstance(payload['feq'], int, "'feq' must be int, not string")
        self.assertEqual(payload['feq'], 0, "feq must be 0 so the device uses the frequency embedded in the code")
        self.assertIn('mode', payload, "payload missing 'mode'")
        self.assertIn('rate', payload, "payload missing 'rate'")

        self.assertIn('key1', payload)
        self.assertIn('ver', payload['key1'], "key1 missing 'ver'")

    def test_rf_send_command_default_data_does_not_leak_between_calls(self):
        d = build_mock_rf()

        d.send_command('rf_study')
        d.send_command('send_cmd')

        payload = json.loads(d.set_value.call_args[0][1])
        self.assertNotIn('rf_type', payload)
        self.assertNotIn('freq', payload)
        self.assertNotIn('ver', payload)
        self.assertEqual(payload, {'control': 'send_cmd'})

    def test_rf_send_command_does_not_mutate_caller_dict(self):
        d = build_mock_rf()
        caller_dict = {'freq': '433'}

        d.send_command('rf_study', caller_dict)

        self.assertEqual(caller_dict, {'freq': '433'})

    def test_ir_rf_sends_same_bytes_with_preserve_spaces(self):
        # IR/RF sends put a nested JSON string in a DP value; it must be compact on
        # its own, not only because the default space-strip happened to compact it
        button = base64.b64encode(json.dumps({"study_feq": "433", "ver": "2"}).encode()).decode()
        sends = (
            ('ir send', IRRemoteControlDevice, lambda d: d.send_button(IRRemoteControlDevice.pulses_to_base64([9000, 4500, 560, 560]))),
            ('ir study', IRRemoteControlDevice, lambda d: d.study_start()),
            ('rf send', RFRemoteControlDevice, lambda d: d.rf_send_button(button)),
            ('rf send_cmd', RFRemoteControlDevice, lambda d: d.send_command('send_cmd', {'rf_type': 'sub_2g'})),
        )
        for name, cls, send in sends:
            with self.subTest(name), patch.object(_xenon_mod.time, 'time', return_value=1700000000):
                payloads = []
                for preserve in (False, True):
                    d = cls('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3, control_type=1,
                            preserve_spaces=preserve)
                    d._send_receive = MagicMock()
                    send(d)
                    payloads.append(d._send_receive.call_args[0][0].payload)
                self.assertEqual(payloads[0], payloads[1])
                self.assertNotIn(b' ', payloads[1])

    def test_ir_receive_button_sets_remaining_socket_timeout(self):
        d = IRRemoteControlDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3, control_type=1)
        d.set_socketTimeout(7)
        d.study_start = MagicMock()
        d.study_end = MagicMock()

        now = [1000.0]

        def fake_send_receive(_):
            now[0] += 9.7 if now[0] == 1000.0 else 0.4
            return None

        import importlib
        ir_mod = importlib.import_module('tinytuya.Contrib.IRRemoteControlDevice')
        d._send_receive = MagicMock(side_effect=fake_send_receive)
        with patch.object(ir_mod.time, 'time', side_effect=lambda: now[0]), \
             patch.object(d, 'set_socketTimeout', wraps=d.set_socketTimeout) as mock_set_timeout:
            result = d.receive_button(timeout=10)

        self.assertIsNone(result)
        self.assertEqual([c[0][0] for c in mock_set_timeout.call_args_list], [7, 1, 7])
        self.assertEqual(d.connection_timeout, 7)

    def test_rf_receive_button_sets_remaining_socket_timeout(self):
        d = build_mock_rf()
        d.set_socketTimeout(7)
        d.rf_study_start = MagicMock()
        d.rf_study_end = MagicMock()
        d.set_socketPersistent = MagicMock()

        now = [1000.0]

        def fake_send_receive(_):
            now[0] += 9.7 if now[0] == 1000.0 else 0.4
            return None

        import importlib
        rf_mod = importlib.import_module('tinytuya.Contrib.RFRemoteControlDevice')
        d._send_receive = MagicMock(side_effect=fake_send_receive)
        with patch.object(rf_mod.time, 'time', side_effect=lambda: now[0]), \
             patch.object(d, 'set_socketTimeout', wraps=d.set_socketTimeout) as mock_set_timeout:
            result = d.rf_receive_button(timeout=10)

        self.assertIsNone(result)
        self.assertEqual([c[0][0] for c in mock_set_timeout.call_args_list], [7, 1, 7])
        self.assertEqual(d.connection_timeout, 7)

    def test_ir_receive_button_handles_none_socket_timeout(self):
        d = IRRemoteControlDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3, control_type=1)
        d.set_socketTimeout(None)
        d.study_start = MagicMock()
        d.study_end = MagicMock()

        now = [1000.0]

        def fake_send_receive(_):
            now[0] += 9.7 if now[0] == 1000.0 else 0.4
            return None

        import importlib
        ir_mod = importlib.import_module('tinytuya.Contrib.IRRemoteControlDevice')
        d._send_receive = MagicMock(side_effect=fake_send_receive)
        with patch.object(ir_mod.time, 'time', side_effect=lambda: now[0]), \
             patch.object(d, 'set_socketTimeout', wraps=d.set_socketTimeout) as mock_set_timeout:
            result = d.receive_button(timeout=10)

        self.assertIsNone(result)
        self.assertEqual([c[0][0] for c in mock_set_timeout.call_args_list], [10, 1, None])
        self.assertIsNone(d.connection_timeout)

    def test_rf_receive_button_handles_none_socket_timeout(self):
        d = build_mock_rf()
        d.set_socketTimeout(None)
        d.rf_study_start = MagicMock()
        d.rf_study_end = MagicMock()
        d.set_socketPersistent = MagicMock()

        now = [1000.0]

        def fake_send_receive(_):
            now[0] += 9.7 if now[0] == 1000.0 else 0.4
            return None

        import importlib
        rf_mod = importlib.import_module('tinytuya.Contrib.RFRemoteControlDevice')
        d._send_receive = MagicMock(side_effect=fake_send_receive)
        with patch.object(rf_mod.time, 'time', side_effect=lambda: now[0]), \
             patch.object(d, 'set_socketTimeout', wraps=d.set_socketTimeout) as mock_set_timeout:
            result = d.rf_receive_button(timeout=10)

        self.assertIsNone(result)
        self.assertEqual([c[0][0] for c in mock_set_timeout.call_args_list], [10, 1, None])
        self.assertIsNone(d.connection_timeout)


class TestThermostatSensorList(unittest.TestCase):
    def test_empty_sensor_list_does_not_break_the_response(self):
        d = ThermostatDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY)

        result = d._process_response({'dps': {'2': 'cool', '122': ''}})

        self.assertEqual(result['changed_sensors'], [])
        self.assertEqual(d.mode, 'cool')


class TestThermostatSchedule(unittest.TestCase):
    def test_set_period_by_name_on_unused_period(self):
        schedule = ThermostatDevice.ThermostatSchedule(None, '118')

        schedule.setPeriod('monday', 'away', time='8:30', heatto=18.0)

        period = schedule['monday']['away']
        self.assertEqual(period.participation, 1)
        self.assertEqual(period.time, '8:30')
        self.assertEqual(period.heatto, 18.0)

    def test_period_item_assignment_by_name(self):
        schedule = ThermostatDevice.ThermostatSchedule(None, '118')

        schedule['monday']['wake']['heatto'] = 18.0

        self.assertEqual(schedule['monday']['wake'].heatto, 18.0)


class TestThermostatDevice(unittest.TestCase):
    def _make_device(self):
        return ThermostatDevice('0123456789abcdef', '192.0.2.10', 'abcdefghijklmnop')

    def test_set_value_unknown_key_returns_false(self):
        dev = self._make_device()
        dev.set_value = MagicMock()

        self.assertIs(dev.setValue('nonexistent_key', 1), False)
        dev.set_value.assert_not_called()
        self.assertEqual(dev.delayed_updates, {})

        dev.delayUpdates()
        self.assertIs(dev.setValue('nonexistent_key', 1), False)
        self.assertEqual(dev.delayed_updates, {})

    def test_set_value_valid_key(self):
        dev = self._make_device()
        dev.set_value = MagicMock(return_value=b'ok')

        res = dev.setValue('mode', 'cool')
        self.assertEqual(res, b'ok')
        dev.set_value.assert_called_once_with('2', 'cool', nowait=True)

    def test_set_values_unknown_keys_returns_false(self):
        dev = self._make_device()
        dev.generate_payload = MagicMock()
        dev.send = MagicMock()

        self.assertIs(dev.setValues({'nonexistent_key': 1}), False)
        dev.generate_payload.assert_not_called()
        dev.send.assert_not_called()

        dev.delayUpdates()
        self.assertIs(dev.setValues({'nonexistent_key': 1}), False)
        self.assertEqual(dev.delayed_updates, {})

    def test_set_values_partial_invalid_returns_false(self):
        dev = self._make_device()
        dev.generate_payload = MagicMock(return_value=b'payload')
        dev.send = MagicMock(return_value=b'ack')

        self.assertIs(dev.setValues({'mode': 'heat', 'nonexistent_key': 1}), False)
        dev.generate_payload.assert_not_called()
        dev.send.assert_not_called()
        self.assertEqual(dev.delayed_updates, {})

        dev.delayUpdates()
        dev.setValue('mode', 'cool')
        self.assertIs(dev.setValues({'mode': 'heat', 'nonexistent_key': 1}), False)
        self.assertEqual(dev.delayed_updates, {'2': 'cool'})
        dev.generate_payload.assert_not_called()
        dev.send.assert_not_called()

    def test_set_values_before_status_returns_false(self):
        dev = self._make_device()
        dev.generate_payload = MagicMock(return_value=b'payload')
        dev.send = MagicMock(return_value=b'ack')

        self.assertIs(dev.setValues({'mode': 'heat', 'heating_setpoint_c': 20}), False)
        dev.generate_payload.assert_not_called()
        dev.send.assert_not_called()
        self.assertEqual(dev.delayed_updates, {})

        dev.delayUpdates()
        self.assertIs(dev.setValues({'mode': 'heat', 'heating_setpoint_c': 20}), False)
        dev.generate_payload.assert_not_called()
        dev.send.assert_not_called()
        self.assertEqual(dev.delayed_updates, {})

    def test_set_values_empty_returns_false_and_valid_sends(self):
        dev = self._make_device()
        dev.generate_payload = MagicMock(return_value=b'payload')
        dev.send = MagicMock(return_value=b'ack')

        self.assertIs(dev.setValues({}), False)
        dev.generate_payload.assert_not_called()
        dev.send.assert_not_called()

        res = dev.setValues({'mode': 'heat'})
        self.assertEqual(res, b'ack')
        dev.generate_payload.assert_called_once_with(tinytuya.CONTROL, {'2': 'heat'})
        dev.send.assert_called_once_with(b'payload')
        self.assertEqual(dev.delayed_updates, {})


class TestIRHeadKey(unittest.TestCase):
    """pulses_to_head_key() must give a pair that head_key_to_pulses() turns back
    into the same pulses."""

    def test_captured_type_2_code(self):
        # an air conditioner code from a device log (#786); '@', '#' and '$' are the
        # mark, zero and one times, so '%' is the first symbol for any other time
        head, key = '020ed800000000000500150016003c00a700c0', '02%%0030B24D7B84E01F@^'
        pulses = IRRemoteControlDevice.head_key_to_pulses(head, key)
        new_head, new_key = IRRemoteControlDevice.pulses_to_head_key(pulses, fudge=0)
        self.assertEqual(new_head.lower(), head)
        self.assertEqual(new_key[2:], key[2:])  # without the send count
        self.assertEqual(IRRemoteControlDevice.head_key_to_pulses(new_head, new_key), pulses)

    def test_round_trip(self):
        # (name, head type, mark, zero space, one space, start, end)
        protocols = (
            ('NEC', '01', 560, 560, 1690, [9000, 4500], [560, 40000]),
            ('Sharp', '02', 320, 680, 1680, [], [320, 43000]),
            ('JVC', '02', 440, 640, 1680, [8400, 4200], [440, 22000]),
            ('only zeros', '02', 320, 680, 680, [3400, 1700], []),
        )
        for name, head_type, mark, zero, one, start, end in protocols:
            with self.subTest(name):
                pulses = list(start)
                for bit in '100000101110110':
                    pulses += [mark, one if bit == '1' else zero]
                pulses += end
                head, key = IRRemoteControlDevice.pulses_to_head_key(pulses)
                self.assertEqual(head[:2], head_type)
                result = IRRemoteControlDevice.head_key_to_pulses(head, key)
                self.assertEqual(len(result), len(pulses))
                for expected, actual in zip(pulses, result):
                    # times are stored in units of 26.3 us (38 kHz)
                    self.assertAlmostEqual(expected, actual, delta=14)


class TestIRLongGaps(unittest.TestCase):
    """Base64 and hex codes store each time in 16 bits, so the longest one is 65535 us."""

    # two frames of an air conditioner code (#829) shortened to 2 bits each; 0FA2 is
    # the gap after the last frame, about 105 ms
    PRONTO = '0000 006D 0008 0000 00B2 00A8 0015 003F 0015 0015 0015 00C7 00B2 00A8 0015 003F 0015 0015 0015 0FA2'

    def test_long_gap_is_cut_to_the_longest_time(self):
        pulses = IRRemoteControlDevice.pronto_to_pulses(self.PRONTO)
        self.assertGreater(pulses[-1], 0xFFFF)
        expected = pulses[:-1] + [0xFFFF]
        original = list(pulses)
        code = IRRemoteControlDevice.pulses_to_base64(pulses)
        self.assertEqual(IRRemoteControlDevice.base64_to_pulses(code), expected)
        code = IRRemoteControlDevice.pulses_to_hex(pulses)
        self.assertEqual(IRRemoteControlDevice.hex_to_pulses(code), expected)
        self.assertEqual(pulses, original)  # the caller's list is left alone

    def test_times_that_fit_are_unchanged(self):
        pulses = [9000, 4500, 0, 255, 256, 0xFFFF]
        code = IRRemoteControlDevice.pulses_to_base64(pulses)
        self.assertEqual(IRRemoteControlDevice.base64_to_pulses(code), pulses)
        code = IRRemoteControlDevice.pulses_to_hex(pulses)
        self.assertEqual(IRRemoteControlDevice.hex_to_pulses(code), pulses)


class TestGatewayWrongCidQueue(unittest.TestCase):
    """Updates queued for a different child are stored as (child, result) tuples;
    receive() must hand back only the result dict."""

    def _build(self):
        gw = tinytuya.Device('GATEWAY_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3, persist=True)
        child1 = tinytuya.Device('CHILD1_ID_HERE', cid='cid1', parent=gw)
        child2 = tinytuya.Device('CHILD2_ID_HERE', cid='cid2', parent=gw)
        gw._get_socket = MagicMock(return_value=True)
        return gw, child1, child2

    def test_parent_receive_returns_dict(self):
        gw, child1, _ = self._build()
        result = {'dps': {'1': True}, 'device': child1}
        gw.received_wrong_cid_queue.append((child1, result))
        self.assertIs(gw.receive(), result)
        self.assertEqual(gw.received_wrong_cid_queue, [])

    def test_child_receive_returns_its_own_queued_dict(self):
        gw, child1, child2 = self._build()
        r1 = {'dps': {'1': True}, 'device': child1}
        r2 = {'dps': {'1': False}, 'device': child2}
        gw.received_wrong_cid_queue.extend([(child1, r1), (child2, r2)])
        self.assertIs(child2.receive(), r2)
        self.assertEqual(gw.received_wrong_cid_queue, [(child1, r1)])


class _FakeResponse:
    def __init__(self, body):
        self.text = json.dumps(body)
        self.content = self.text.encode()
        self.status_code = 200


class TestCloudTokenRetry(unittest.TestCase):
    """After a token refresh, _tuyaplatform() retries the request; the retry
    must sign the same un-encoded query string as the first attempt."""

    def test_retry_signs_unencoded_dict_query(self):
        import sys, hashlib, hmac
        from unittest.mock import patch
        cloudmod = sys.modules['tinytuya.Cloud']
        key, secret = 'abcdefghijklmnop123456', '0123456789abcdef0123456789abcdef'
        c = tinytuya.Cloud(apiRegion='us', apiKey=key, apiSecret=secret, initial_token='expired_token')
        responses = [
            _FakeResponse({'success': False, 'msg': 'token invalid'}),
            _FakeResponse({'success': True, 'result': {'access_token': 'new_token'}}),
            _FakeResponse({'success': True, 'result': {'logs': []}}),
        ]
        with patch.object(cloudmod.requests, 'get', side_effect=responses) as mock_get, \
             patch.object(cloudmod.time, 'time', return_value=1700000000.0):
            result = c.cloudrequest('/v1.0/devices/0123456789abcdef/logs', query={'type': '1,7', 'size': 100})

        self.assertEqual(result, {'success': True, 'result': {'logs': []}})
        self.assertEqual(c.token, 'new_token')
        # Tuya signs the sorted query *before* URL-encoding (the comma stays a comma)
        string_to_sign = (key + 'new_token' + '1700000000000' + 'GET\n' +
                          hashlib.sha256(b'').hexdigest() + '\n\n' +
                          '/v1.0/devices/0123456789abcdef/logs?size=100&type=1,7')
        expected = hmac.new(secret.encode(), string_to_sign.encode(), hashlib.sha256).hexdigest().upper()
        retry_headers = mock_get.call_args_list[2][1]['headers']
        self.assertEqual(retry_headers['access_token'], 'new_token')
        self.assertEqual(retry_headers['sign'], expected)


class TestCloudDeviceLog(unittest.TestCase):
    def _cloud(self, pages):
        c = tinytuya.Cloud(apiRegion='us', apiKey='abcdefghijklmnop123456', apiSecret='0123456789abcdef0123456789abcdef', initial_token='token')
        calls = []

        def fake_request(url, action=None, post=None, query=None):
            calls.append(dict(query))
            n = len(calls)
            return {'success': True, 'result': {
                'logs': [{'event_id': 7, 'value': '%d-%d' % (n, i)} for i in range(100)],
                'has_next': n < pages, 'next_row_key': 'row%d' % n}}

        c.cloudrequest = fake_request
        return c, calls

    def test_size_over_100_fetches_multiple_pages(self):
        # the server caps a page at 100 rows; size=250 must keep paging until 250 are collected
        c, calls = self._cloud(pages=10)
        result = c.getdevicelog('0123456789abcdef', size=250)
        self.assertEqual(len(calls), 3)
        self.assertEqual(len(result['result']['logs']), 300)
        self.assertEqual(calls[0]['size'], 100)

    def test_size_under_100_single_page(self):
        c, calls = self._cloud(pages=10)
        c.getdevicelog('0123456789abcdef', size=50)
        self.assertEqual(len(calls), 1)


class TestSoriaInverterZeroReadings(unittest.TestCase):
    def test_full_report_keeps_zero_values(self):
        d = SoriaInverterDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY)
        # (tag, value) records: DC power, DC volts and amps, grid amps, temperature, grid volts
        records = [(0x31, 0), (0x32, 0), (0x33, 0), (0x1a, 0), (0x57, 0), (0x07, 2301)]
        frame = b''.join(bytes([1, 1, 0x10, tag, v >> 8, v & 0xff]) for tag, v in records)
        d.receive = MagicMock(return_value={'dps': {'21': base64.b64encode(frame).decode()}})

        d.receive_and_update()
        report = d.get_full_report()

        self.assertEqual(report['V1_volts'], 0.0)
        self.assertEqual(report['A1_amperes'], 0.0)
        self.assertEqual(report['A2_amperes'], 0.0)
        self.assertEqual(report['temp1_C'], 0.0)
        self.assertEqual(report['V2_volts'], 230.1)
        self.assertIsNone(report['Hz'])


class TestCloudMappingUnits(unittest.TestCase):
    def test_only_temperature_units_are_rewritten(self):
        units = ['cm', 'sec', 'pcs', 'c', 'f', '°c', '℃', '℉', '秒']
        src = [{'code': 'code%d' % i, 'dp_id': i, 'type': 'Integer', 'values': json.dumps({'unit': unit})}
               for i, unit in enumerate(units)]
        mapping = {}

        tinytuya.Cloud._build_mapping(src, mapping)

        self.assertEqual([mapping[str(i)]['values']['unit'] for i in range(len(units))],
                         ['cm', 'sec', 'pcs', '°C', '°F', '°C', '°C', '°F', 's'])


class TestPresenceDetectorDevice(unittest.TestCase):
    def _make_device(self):
        return PresenceDetectorDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)

    def test_status_returns_unusable_initial_response_without_sleep(self):
        d = self._make_device()
        for bad in (None, 'invalid', {'Error': 'Timeout', 'Err': '901'}, {}, {'dps': None}):
            with self.subTest(bad=bad):
                with patch('tinytuya.Contrib.PresenceDetectorDevice.Device.status', return_value=bad) as mock_status, \
                        patch('tinytuya.Contrib.PresenceDetectorDevice.time.sleep') as mock_sleep:
                    self.assertEqual(d.status(), bad)
                mock_status.assert_called_once_with()
                mock_sleep.assert_not_called()

    def test_status_returns_unusable_retry_response_without_sleep(self):
        d = self._make_device()
        partial = {'dps': {'2': 5}}
        for bad in (None, 'invalid', {'Error': 'Timeout', 'Err': '901'}, {}, {'dps': None}):
            with self.subTest(bad=bad):
                with patch('tinytuya.Contrib.PresenceDetectorDevice.Device.status', side_effect=[partial, bad]) as mock_status, \
                        patch('tinytuya.Contrib.PresenceDetectorDevice.time.sleep') as mock_sleep:
                    self.assertEqual(d.status(), bad)
                self.assertEqual(mock_status.call_count, 2)
                mock_sleep.assert_not_called()

    def test_status_skips_sleep_when_presence_found_on_retry(self):
        d = self._make_device()
        partial = {'dps': {'2': 5}}
        complete = {'dps': {'1': 'presence', '2': 5}}
        with patch('tinytuya.Contrib.PresenceDetectorDevice.Device.status', side_effect=[partial, complete]) as mock_status, \
                patch('tinytuya.Contrib.PresenceDetectorDevice.time.sleep') as mock_sleep:
            self.assertEqual(d.status(), complete)
        self.assertEqual(mock_status.call_count, 2)
        mock_sleep.assert_not_called()

    def test_status_skips_final_sleep_when_retries_exhausted(self):
        d = self._make_device()
        partial = {'dps': {'2': 5}}
        with patch('tinytuya.Contrib.PresenceDetectorDevice.Device.status', return_value=partial) as mock_status, \
                patch('tinytuya.Contrib.PresenceDetectorDevice.time.sleep') as mock_sleep:
            self.assertEqual(d.status(), partial)
        self.assertEqual(mock_status.call_count, 6)
        self.assertEqual(mock_sleep.call_count, 4)
        mock_sleep.assert_called_with(5)

    def test_getters_and_status_json_handle_partial_and_invalid_status(self):
        d = self._make_device()
        getters = (
            d.get_presence_state,
            d.get_sensitivity,
            d.get_near_detection,
            d.get_far_detection,
            d.get_checking_result,
            d.get_target_distance,
        )
        for bad in (None, {'Error': 'Timeout', 'Err': '901'}, {}):
            with self.subTest(bad=bad):
                d.status = MagicMock(return_value=bad)
                self.assertEqual(d.status_json(), bad)
                for getter in getters:
                    self.assertEqual(getter(), bad)

        d.status = MagicMock(return_value={'dps': {'1': 'presence'}})
        parsed = json.loads(d.status_json())
        self.assertEqual(parsed['Presence'], 'presence')
        self.assertIsNone(parsed['Sensitivity'])
        self.assertEqual(d.get_presence_state(), 'presence')
        for getter in getters[1:]:
            self.assertIsNone(getter())


class TestWiFiDualMeterStatusData(unittest.TestCase):
    def test_getters_read_the_given_status_data(self):
        d = WiFiDualMeterDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        d.status = MagicMock(return_value={'dps': {'101': 0, '112': 0}})
        status_data = {'dps': {'101': 1234, '112': 2301}}

        self.assertEqual(d.get_power_a(status_data)['power_a_raw'], 123.4)
        self.assertEqual(d.get_voltage(status_data)['ac_voltage_raw'], 230.1)
        d.status.assert_not_called()

    def test_print_all_prints_every_value_from_one_status(self):
        d = WiFiDualMeterDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        d.status = MagicMock(return_value={'dps': {dp: 1 for dp in d.dps_data}})

        with patch('builtins.print') as out:
            d.print_all()

        d.status.assert_called_once_with()
        printed = {next(iter(c.args[0])) for c in out.call_args_list}
        self.assertEqual(printed, {v['name'] + '_raw' for v in d.dps_data.values()})

    def test_print_all_skips_values_the_meter_does_not_report(self):
        d = WiFiDualMeterDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        with patch('builtins.print') as out:
            d.print_all({'dps': {'101': 1234}})
        out.assert_called_once_with({'power_a_raw': 123.4, 'power_a_fmt': '123.4 W'})

    def test_get_value_frequency_calibration(self):
        d = WiFiDualMeterDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        d.status = MagicMock()
        status_data = {'dps': {'122': 1025}}
        expected = {'frequency_calibration_raw': 1.025, 'frequency_calibration_fmt': '1.025 '}
        self.assertEqual(d.get_value('122', status_data=status_data), expected)
        self.assertEqual(d.get_frequency_calibration(status_data=status_data), expected)
        d.status.assert_not_called()

    def test_all_dps_constants_present_in_dps_data(self):
        d = WiFiDualMeterDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        dps_constants = [getattr(WiFiDualMeterDevice, name)
                         for name in dir(WiFiDualMeterDevice) if name.startswith('DPS_')]
        self.assertTrue(dps_constants)
        status_data = {'dps': {dp: 1000 for dp in dps_constants}}
        for dp in dps_constants:
            self.assertIn(dp, d.dps_data)
            res = d.get_value(dp, status_data=status_data)
            self.assertIn(d.dps_data[dp]['name'] + '_raw', res)


class TestAtorchTemperatureControllerStatusData(unittest.TestCase):
    SAMPLE_DPS = {
        'dps': {
            '101': 'socket',
            '102': 235,
            '103': True,
            '108': 150,
            '109': 3450,
            '110': 23010,
            '111': 42,
            '118': 'C',
        }
    }

    def _device(self, status_return=None):
        d = AtorchTemperatureControllerDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        d.status = MagicMock(return_value=status_return if status_return is not None else self.SAMPLE_DPS)
        return d

    def test_get_temp_with_status_data_does_not_call_status(self):
        d = self._device()
        res = d.get_temp(self.SAMPLE_DPS)
        self.assertEqual(res, {'cur_temp_raw': 23.5, 'cur_temp_fmt': '23.5 C'})
        d.status.assert_not_called()

    def test_get_temp_without_status_data_calls_status_once(self):
        d = self._device()
        res = d.get_temp()
        self.assertEqual(res, {'cur_temp_raw': 23.5, 'cur_temp_fmt': '23.5 C'})
        d.status.assert_called_once_with()

    def test_get_state_with_status_data_does_not_call_status(self):
        d = self._device()
        res = d.get_state(self.SAMPLE_DPS)
        self.assertEqual(res, {'mode': 'socket', 'status': 'on'})
        d.status.assert_not_called()

    def test_get_state_without_status_data_calls_status_once(self):
        d = self._device()
        res = d.get_state()
        self.assertEqual(res, {'mode': 'socket', 'status': 'on'})
        d.status.assert_called_once_with()

    def test_get_energy_consumption_with_status_data_does_not_call_status(self):
        d = self._device()
        res = d.get_energy_consumption(self.SAMPLE_DPS)
        self.assertEqual(res, {
            'current_raw': 150, 'current_fmt': '150 mA',
            'power_raw': 34.5, 'power_fmt': '34.5 W',
            'voltage_raw': 230.1, 'voltage_fmt': '230.1 V',
        })
        d.status.assert_not_called()

    def test_get_energy_consumption_without_status_data_calls_status_once(self):
        d = self._device()
        res = d.get_energy_consumption()
        self.assertEqual(res, {
            'current_raw': 150, 'current_fmt': '150 mA',
            'power_raw': 34.5, 'power_fmt': '34.5 W',
            'voltage_raw': 230.1, 'voltage_fmt': '230.1 V',
        })
        d.status.assert_called_once_with()

    def test_individual_getters_with_status_data_do_not_call_status(self):
        d = self._device()
        self.assertEqual(d.get_current(self.SAMPLE_DPS), {'current_raw': 150, 'current_fmt': '150 mA'})
        self.assertEqual(d.get_power(self.SAMPLE_DPS), {'power_raw': 34.5, 'power_fmt': '34.5 W'})
        self.assertEqual(d.get_total_power(self.SAMPLE_DPS), {'total_power_raw': 42, 'total_power_fmt': '42 W'})
        self.assertEqual(d.get_voltage(self.SAMPLE_DPS), {'voltage_raw': 230.1, 'voltage_fmt': '230.1 V'})
        self.assertEqual(d.get_temp_unit(self.SAMPLE_DPS), 'C')
        d.status.assert_not_called()

    def test_getters_return_none_on_missing_dps_without_extra_status_calls(self):
        getters = (
            'get_energy_consumption', 'get_current', 'get_power', 'get_total_power',
            'get_voltage', 'get_temp_unit', 'get_temp', 'get_state',
        )
        for bad_reply in (None, {'Error': 'Network Error', 'Err': '901', 'Payload': None}):
            d = self._device()
            d.status = MagicMock(return_value=bad_reply)
            for name in getters:
                d.status.reset_mock()
                self.assertIsNone(getattr(d, name)())
                d.status.assert_called_once_with()

    def test_getters_return_none_for_values_a_partial_update_does_not_include(self):
        # devices push updates that hold only the changed values
        values = {
            '101': ('get_state',), '108': ('get_current', 'get_energy_consumption'),
            '109': ('get_power', 'get_energy_consumption'), '110': ('get_voltage', 'get_energy_consumption'),
            '111': ('get_total_power',), '118': ('get_temp_unit',), '103': (),
        }
        getters = {name for names in values.values() for name in names} | {'get_temp'}
        d = self._device()
        for dp, present in values.items():
            update = {'dps': {dp: self.SAMPLE_DPS['dps'][dp]}}
            for name in sorted(getters):
                with self.subTest(dp=dp, getter=name):
                    self.assertEqual(getattr(d, name)(update) is not None, name in present)
        d.status.assert_not_called()
        self.assertEqual(d.get_state({'dps': {'101': 'socket'}}), {'mode': 'socket'})
        self.assertEqual(d.get_energy_consumption({'dps': {'108': 0}}), {'current_raw': 0, 'current_fmt': '0 mA'})

    def test_get_temp_queries_the_unit_when_a_partial_update_does_not_include_it(self):
        d = self._device()
        self.assertEqual(d.get_temp({'dps': {'102': 235}}), {'cur_temp_raw': 23.5, 'cur_temp_fmt': '23.5 C'})
        d.status.assert_called_once_with()
        d = self._device({'dps': {'102': 235}})
        self.assertEqual(d.get_temp(), {'cur_temp_raw': 23.5, 'cur_temp_fmt': '23.5'})
        d.status.assert_called_once_with()


class TestClimateAndTowelRailSetTargetTemperature(unittest.TestCase):
    """Non-numeric, None/container, bool, and non-finite inputs return an error and are not sent."""

    INVALID_TEMPS = (
        None,
        {},
        [],
        True,
        False,
        'nan',
        'inf',
        '-inf',
        float('nan'),
        float('inf'),
        float('-inf'),
        10 ** 400,
        'not-a-number',
    )

    def test_climate_set_target_temperature_rejects_invalid_and_accepts_valid(self):
        d = ClimateDevice('0123456789abcdef', '127.0.0.1', LOCAL_KEY, version=3.3)
        d.set_value = MagicMock()
        for bad in self.INVALID_TEMPS:
            with self.subTest(bad=bad):
                d.set_value.reset_mock()
                self.assertEqual(d.set_target_temperature(bad)['Err'], str(tinytuya.ERR_RANGE))
                d.set_value.assert_not_called()

        for good in (22, '22.5'):
            with self.subTest(good=good):
                d.set_value.reset_mock()
                self.assertIs(d.set_target_temperature(good), d.set_value.return_value)
                d.set_value.assert_called_once_with(d.DPS_SET_TEMP, good)

    def test_towel_rail_set_target_temperature_rejects_invalid_and_accepts_valid(self):
        d = TowelRailHeaterDevice('0123456789abcdef', '127.0.0.1', LOCAL_KEY, version=3.4)
        d.set_value = MagicMock()
        for bad in self.INVALID_TEMPS:
            with self.subTest(bad=bad):
                d.set_value.reset_mock()
                self.assertEqual(d.set_target_temperature(bad)['Err'], str(tinytuya.ERR_RANGE))
                d.set_value.assert_not_called()

        for good, expected in ((22, 220), ('22.5', 225)):
            with self.subTest(good=good):
                d.set_value.reset_mock()
                self.assertIs(d.set_target_temperature(good), d.set_value.return_value)
                d.set_value.assert_called_once_with(d.DPS_SET_TEMP, expected)


class TestDeviceLogContext(unittest.TestCase):
    """Debug lines from device methods carry the device ID; logger names stay __name__ (#746)."""

    def test_xenondevice_lines_tagged_with_device_id(self):
        d = tinytuya.OutletDevice('LOGCTX_DEVICE_1', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        d._send_receive = MagicMock(return_value={'dps': {'1': True}})
        with self.assertLogs('tinytuya.core.XenonDevice', level='DEBUG') as cm:
            d.status()
        self.assertTrue(cm.records)
        for rec in cm.records:
            self.assertEqual(rec.name, 'tinytuya.core.XenonDevice')
            self.assertEqual(rec.device_id, 'LOGCTX_DEVICE_1')
            self.assertTrue(rec.getMessage().startswith('[LOGCTX_DEVICE_1] '))
            self.assertNotIn(LOCAL_KEY, rec.getMessage().split('] ', 1)[0])

    def test_device_module_keeps_its_logger_name(self):
        d = tinytuya.OutletDevice('LOGCTX_DEVICE_2', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        d._send_receive = MagicMock(return_value={'dps': {'1': True}})
        with self.assertLogs('tinytuya.core.Device', level='DEBUG') as cm:
            d.set_status(True)
        self.assertEqual(cm.records[0].name, 'tinytuya.core.Device')
        self.assertEqual(cm.records[0].device_id, 'LOGCTX_DEVICE_2')
        self.assertIn('[LOGCTX_DEVICE_2] set_status received', cm.output[0])

    def test_two_devices_are_distinguishable(self):
        d1 = tinytuya.OutletDevice('LOGCTX_A', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        d2 = tinytuya.OutletDevice('LOGCTX_B', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        for d in (d1, d2):
            d._send_receive = MagicMock(return_value={'dps': {'1': True}})
        with self.assertLogs('tinytuya.core.XenonDevice', level='DEBUG') as cm:
            d1.status()
            d2.status()
        ids = {rec.device_id for rec in cm.records}
        self.assertEqual(ids, {'LOGCTX_A', 'LOGCTX_B'})

    def test_device_id_read_at_emit_time(self):
        """A device whose id is filled in later (e.g. by a force scan) logs the current id."""
        d = tinytuya.OutletDevice('', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        with self.assertLogs('tinytuya.core.XenonDevice', level='DEBUG') as first:
            d._log.debug('before discovery')
        self.assertIn('[] ', first.records[0].getMessage())
        d.id = 'LATE_ASSIGNED_ID'
        with self.assertLogs('tinytuya.core.XenonDevice', level='DEBUG') as second:
            d._log.debug('after discovery')
        self.assertTrue(second.records[0].getMessage().startswith('[LATE_ASSIGNED_ID] '))
        self.assertEqual(second.records[0].device_id, 'LATE_ASSIGNED_ID')

    def test_dropped_device_is_freed(self):
        """Logging must not leave a device -> adapter -> device cycle: dropping a
        device frees it (and closes its socket) immediately, without the cycle
        collector."""
        import gc
        d = tinytuya.OutletDevice('LOGCTX_GC', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        d._send_receive = MagicMock(return_value={'dps': {'1': True}})
        with self.assertLogs('tinytuya.core.XenonDevice', level='DEBUG'):
            d.status()
        with self.assertLogs('tinytuya.core.Device', level='DEBUG'):
            d.set_status(True)
        del d._send_receive  # the mock holds call args, not the device
        closed = []
        d.close = lambda: closed.append(True)
        ref = weakref.ref(d)
        was_enabled = gc.isenabled()
        gc.disable()
        try:
            del d
            self.assertIsNone(ref(), 'device must be freed by refcounting alone')
            self.assertEqual(closed, [True])
        finally:
            if was_enabled:
                gc.enable()

    def test_pickled_and_copied_devices_log_their_own_id(self):
        import copy, pickle
        d = tinytuya.OutletDevice('LOGCTX_ORIG', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        with self.assertLogs('tinytuya.core.XenonDevice', level='DEBUG'):
            d._log.debug('logged before cloning')
        for clone in (pickle.loads(pickle.dumps(d)), copy.copy(d), copy.deepcopy(d)):
            clone.id = 'LOGCTX_CLONE'
            with self.assertLogs('tinytuya.core.XenonDevice', level='DEBUG') as cm:
                clone._log.debug('hello')
            self.assertEqual(cm.records[0].device_id, 'LOGCTX_CLONE')

    def test_process_does_not_mutate_caller_extra(self):
        d = tinytuya.OutletDevice('LOGCTX_EXTRA', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        caller_extra = {'custom': 'value'}
        msg, kwargs = d._log.process('hello', {'extra': caller_extra})
        self.assertEqual(caller_extra, {'custom': 'value'},
                         'the dict passed by the caller must not be mutated')
        self.assertEqual(kwargs['extra']['device_id'], 'LOGCTX_EXTRA')
        self.assertEqual(kwargs['extra']['custom'], 'value')

    def test_shared_formatter_needs_a_filter_default(self):
        """Records that bypass the adapter have no device_id; a filter that
        supplies a default makes '%(device_id)s' safe in a shared formatter."""
        class DeviceIdFilter(logging.Filter):
            def filter(self, record):
                if not hasattr(record, 'device_id'):
                    record.device_id = '-'
                return True

        logger = logging.getLogger('tinytuya.core.XenonDevice')
        filt = DeviceIdFilter()
        logger.addFilter(filt)
        try:
            with self.assertLogs(logger, level='DEBUG') as cm:
                logger.debug('no device context here')  # e.g. load_devicefile()/find_device() paths
            rec = cm.records[0]
            self.assertEqual(rec.device_id, '-')
            self.assertEqual(('%(device_id)s' % rec.__dict__), '-')
        finally:
            logger.removeFilter(filt)

    def test_filter_belongs_on_the_handler_not_the_logger(self):
        """Filters on the 'tinytuya' logger never run for records propagated
        from child loggers (tinytuya.core.*), so the README's DeviceIdFilter
        must be attached to the handler that formats the records."""
        class DeviceIdFilter(logging.Filter):
            def filter(self, record):
                if not hasattr(record, 'device_id'):
                    record.device_id = '-'
                return True

        root = logging.getLogger('tinytuya')
        child = logging.getLogger('tinytuya.core.XenonDevice')
        # no propagate-suppression or handlers on 'tinytuya' in the test env;
        # use a private child logger so the setup is hermetic
        child = logging.getLogger('tinytuya.core.LogFilterTest')
        fmt = logging.Formatter('%(device_id)s %(message)s')

        # logger-level filter: must NOT be consulted for the child's records
        root_filter = DeviceIdFilter()
        root.addFilter(root_filter)
        try:
            rec = logging.LogRecord(child.name, logging.DEBUG, __file__, 1,
                                    'unadapted message', None, None)
            self.assertFalse(hasattr(rec, 'device_id'),
                             'a logger filter cannot run on propagated child records')

            # handler-level filter: fills the default before the formatter runs
            import io
            stream = io.StringIO()
            handler = logging.StreamHandler(stream)
            handler.setFormatter(fmt)
            handler.addFilter(DeviceIdFilter())
            rec2 = logging.LogRecord(child.name, logging.DEBUG, __file__, 1,
                                     'unadapted message', None, None)
            # the handler pipeline renders what the logger pipeline cannot
            handler.handle(rec2)
            self.assertEqual(stream.getvalue(), '- unadapted message\n')
        finally:
            root.removeFilter(root_filter)

    def test_caller_extra_is_merged(self):
        d = tinytuya.OutletDevice('LOGCTX_DEVICE_3', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.3)
        with self.assertLogs('tinytuya.core.XenonDevice', level='DEBUG') as cm:
            d._log.debug('hello %s', 'world', extra={'foo': 'bar'})
        self.assertEqual(cm.records[0].foo, 'bar')
        self.assertEqual(cm.records[0].device_id, 'LOGCTX_DEVICE_3')
        self.assertEqual(cm.records[0].getMessage(), '[LOGCTX_DEVICE_3] hello world')


class TestLoadDeviceFile(unittest.TestCase):
    """Tests for the load_devicefile() helper."""

    def setUp(self):
        import tempfile
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir)

    def _write_json(self, data, fname='devices.json'):
        import os
        path = os.path.join(self.tmpdir, fname)
        with open(path, 'w') as f:
            json.dump(data, f)
        return path

    def test_flat_list(self):
        """Flat list format should be returned as-is."""
        devices = [{'id': 'dev1', 'key': 'abc'}]
        path = self._write_json(devices)
        result = tinytuya.load_devicefile(path)
        self.assertEqual(result, devices)

    def test_wrapped_dict(self):
        """Wrapped {"devices": [...]} format should return the inner list."""
        devices = [{'id': 'dev2', 'key': 'xyz'}]
        path = self._write_json({'devices': devices})
        result = tinytuya.load_devicefile(path)
        self.assertEqual(result, devices)

    def test_missing_file(self):
        """Missing file should return empty list, not raise."""
        result = tinytuya.load_devicefile('/nonexistent_path/devices.json')
        self.assertEqual(result, [])

    def test_empty_list(self):
        """Empty list should return empty list."""
        path = self._write_json([])
        result = tinytuya.load_devicefile(path)
        self.assertEqual(result, [])

    def test_invalid_json(self):
        """Invalid JSON should return empty list, not raise."""
        import os
        path = os.path.join(self.tmpdir, 'bad.json')
        with open(path, 'w') as f:
            f.write('{not valid json')
        result = tinytuya.load_devicefile(path)
        self.assertEqual(result, [])

    def test_non_list_non_dict(self):
        """A JSON file containing a scalar should return empty list."""
        path = self._write_json("just a string")
        result = tinytuya.load_devicefile(path)
        self.assertEqual(result, [])

    def test_dict_without_devices_key(self):
        """A dict without a 'devices' key should return empty list."""
        path = self._write_json({'other_key': [{'id': 'x'}]})
        result = tinytuya.load_devicefile(path)
        self.assertEqual(result, [])

    def test_special_chars_in_key(self):
        """Keys with special characters should be preserved."""
        devices = [{'id': 'dev3', 'key': ":|S'vf<MT6xhr{1~"}]
        path = self._write_json(devices)
        result = tinytuya.load_devicefile(path)
        self.assertEqual(result[0]['key'], ":|S'vf<MT6xhr{1~")


class TestParseHeader(unittest.TestCase):
    """parse_header must accept large IR/AC learn frames (>1000 bytes) while
    still rejecting absurd sizes from a corrupt or desynced stream."""

    def _header_6699(self, payload_len):
        return struct.pack(
            mh.H.MESSAGE_HEADER_FMT_6699,
            mh.H.PREFIX_6699_VALUE, 0, 1, 8, payload_len,
        )

    def test_large_ir_payload_accepted(self):
        # a 1038-byte frame is a real air-conditioner learn report; it must parse
        header = mh.parse_header(self._header_6699(1038) + b'\x00' * 40)
        self.assertEqual(header.length, 1038)

    def test_oversized_payload_rejected(self):
        oversized = self._header_6699(mh.MAX_PAYLOAD_LENGTH + 1)
        with self.assertRaises(DecodeError):
            mh.parse_header(oversized + b'\x00' * 40)


class TestErrorJson(unittest.TestCase):
    """error_json must return the expected dict shape and never raise, even
    for an unknown error code."""

    def test_known_code_shape(self):
        from tinytuya.core.error_helper import error_json, ERR_TIMEOUT
        result = error_json(ERR_TIMEOUT)
        self.assertEqual(result["Error"], "Timeout Waiting for Device")
        self.assertEqual(result["Err"], "902")
        self.assertIsNone(result["Payload"])
        self.assertEqual(set(result.keys()), {"Error", "Err", "Payload"})

    def test_payload_preserved(self):
        from tinytuya.core.error_helper import error_json, ERR_CLOUD
        result = error_json(ERR_CLOUD, "some detail")
        self.assertEqual(result["Payload"], "some detail")
        self.assertEqual(result["Err"], "913")

    def test_unknown_code_does_not_raise(self):
        from tinytuya.core.error_helper import error_json
        result = error_json(99999)
        self.assertEqual(result["Error"], "Unknown Error")
        self.assertEqual(result["Err"], "99999")

    def test_default_none_code(self):
        from tinytuya.core.error_helper import error_json
        result = error_json()
        self.assertEqual(result["Error"], "Unknown Error")
        self.assertEqual(result["Err"], "None")
        self.assertIsNone(result["Payload"])


class TestHexvalueRoundTrip(unittest.TestCase):
    """hexvalue_to_hsv must decode the hue written by rgb_to_hexvalue at the
    correct offset (regression for the [7:10] vs [6:10] off-by-one)."""

    def test_rgb8_round_trip(self):
        import colorsys
        for rgb in ((255, 128, 0), (0, 255, 64), (30, 60, 200)):
            hexvalue = tinytuya.BulbDevice.rgb_to_hexvalue(*rgb, 'rgb8')
            self.assertEqual(len(hexvalue), 14)
            h, s, v = tinytuya.BulbDevice.hexvalue_to_hsv(hexvalue, 'rgb8')
            eh, es, ev = colorsys.rgb_to_hsv(rgb[0] / 255.0, rgb[1] / 255.0, rgb[2] / 255.0)
            # allow small quantization error from the 8-bit hex encoding
            self.assertAlmostEqual(h, eh, delta=0.01)
            self.assertAlmostEqual(s, es, delta=0.01)
            self.assertAlmostEqual(v, ev, delta=0.01)

    def test_rgb8_accepts_float_rgb(self):
        # set_colour() documents r/g/b as floats 0.0-255.0; %x used to raise TypeError
        self.assertEqual(tinytuya.BulbDevice.rgb_to_hexvalue(255.0, 0.0, 127.6, 'rgb8')[:6], 'ff0080')

    def test_hsv_to_hexvalue_rgb8(self):
        # hsv_to_hexvalue() feeds float RGB into rgb_to_hexvalue(), so set_hsv() on rgb8 bulbs always crashed
        hexvalue = tinytuya.BulbDevice.hsv_to_hexvalue(0.0, 1.0, 1.0, 'rgb8')
        self.assertEqual(hexvalue, 'ff00000000ffff')
        self.assertEqual(tinytuya.BulbDevice.hexvalue_to_rgb(hexvalue, 'rgb8'), (255, 0, 0))

    def test_set_hsv_A(self):
        d = build_mock_bulb('A')
        d.set_hsv(0.5, 0.5, 0.5)
        result_cmd, result_payload = get_results_from_mock(d)
        self.assertEqual(result_cmd, tinytuya.CONTROL)
        self.assertEqual(result_payload['dps']['5'], '40808000b47f7f')
        self.assertEqual(result_payload['dps']['2'], 'colour')


class TestSessionCrypto(unittest.TestCase):
    """Session-key negotiation and GCM nonces must use fresh randomness so the
    same nonce/IV is never reused across messages or sessions."""

    def test_client_nonce_is_random_and_16_bytes(self):
        d = tinytuya.OutletDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.5)
        d._negotiate_session_key_generate_step_1()
        first = d.local_nonce
        d._negotiate_session_key_generate_step_1()
        second = d.local_nonce
        self.assertEqual(len(first), 16)
        self.assertEqual(len(second), 16)
        self.assertNotEqual(first, second, "client nonce must differ between negotiations")

    def _set_crypto_log_level(self, level):
        # tests.py enables DEBUG for all of tinytuya, which switches on the fixed
        # debug IV; pin the crypto_helper logger so each mode is tested explicitly
        clog = logging.getLogger('tinytuya.core.crypto_helper')
        self.addCleanup(clog.setLevel, clog.level)
        clog.setLevel(level)

    def test_gcm_iv_is_random_and_12_bytes(self):
        cipher = mh.AESCipher(LOCAL_KEY.encode('latin1'))
        if not cipher.CRYPTOLIB_HAS_GCM:
            self.skipTest("crypto backend has no GCM support")
        self._set_crypto_log_level(logging.INFO)
        iv1 = cipher.get_encryption_iv(True)
        iv2 = cipher.get_encryption_iv(True)
        self.assertEqual(len(iv1), 12)
        self.assertEqual(len(iv2), 12)
        self.assertNotEqual(iv1, iv2, "GCM IV must be random per message")

    def test_gcm_iv_is_fixed_in_debug_mode(self):
        # deliberate troubleshooting aid (see AGENTS.md safety rails)
        cipher = mh.AESCipher(LOCAL_KEY.encode('latin1'))
        if not cipher.CRYPTOLIB_HAS_GCM:
            self.skipTest("crypto backend has no GCM support")
        self._set_crypto_log_level(logging.DEBUG)
        self.assertEqual(cipher.get_encryption_iv(True), b'0123456789ab')

    def test_receive_rejects_gcm_auth_failure(self):
        key = LOCAL_KEY.encode('latin1')
        cipher = mh.AESCipher(key)
        if not cipher.CRYPTOLIB_HAS_GCM:
            self.skipTest("crypto backend has no GCM support")

        # Build a valid 6699/GCM frame, then flip 1 bit in the tag.
        payload = b'{"x":1}'
        good = mh.pack_message(
            mh.TuyaMessage(1, 16, None, payload, 0, True, mh.H.PREFIX_6699_VALUE, b'\x00' * 12),
            hmac_key=key,
        )
        bad = good[:-5] + bytes([good[-5] ^ 1]) + good[-4:]

        d = tinytuya.OutletDevice('DEVICE_ID_HERE', 'IP_ADDRESS_HERE', LOCAL_KEY, version=3.5)
        d._recv_all = lambda n: bad
        d.local_key = key
        with self.assertRaises(DecodeError):
            d._receive()

    def test_unpack_6699_short_payload_raises_decode_error(self):
        key = LOCAL_KEY.encode('latin1')
        # header.length=20 (0 bytes after 12-byte IV) and 31 (3 bytes after 12-byte IV)
        for length in (20, 31):
            frame = (
                struct.pack(mh.H.MESSAGE_HEADER_FMT_6699, mh.H.PREFIX_6699_VALUE, 0, 1, 8, length)
                + b'\x00' * (length - 16)
                + b'\x00' * 16
                + mh.H.SUFFIX_6699_BIN
            )
            with self.assertRaises(DecodeError):
                mh.unpack_message(frame, hmac_key=key)

        cipher = mh.AESCipher(key)
        if cipher.CRYPTOLIB_HAS_GCM:
            # Valid GCM frame with 2-byte plaintext (< 4-byte retcode) must also raise DecodeError
            short_valid = mh.pack_message(
                mh.TuyaMessage(1, 16, None, b'ab', 0, True, mh.H.PREFIX_6699_VALUE, b'\x00' * 12),
                hmac_key=key,
            )
            with self.assertRaises(DecodeError):
                mh.unpack_message(short_valid, hmac_key=key)

    def test_unpad_empty_raises_value_error(self):
        from tinytuya.core.crypto_helper import _AESCipher_Base
        with self.assertRaises(ValueError):
            _AESCipher_Base._unpad(b'')
        cipher = mh.AESCipher(LOCAL_KEY.encode('latin1'))
        with self.assertRaises(ValueError):
            cipher.decrypt(b'', use_base64=False, verify_padding=True)


import socket as _socket_mod
import sys as _sys_mod
from tinytuya.core.Monitor import Monitor, _accepts_nowait, _DeviceState
_monitor_mod = _sys_mod.modules['tinytuya.core.Monitor']


class _FakeDevice:
    """Minimal stand-in for a tinytuya Device that Monitor can drive without a
    real network — _get_socket() hands back one end of a socketpair."""

    def __init__(self, dev_id, retry_limit=5, send_retry_limit=None):
        self.id = dev_id
        self.socket = None
        self.socketPersistent = False
        self.socketRetryLimit = retry_limit
        self.sendRetryLimit = send_retry_limit
        self.children = {}
        self.version = 3.3
        self._peer = None
        self.heartbeat_should_fail = False
        self.heartbeat_calls = 0
        self.method_calls = []

    def _get_socket(self, renew):
        s, peer = _socket_mod.socketpair()
        self.socket = s
        self._peer = peer
        return True

    def __del__(self):
        if self._peer is not None:
            try:
                self._peer.close()
            except Exception:
                pass

    def set_socketRetryLimit(self, limit):
        self.socketRetryLimit = limit

    def set_sendRetryLimit(self, limit):
        self.sendRetryLimit = limit

    def heartbeat(self, nowait=True):
        self.heartbeat_calls += 1
        if self.heartbeat_should_fail:
            # emulate fail-fast: socket closed + cleared, error dict returned
            try:
                self.socket.close()
            except Exception:
                pass
            self.socket = None
            return {"Error": "fail"}
        return None

    def set_value(self, index, value, nowait=False):
        self.method_calls.append(('set_value', index, value, nowait))

    def set_socketPersistent(self, persist):   # note: no nowait param
        self.method_calls.append(('set_socketPersistent', persist))


class TestMonitorReliability(unittest.TestCase):
    """Monitor must own reconnection: monitored devices fail fast instead of
    blocking the reactor or silently opening an unwatched socket."""

    def _make(self, **kw):
        mon = Monitor(**kw)
        self.addCleanup(mon.stop)
        return mon

    def test_add_forces_fail_fast_and_remove_restores(self):
        mon = self._make()
        dev = _FakeDevice('devA', retry_limit=5)
        proxy = mon.add(dev)
        self.assertFalse(isinstance(proxy, str), 'add() should succeed')
        # While monitored, the device must not run its own retry/reconnect loop.
        self.assertEqual(dev.socketRetryLimit, 0)
        state = mon._id_to_state['devA']
        self.assertEqual(state.saved_retry_limit, 5)
        # Removal hands the device back untouched.
        mon.remove(dev)
        self.assertEqual(dev.socketRetryLimit, 5)
        self.assertIsNone(dev.socket)
        self.assertNotIn('devA', mon._id_to_state)

    def test_add_forces_send_retry_zero_and_remove_restores(self):
        """An explicit send_retry_limit must not outlive Monitor ownership:
        it is forced to 0 while monitored (else a stalled write would keep
        re-sending inside the reactor thread, the #713 stall) and restored
        on removal."""
        mon = self._make()
        dev = _FakeDevice('devS', retry_limit=5, send_retry_limit=3)
        mon.add(dev)
        self.assertEqual(dev.socketRetryLimit, 0)
        self.assertEqual(dev.sendRetryLimit, 0)
        state = mon._id_to_state['devS']
        self.assertEqual(state.saved_send_retry_limit, 3)
        mon.remove(dev)
        self.assertEqual(dev.socketRetryLimit, 5)
        self.assertEqual(dev.sendRetryLimit, 3)

    def test_queued_retry_limit_setters_apply_after_removal(self):
        """Retry-limit setters queued through the proxy must not undo the
        fail-fast limits while monitored (a stalled write would retry inside the
        reactor thread, the #713 stall); they take effect on removal."""
        mon = self._make()
        dev = _FakeDevice('devQ', retry_limit=5, send_retry_limit=3)
        handle = mon.add(dev)
        handle.set_sendRetryLimit(2)
        mon.command(dev, 'set_socketRetryLimit', limit=4)
        mon._drain_queue()
        self.assertEqual((dev.socketRetryLimit, dev.sendRetryLimit), (0, 0))
        mon.remove(dev)
        self.assertEqual((dev.socketRetryLimit, dev.sendRetryLimit), (4, 2))

    def test_remove_or_stop_during_reconnect_keeps_the_restored_limits(self):
        # remove()/stop() hand the device back with its own limits while the connector
        # is mid-connect; the connector must not force them back to 0 afterwards
        for hand_back in ('remove', 'stop'):
            with self.subTest(hand_back=hand_back):
                mon = self._make(reconnect_backoff=0)
                dev = _FakeDevice('devR', retry_limit=5, send_retry_limit=3)
                mon.add(dev)

                def connect_during_hand_back(renew, mon=mon, dev=dev, hand_back=hand_back):
                    if hand_back == 'remove':
                        mon.remove(dev)
                        mon._stop_event.set()  # end the connector loop, _running stays True
                    else:
                        mon.stop()
                    return False
                dev._get_socket = connect_during_hand_back
                mon._running = True
                mon._reconnect_queue.append(dev.id)
                mon._run_connector()
                self.assertEqual((dev.socketRetryLimit, dev.sendRetryLimit), (5, 3))

    def test_reconnect_uses_real_limits_then_fail_fast_again(self):
        # the blocking connect runs with the device's own limits; afterwards the
        # monitored device is fail-fast again
        mon = self._make(reconnect_backoff=0)
        dev = _FakeDevice('devC2', retry_limit=5, send_retry_limit=3)
        mon.add(dev)
        during = []

        def connect(renew):
            during.append((dev.socketRetryLimit, dev.sendRetryLimit))
            mon._stop_event.set()  # one attempt, then end the connector loop
            return False
        dev._get_socket = connect
        mon._running = True
        mon._reconnect_queue.append(dev.id)
        mon._run_connector()
        self.assertEqual(during, [(5, 3)])
        self.assertEqual((dev.socketRetryLimit, dev.sendRetryLimit), (0, 0))

    def test_readded_during_reconnect_backoff_stays_fail_fast(self):
        # removed and added again while the connector waits out its backoff: the
        # stale attempt must not put the old real limits on the monitored device
        mon = self._make(reconnect_backoff=0)
        dev = _FakeDevice('devA2', retry_limit=5, send_retry_limit=3)
        mon.add(dev)
        mon._running = True
        mon._reconnect_queue.append(dev.id)

        stale_connects = []

        def readd_during_backoff(timeout):
            mon.remove(dev)
            mon.add(dev)
            dev._get_socket = lambda renew: stale_connects.append(renew) or False
            mon._stop_event.wait = lambda timeout: True  # then end the connector loop
            return False
        mon._stop_event.wait = readd_during_backoff
        mon._run_connector()
        self.assertEqual(stale_connects, [], 'the stale attempt must not connect')
        self.assertEqual((dev.socketRetryLimit, dev.sendRetryLimit), (0, 0))
        mon.remove(dev)
        self.assertEqual((dev.socketRetryLimit, dev.sendRetryLimit), (5, 3))

    def test_queued_retry_limit_setter_without_a_value_is_not_saved(self):
        # a malformed call must not store None as the limit restored on removal
        mon = self._make()
        dev = _FakeDevice('devN', retry_limit=5, send_retry_limit=3)
        handle = mon.add(dev)
        handle.set_socketRetryLimit()
        mon._drain_queue()
        mon.remove(dev)
        self.assertEqual((dev.socketRetryLimit, dev.sendRetryLimit), (5, 3))

    def test_heartbeat_failure_disconnects_and_enqueues_reconnect(self):
        disconnects = []
        mon = self._make(auto_reconnect=True,
                         on_disconnect=lambda d, e: disconnects.append(d.id))
        dev = _FakeDevice('devB')
        mon.add(dev)
        state = mon._id_to_state['devB']
        self.assertIsNotNone(state.fileno)

        # Simulate a broken connection on the next heartbeat.
        dev.heartbeat_should_fail = True
        mon._do_heartbeat(state)

        # The vanished socket must be detected as a disconnect...
        self.assertEqual(disconnects, ['devB'])
        self.assertIsNone(state.fileno)
        self.assertNotIn(state, mon._devices.values())
        # ...and the device queued for the connector thread to reconnect.
        self.assertIn('devB', mon._reconnect_queue)
        self.assertIn('devB', mon._devices_in_reconnect)

    def test_command_dropped_when_device_not_active(self):
        mon = self._make()
        dev = _FakeDevice('devC')
        mon.add(dev)
        state = mon._id_to_state['devC']
        # Emulate a device mid-reconnect (registered but not yet active).
        state.fileno = None
        mon.command(dev, 'set_value', 1, True)
        mon._drain_queue()
        self.assertEqual(dev.method_calls, [], 'command must not run on an inactive device')

    def test_proxy_injects_nowait_only_when_accepted(self):
        mon = self._make()
        dev = _FakeDevice('devD')
        mon.add(dev)
        # set_value accepts nowait -> injected
        mon.command(dev, 'set_value', 1, True)
        # set_socketPersistent has no nowait param -> must NOT be injected
        mon.command(dev, 'set_socketPersistent', True)
        queued = {name: kwargs for (_id, name, _a, kwargs) in mon._queue}
        self.assertEqual(queued['set_value'].get('nowait'), True)
        self.assertNotIn('nowait', queued['set_socketPersistent'])

    def test_stop_restores_retry_limit_for_disconnected_devices(self):
        """stop() must restore socketRetryLimit even for devices that
        disconnected before stop() was called (in _id_to_state but not _devices)."""
        mon = self._make(auto_reconnect=True)
        dev = _FakeDevice('devE', retry_limit=7)
        mon.add(dev)
        # Simulate a disconnect: device leaves _devices but stays in _id_to_state.
        state = mon._id_to_state['devE']
        dev.heartbeat_should_fail = True
        mon._do_heartbeat(state)
        # Device is now disconnected — socketRetryLimit is still 0.
        self.assertEqual(dev.socketRetryLimit, 0)
        self.assertIn('devE', mon._id_to_state)
        self.assertNotIn(state, mon._devices.values())
        # stop() must restore the original limit.
        mon.stop()
        self.assertEqual(dev.socketRetryLimit, 7)

    def test_accepts_nowait_helper(self):
        self.assertTrue(_accepts_nowait(lambda x, nowait=False: None))
        self.assertTrue(_accepts_nowait(lambda x, **kw: None))
        self.assertFalse(_accepts_nowait(lambda x: None))

    def test_process_register_queue_closes_socket_when_removed(self):
        mon = self._make(auto_reconnect=True)
        dev = _FakeDevice('devR', retry_limit=5)
        mon.add(dev)
        state = mon._id_to_state['devR']
        dev.heartbeat_should_fail = True
        mon._do_heartbeat(state)
        # Simulate reconnect opening a socket just before remove() runs.
        dev._get_socket(False)
        orphan_sock = dev.socket
        with mon._register_lock:
            mon._register_queue.append(('devR', state, orphan_sock))
        # Detach socket reference before remove() to simulate mid-connect race.
        dev.socket = None
        mon.remove(dev)
        dev.socket = orphan_sock
        mon._process_register_queue()
        self.assertEqual(orphan_sock.fileno(), -1)
        self.assertIsNone(dev.socket)
        self.assertNotIn('devR', mon._devices_in_reconnect)

    def test_run_connector_closes_socket_when_removed_mid_connect(self):
        mon = self._make(auto_reconnect=True, reconnect_backoff=0)
        dev = _FakeDevice('devM', retry_limit=5)
        mon.add(dev)
        state = mon._id_to_state['devM']
        dev.heartbeat_should_fail = True
        mon._do_heartbeat(state)

        opened = []
        orig_get_socket = dev._get_socket

        def connect_while_removing(renew):
            mon.remove(dev)
            ok = orig_get_socket(renew)
            opened.append(dev.socket)
            mon._running = False
            mon._stop_event.set()
            return ok
        dev._get_socket = connect_while_removing
        mon._running = True
        mon._run_connector()

        self.assertEqual(len(opened), 1)
        self.assertEqual(opened[0].fileno(), -1)
        self.assertIsNone(dev.socket)
        self.assertEqual(mon._register_queue, [])
        self.assertNotIn('devM', mon._devices_in_reconnect)

    def test_run_connector_closes_socket_when_replaced_with_new_device(self):
        mon = self._make(auto_reconnect=True, reconnect_backoff=0)
        old_dev = _FakeDevice('devX', retry_limit=5)
        new_dev = _FakeDevice('devX', retry_limit=5)
        mon.add(old_dev)
        state = mon._id_to_state['devX']
        old_dev.heartbeat_should_fail = True
        mon._do_heartbeat(state)

        opened = []
        orig_get_socket = old_dev._get_socket

        def replace_while_connecting(renew):
            mon.remove(old_dev)
            mon.add(new_dev)
            ok = orig_get_socket(renew)
            opened.append(old_dev.socket)
            mon._running = False
            mon._stop_event.set()
            return ok
        old_dev._get_socket = replace_while_connecting
        mon._running = True
        mon._run_connector()

        self.assertEqual(len(opened), 1)
        self.assertEqual(opened[0].fileno(), -1)
        self.assertIsNone(old_dev.socket)
        self.assertIsNotNone(new_dev.socket)
        self.assertNotEqual(new_dev.socket.fileno(), -1)

    def test_stop_closes_queued_register_sockets(self):
        mon = self._make(auto_reconnect=True)
        dev = _FakeDevice('devQ2', retry_limit=5)
        mon.add(dev)
        state = mon._id_to_state['devQ2']
        dev.heartbeat_should_fail = True
        mon._do_heartbeat(state)
        dev._get_socket(False)
        queued_sock = dev.socket
        with mon._register_lock:
            mon._register_queue.append(('devQ2', state, queued_sock))
        mon.stop()
        self.assertEqual(queued_sock.fileno(), -1)
        self.assertIsNone(dev.socket)
        self.assertEqual(mon._register_queue, [])

    def test_run_connector_requeues_replacement_disconnected_while_old_connect_succeeds(self):
        mon = self._make(auto_reconnect=True, reconnect_backoff=0)
        old_dev = _FakeDevice('devR1', retry_limit=5)
        new_dev = _FakeDevice('devR1', retry_limit=5)
        mon.add(old_dev)
        old_state = mon._id_to_state['devR1']
        old_dev.heartbeat_should_fail = True
        mon._do_heartbeat(old_state)

        orig_get_socket = old_dev._get_socket

        def replace_and_disconnect(renew):
            mon.remove(old_dev)
            mon.add(new_dev)
            new_state = mon._id_to_state['devR1']
            new_dev.heartbeat_should_fail = True
            mon._do_heartbeat(new_state)
            ok = orig_get_socket(renew)
            mon._running = False
            mon._stop_event.set()
            return ok
        old_dev._get_socket = replace_and_disconnect
        mon._running = True
        mon._run_connector()

        self.assertIsNone(old_dev.socket)
        self.assertIn('devR1', mon._reconnect_queue)
        self.assertIn('devR1', mon._devices_in_reconnect)

    def test_run_connector_requeues_replacement_disconnected_while_old_connect_fails(self):
        mon = self._make(auto_reconnect=True, reconnect_backoff=0)
        old_dev = _FakeDevice('devR2', retry_limit=5)
        new_dev = _FakeDevice('devR2', retry_limit=5)
        mon.add(old_dev)
        old_state = mon._id_to_state['devR2']
        old_dev.heartbeat_should_fail = True
        mon._do_heartbeat(old_state)

        def replace_disconnect_and_fail(renew):
            mon.remove(old_dev)
            mon.add(new_dev)
            new_state = mon._id_to_state['devR2']
            new_dev.heartbeat_should_fail = True
            mon._do_heartbeat(new_state)
            mon._running = False
            mon._stop_event.set()
            return 'connect failed'
        old_dev._get_socket = replace_disconnect_and_fail
        mon._running = True
        mon._run_connector()

        self.assertIn('devR2', mon._reconnect_queue)
        self.assertIn('devR2', mon._devices_in_reconnect)

    def test_run_connector_requeues_replacement_disconnected_during_backoff(self):
        mon = self._make(auto_reconnect=True, reconnect_backoff=0.05)
        old_dev = _FakeDevice('devR3', retry_limit=5)
        new_dev = _FakeDevice('devR3', retry_limit=5)
        mon.add(old_dev)
        old_state = mon._id_to_state['devR3']
        old_dev.heartbeat_should_fail = True
        mon._do_heartbeat(old_state)

        orig_wait = mon._stop_event.wait
        timeouts = []

        def wait_and_replace(timeout=None):
            timeouts.append(timeout)
            if len(timeouts) == 1:
                res = orig_wait(0)
                mon.remove(old_dev)
                mon.add(new_dev)
                new_state = mon._id_to_state['devR3']
                new_dev.heartbeat_should_fail = True
                mon._do_heartbeat(new_state)
                return res
            mon._running = False
            mon._stop_event.set()
            return True
        mon._stop_event.wait = wait_and_replace
        mon._running = True
        mon._run_connector()

        self.assertEqual(timeouts, [0.05, 0.05])
        self.assertIn('devR3', mon._devices_in_reconnect)

    def test_process_register_queue_requeues_replacement_disconnected(self):
        mon = self._make(auto_reconnect=True)
        old_dev = _FakeDevice('devR4', retry_limit=5)
        new_dev = _FakeDevice('devR4', retry_limit=5)
        mon.add(old_dev)
        old_state = mon._id_to_state['devR4']
        old_dev.heartbeat_should_fail = True
        mon._do_heartbeat(old_state)
        old_dev._get_socket(False)
        orphan_sock = old_dev.socket
        with mon._register_lock:
            mon._register_queue.append(('devR4', old_state, orphan_sock))
        old_dev.socket = None
        mon.remove(old_dev)
        old_dev.socket = orphan_sock
        mon.add(new_dev)
        new_state = mon._id_to_state['devR4']
        new_dev.heartbeat_should_fail = True
        mon._do_heartbeat(new_state)

        mon._process_register_queue()
        self.assertEqual(orphan_sock.fileno(), -1)
        self.assertIsNone(old_dev.socket)
        self.assertIn('devR4', mon._reconnect_queue)
        self.assertIn('devR4', mon._devices_in_reconnect)

    def test_same_device_readded_mid_connect(self):
        """remove(dev); add(dev) while the connector still connects dev: add() waits for that
        attempt, so the two never use the device's socket and session key at once."""
        for old_connect_works in (True, False):
            with self.subTest(old_connect_works=old_connect_works):
                mon = self._make(auto_reconnect=True, reconnect_backoff=0)
                dev = _FakeDevice('devSame', retry_limit=5)
                mon.add(dev)
                mon._handle_disconnect(mon._id_to_state['devSame'], 'test')

                connecting, finish = threading.Event(), threading.Event()
                orig_get_socket, old_socks = dev._get_socket, []

                def slow_connect(renew):
                    dev._get_socket = orig_get_socket
                    connecting.set()
                    finish.wait(5)
                    if old_connect_works:
                        orig_get_socket(renew)
                        old_socks.append(dev.socket)
                        return True
                    # like XenonDevice, a failed connect closes the device's current socket
                    if dev.socket is not None:
                        dev.socket.close()
                        dev.socket = None
                    return 905
                dev._get_socket = slow_connect

                def readd():
                    mon.remove(dev)
                    mon.add(dev)
                    added.set()
                added = threading.Event()
                mon._running = True
                connector = threading.Thread(target=mon._run_connector, daemon=True)
                app = threading.Thread(target=readd, daemon=True)
                connector.start()
                self.assertTrue(connecting.wait(5))
                app.start()
                self.assertFalse(added.wait(0.1), 'add() must wait for the running connect')
                finish.set()
                self.assertTrue(added.wait(5))
                mon._running = False
                mon._stop_event.set()
                connector.join(5)

                state = mon._id_to_state['devSame']
                self.assertEqual(dev.socket.fileno(), state.fileno)
                self.assertEqual([s.fileno() for s in old_socks], [-1] * len(old_socks))
                self.assertEqual(dev.socketRetryLimit, 0)
                self.assertNotIn('devSame', mon._devices_in_reconnect)
                mon.command(dev, 'set_value', 1, True)
                mon._drain_queue()
                self.assertEqual(len(dev.method_calls), 1)

    def test_run_connector_does_not_requeue_live_replacement_on_failure(self):
        mon = self._make(auto_reconnect=True, reconnect_backoff=0)
        old_dev = _FakeDevice('devR5', retry_limit=5)
        new_dev = _FakeDevice('devR5', retry_limit=5)
        mon.add(old_dev)
        old_state = mon._id_to_state['devR5']
        old_dev.heartbeat_should_fail = True
        mon._do_heartbeat(old_state)

        def fail_then_replace(renew):
            mon._running = False
            mon._stop_event.set()
            return 'connect failed'
        old_dev._get_socket = fail_then_replace

        orig_limits_lock = mon._limits_lock

        class _ReplaceAfterUnlock:
            def __init__(self, lock):
                self._lock = lock
                self._calls = 0

            def __enter__(self):
                self._calls += 1
                return self._lock.__enter__()

            def __exit__(self, *args):
                res = self._lock.__exit__(*args)
                if self._calls == 2:
                    mon.remove(old_dev)
                    mon.add(new_dev)
                return res

        mon._limits_lock = _ReplaceAfterUnlock(orig_limits_lock)
        mon._running = True
        mon._run_connector()

        self.assertNotIn('devR5', mon._reconnect_queue)
        self.assertNotIn('devR5', mon._devices_in_reconnect)
        new_dev.socket.close()

    def test_decode_and_dispatch_drops_55aa_bad_crc_and_bad_hmac(self):
        for ver in (3.3, 3.4):
            with self.subTest(version=ver):
                received = []
                mon = self._make(on_status=lambda dev, data: received.append((dev.id, data)))
                dev = tinytuya.Device('dev55aa', '192.0.2.10', LOCAL_KEY, version=ver, persist=True)
                fake = FakeTuyaDevice(ver, dev_id='dev55aa', dps={'1': True})
                payload = fake._seal(fake._status({'1': True}), True)
                good_frame = fake._frame(CMD.DP_QUERY, payload, 1)
                bad_frame = bytearray(good_frame)
                bad_frame[-5] ^= 0xFF
                bad_frame = bytes(bad_frame)

                state = _DeviceState(dev)
                with self.assertLogs(_monitor_mod.log, logging.DEBUG) as logs:
                    mon._decode_and_dispatch(state, bad_frame, mh.parse_header(bad_frame))
                self.assertEqual(received, [])
                self.assertTrue(any('check failed' in m for m in logs.output))

                mon._decode_and_dispatch(state, good_frame, mh.parse_header(good_frame))
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0][1]['dps'], {'1': True})


class _FakeScanClock:
    """Stands in for the scanner's `time` module so scans run instantly.

    Every time() call advances 10 ms and sleep() advances by its argument, so the
    scanner's timing loops make progress without real waiting.
    """

    def __init__(self, start=1000.0):
        self.now = start

    def time(self):
        self.now += 0.01
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class TestConfiguredDeviceScanner(unittest.TestCase):
    """devices.json rows not heard over UDP are polled once at their saved IP."""

    DEV_ID = 'abcdefghijklmnopqrst'

    @classmethod
    def _row(cls, ip='192.0.2.10', version='3.5', **extra):
        # schema the wizard writes (product_id, not productKey)
        row = {'id': cls.DEV_ID, 'key': LOCAL_KEY, 'ip': ip, 'version': version,
               'name': 'Configured test device', 'product_id': 'testproduct'}
        row.update(extra)
        return row

    def _scan(self, rows, outcomes=None, broadcasts=(), verbose=False, slow_discovery=False, **kwargs):
        """Run scanner.devices() offline and return (result, stdout, polled_ips).

        outcomes: {ip: True | False | 'inflight'} for each configured poll (default True).
        broadcasts: [(seconds_after_start, payload)] UDP packets delivered once the fake
        clock passes that point (only when discover=True).
        slow_discovery: from the second discovery request on, sending it takes 100s of fake time.
        """
        import io
        from contextlib import redirect_stdout
        from tinytuya import scanner

        clock = _FakeScanClock()
        start = clock.now
        outcomes = outcomes or {}
        pending = sorted(broadcasts, key=lambda b: b[0])
        udp = [MagicMock(), MagicMock(), MagicMock()]
        current = {}
        polled = []
        sends = []

        def discovery_request(*args, **kw):
            sends.append(args)
            if slow_discovery and len(sends) > 1:
                clock.now += 100

        def configured_connect(dev):
            polled.append(dev.ip)
            outcome = outcomes.get(dev.ip, True)
            if outcome == 'inflight':
                dev.sock = MagicMock()
                dev.write = True
                dev.timeo = clock.now + 5
                return
            if outcome:
                dev.finished = True
                dev.deviceinfo['dps'] = {'dps': {'1': True}}
                dev.deviceinfo['err'] = ''
            else:
                dev.deviceinfo['err'] = 'No response'
            dev.close()

        def broadcast_connect(dev):
            dev.finished = True
            dev.deviceinfo['dps'] = {'dps': {'1': False}}
            dev.deviceinfo['err'] = ''
            dev.close()

        def fake_select(read_socks, write_socks, error_socks, timeout):
            if pending and clock.now >= start + pending[0][0]:
                current['payload'] = pending.pop(0)[1]
                udp[0].recvfrom.return_value = (b'packet', (current['payload']['ip'], scanner.UDPPORT))
                return ([udp[0]], [], [])
            return ([], [], [])

        kwargs.setdefault('discover', False)
        kwargs.setdefault('poll_configured', True)
        out = io.StringIO()
        with patch.object(scanner, 'time', clock), \
                patch.object(scanner.socket, 'socket', side_effect=udp), \
                patch.object(scanner.select, 'select', side_effect=fake_select), \
                patch.object(scanner, 'get_ip_to_broadcast', return_value={}), \
                patch.object(scanner, 'send_discovery_request', side_effect=discovery_request), \
                patch.object(scanner, 'save_snapshotfile'), \
                patch.object(tinytuya, 'decrypt_udp', side_effect=lambda data: json.dumps(current['payload'])), \
                patch.object(scanner.ConfiguredDevice, 'connect', configured_connect), \
                patch.object(scanner.PollDevice, 'connect', broadcast_connect), \
                redirect_stdout(out):
            result = scanner.devices(verbose=verbose, byID=True, tuyadevices=rows, **kwargs)
        return result, out.getvalue(), polled

    # --- defaults and plumbing ---

    def test_library_configured_poll_defaults_are_opt_in(self):
        import inspect
        from tinytuya import scanner, wizard

        for function in (tinytuya.deviceScan, tinytuya.scan, scanner.devices,
                         scanner.scan, scanner.poll_and_display,
                         scanner.alldevices, wizard.wizard):
            with self.subTest(function=function.__name__):
                self.assertIs(inspect.signature(function).parameters[
                    'poll_configured'].default, False)
        with patch.object(scanner, 'devices', return_value={}) as devices:
            tinytuya.deviceScan()
            self.assertIs(devices.call_args[1]['poll_configured'], False)
            tinytuya.deviceScan(poll_configured=True)
            self.assertIs(devices.call_args[1]['poll_configured'], True)
        with patch.object(scanner, 'scan') as scan:
            tinytuya.scan()
            self.assertIs(scan.call_args[1]['poll_configured'], False)
            tinytuya.scan(poll_configured=True)
            self.assertIs(scan.call_args[1]['poll_configured'], True)

    def test_interactive_cli_explicitly_enables_configured_polling(self):
        import runpy
        import sys
        from tinytuya import scanner, wizard

        for command, module, target in (('scan', scanner, 'scan'),
                                        ('devices', scanner, 'alldevices'),
                                        ('wizard', wizard, 'wizard')):
            for flag in ([], ['-no-poll-configured']):
                with self.subTest(command=command, flag=flag), \
                        patch.object(sys, 'argv', ['tinytuya', command] + flag), \
                        patch.object(module, target) as run:
                    runpy.run_module('tinytuya', run_name='__main__')
                    self.assertIs(run.call_args[1]['poll_configured'], not bool(flag))

    def test_wizard_forwards_discover_to_poll_and_display(self):
        import io
        import os
        import runpy
        import sys
        import tempfile
        from contextlib import redirect_stdout
        from tinytuya import scanner, wizard

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(wizard, 'DEVICEFILE', os.path.join(tmpdir, 'devices.json')), \
                    patch.object(wizard, 'CONFIGFILE', os.path.join(tmpdir, 'tinytuya.json')), \
                    patch.object(wizard, 'SNAPSHOTFILE', os.path.join(tmpdir, 'snapshot.json')), \
                    patch.object(scanner, 'SNAPSHOTFILE', os.path.join(tmpdir, 'snapshot.json')):
                for discover in (True, False):
                    with self.subTest(discover=discover), \
                            patch.object(scanner, 'poll_and_display', return_value=[]) as poll, \
                            redirect_stdout(io.StringIO()):
                        wizard.wizard(color=False, nocloud=True, assume_yes=True, discover=discover)
                        poll.assert_called_once()
                        self.assertIs(poll.call_args[1]['discover'], discover)

        for flag in ([], ['-no-broadcasts']):
            with self.subTest(flag=flag), \
                    patch.object(sys, 'argv', ['tinytuya', 'wizard'] + flag), \
                    patch.object(wizard, 'wizard') as run:
                runpy.run_module('tinytuya', run_name='__main__')
                self.assertIs(run.call_args[1]['discover'], not bool(flag))

    def test_wizard_handles_non_string_cloud_errors(self):
        import io
        import os
        import tempfile
        from contextlib import redirect_stdout
        from tinytuya import wizard

        creds = {
            'apiKey': 'abcdefghijklmnop1234',
            'apiSecret': '0123456789abcdef0123456789abcdef',
            'apiRegion': 'us',
            'apiDeviceID': '0123456789abcdef',
        }
        cases = (
            ('cloud_error_payload_none', {'Error': 'Auth failed', 'Err': '913', 'Payload': None}, [], 'Check API Key and Secret', 'Auth failed', False),
            ('cloud_error_payload_dict', {'Error': 'Err', 'Err': '913', 'Payload': {'code': 1010, 'msg': 'permission deny'}}, [], 'Check API Key and Secret', 'permission deny', True),
            ('cloud_error_non_dict', 500, [], 'Check API Key and Secret', '500', False),
            ('devices_payload_none', None, {'Error': 'Fetch failed', 'Err': '913', 'Payload': None}, 'Check DeviceID and Region', 'Fetch failed', False),
            ('devices_payload_dict', None, {'Error': 'Err', 'Err': '913', 'Payload': {'code': 1010, 'msg': 'permission deny'}}, 'Check DeviceID and Region', 'permission deny', True),
            ('devices_none', None, None, 'Check DeviceID and Region', 'Unknown Error', False),
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(wizard, 'DEVICEFILE', os.path.join(tmpdir, 'devices.json')), \
                    patch.object(wizard, 'CONFIGFILE', os.path.join(tmpdir, 'tinytuya.json')), \
                    patch.object(wizard, 'SNAPSHOTFILE', os.path.join(tmpdir, 'snapshot.json')):
                for name, cloud_err, devices_ret, expected_tail, expected_msg, expect_hint in cases:
                    with self.subTest(case=name):
                        mock_cloud = MagicMock()
                        mock_cloud.error = cloud_err
                        mock_cloud.getdevices.return_value = devices_ret
                        out = io.StringIO()
                        with patch.object(tinytuya, 'Cloud', return_value=mock_cloud), \
                                redirect_stdout(out):
                            wizard.wizard(color=False, assume_yes=True, credentials=creds)
                        text = out.getvalue()
                        self.assertIn('Error from Tuya server:', text)
                        self.assertIn(expected_msg, text)
                        self.assertIn(expected_tail, text)
                        if expect_hint:
                            self.assertIn('Hint:', text)
                        else:
                            self.assertNotIn('Hint:', text)

    def test_off_by_default_and_requires_poll(self):
        for kwargs in ({'poll_configured': False}, {'poll': False}):
            with self.subTest(**kwargs):
                result, _, polled = self._scan([self._row()], **kwargs)
                self.assertEqual(polled, [])
                self.assertEqual(result, {})

    # --- results ---

    def test_found_device_is_reported_as_configured(self):
        result, _, polled = self._scan([self._row()])
        self.assertEqual(polled, ['192.0.2.10'])
        dev = result[self.DEV_ID]
        self.assertEqual(dev['origin'], 'configured')
        self.assertEqual(dev['ip'], '192.0.2.10')
        self.assertEqual(dev['dps'], {'dps': {'1': True}})
        self.assertEqual(dev['productKey'], 'testproduct')

    def test_verbose_output_shows_phase_label_and_key(self):
        _, out, _ = self._scan([self._row()], verbose=True)
        self.assertIn('Polling 1 devices.json IPs not heard by broadcast', out)
        self.assertIn('[Configured IP]', out)
        # local keys are shown on purpose, like every other scan result
        self.assertIn(LOCAL_KEY, out)
        self.assertIn('Configured IPs: 1 found, 0 not found', out)
        self.assertIn('Broadcasted: 0', out)

    def test_unanswered_row_is_left_out_and_listed(self):
        result, out, polled = self._scan([self._row(name='Old Plug')], outcomes={'192.0.2.10': False}, verbose=True)
        self.assertEqual(polled, ['192.0.2.10'])
        self.assertEqual(result, {})
        self.assertIn('Configured IPs: 0 found, 1 not found', out)
        self.assertIn('Old Plug (192.0.2.10: No response)', out)
        self.assertIn('Not found at saved IP (offline, moved, or key or version changed)', out)

    def test_caller_rows_are_not_mutated(self):
        row = self._row()
        before = dict(row)
        self._scan([row])
        self.assertEqual(row, before)

    def test_configured_pass_runs_when_window_closes_at_end_of_loop(self):
        # the UDP window closes during the slow discovery send at the end of a loop pass;
        # the scan must still go round once more to run the configured-IP pass
        result, _, polled = self._scan([self._row()], discover=True, scantime=6.6, slow_discovery=True)
        self.assertEqual(polled, ['192.0.2.10'])
        self.assertIn(self.DEV_ID, result)

    # --- broadcast precedence ---

    def test_device_heard_by_broadcast_is_not_polled_again(self):
        for bcast_ip in ('192.0.2.10', '192.0.2.99'):  # same IP, and moved to a new IP
            with self.subTest(bcast_ip=bcast_ip):
                payload = {'gwId': self.DEV_ID, 'ip': bcast_ip, 'version': '3.5', 'productKey': 'p'}
                result, _, polled = self._scan([self._row()], broadcasts=[(0.5, payload)],
                                               discover=True, scantime=2)
                self.assertEqual(polled, [])
                self.assertEqual(result[self.DEV_ID]['origin'], 'broadcast')
                self.assertEqual(result[self.DEV_ID]['ip'], bcast_ip)

    def test_late_broadcast_replaces_in_flight_configured_poll(self):
        payload = {'gwId': self.DEV_ID, 'ip': '192.0.2.10', 'version': '3.5', 'productKey': 'p'}
        # the UDP window is 2s, so the broadcast at 3s lands while the configured poll is in flight
        result, out, polled = self._scan([self._row()], outcomes={'192.0.2.10': 'inflight'},
                                         broadcasts=[(3, payload)], discover=True, scantime=2, verbose=True)
        self.assertEqual(polled, ['192.0.2.10'])
        self.assertEqual(result[self.DEV_ID]['origin'], 'broadcast')
        # the aborted configured poll is neither a result nor reported as not found
        self.assertIn('Configured IPs: 0 found, 0 not found', out)
        self.assertIn('Aborting configured-IP poll for device 192.0.2.10', out)

    def test_late_broadcast_suppresses_printed_configured_result(self):
        # this row's poll finishes at once, but another one keeps the scan running until the
        # broadcast for the same device lands; only the broadcast may be shown
        other = self._row(ip='192.0.2.20', id='zyxwvutsrqponmlkjihg')
        payload = {'gwId': self.DEV_ID, 'ip': '192.0.2.10', 'version': '3.5', 'productKey': 'p'}
        result, out, polled = self._scan([self._row(), other], outcomes={'192.0.2.20': 'inflight'},
                                         broadcasts=[(3, payload)], discover=True, scantime=2, verbose=True)
        self.assertEqual(sorted(polled), ['192.0.2.10', '192.0.2.20'])
        self.assertEqual(result[self.DEV_ID]['origin'], 'broadcast')
        self.assertNotIn('[Configured IP]', out)

    def test_late_broadcast_of_pending_id_at_new_ip_skips_its_poll(self):
        # one poll at a time: the second row is still pending when its ID is announced at a new IP
        from tinytuya import scanner
        other = self._row(ip='192.0.2.20', id='zyxwvutsrqponmlkjihg')
        payload = {'gwId': self.DEV_ID, 'ip': '192.0.2.99', 'version': '3.5', 'productKey': 'p'}
        with patch.object(scanner, 'max_parallel', 1):
            result, _, polled = self._scan([other, self._row()], outcomes={'192.0.2.20': 'inflight'},
                                           broadcasts=[(3, payload)], discover=True, scantime=2)
        self.assertEqual(polled, ['192.0.2.20'])
        self.assertEqual(result[self.DEV_ID]['ip'], '192.0.2.99')

    def test_plan_skips_ids_heard_at_other_ips(self):
        # a device that moved is heard at its new IP (by broadcast or force-scan), not polled at the old one
        from types import SimpleNamespace
        from tinytuya import scanner
        moved = self._row(ip='192.0.2.10')
        scanned = self._row(ip='192.0.2.20', id='zyxwvutsrqponmlkjihg')
        silent = self._row(ip='192.0.2.30', id='silentsilentsilentsi')
        heard = lambda gwid, found=True: SimpleNamespace(deviceinfo={'gwId': gwid}, found=found)
        configured = scanner._ConfiguredPass(True, [moved, scanned, silent], {}, [])
        ips = configured.plan({'192.0.2.99': heard(self.DEV_ID)},
                              {'192.0.2.98': heard('zyxwvutsrqponmlkjihg'), '192.0.2.97': heard('silentsilentsilentsi', False)},
                              None)
        self.assertEqual(ips, ['192.0.2.30'])
        self.assertFalse(configured.waiting)

    def test_keyless_row_keeps_its_name_for_a_broadcast(self):
        # regression guard: a broadcast device whose devices.json row has no key is
        # "Missing Local Key", not "Unknown"
        row = {'id': self.DEV_ID, 'key': '', 'name': 'Keyless Lamp'}
        payload = {'gwId': self.DEV_ID, 'ip': '192.0.2.11', 'version': '3.3', 'productKey': 'p'}
        result, out, polled = self._scan([row], broadcasts=[(0.5, payload)], discover=True,
                                         scantime=2, verbose=True)
        self.assertEqual(polled, [])
        self.assertEqual(result[self.DEV_ID]['name'], 'Keyless Lamp')
        self.assertIn('Missing Local Key: 1', out)
        self.assertNotIn('Unknown Devices', out)

    # --- interaction with wantids / wantips / maxdevices ---

    def test_configured_find_satisfies_wanted_ids(self):
        result, out, _ = self._scan([self._row()], wantids=[self.DEV_ID], verbose=True)
        self.assertIn(self.DEV_ID, result)
        self.assertNotIn('Did not find', out)

    def test_wanted_ips_are_left_to_the_force_scan(self):
        from tinytuya import scanner
        rows = [self._row(), self._row(ip='192.0.2.20', id='zzzzzzzzzzzzzzzzzzzz')]
        candidates = scanner._configured_candidates(rows, set(), set(), skip_ips=['192.0.2.10'])
        self.assertEqual(list(candidates), ['192.0.2.20'])

    def test_maxdevices_caps_configured_results(self):
        rows = [self._row(), self._row(ip='192.0.2.20', id='zzzzzzzzzzzzzzzzzzzz')]
        result, _, polled = self._scan(rows, maxdevices=1)
        self.assertEqual(len(polled), 2)
        self.assertEqual(len(result), 1)

    # --- row validation ---

    def test_only_complete_top_level_rows_are_polled(self):
        from tinytuya import scanner
        good = self._row()
        self.assertIsNotNone(scanner._configured_device_info(good))
        bad_rows = (
            None, 'row', [],
            dict(good, key=''), dict(good, key=None), dict(good, key=123),
            dict(good, id=''), dict(good, id=['x']),
            dict(good, ip=''), dict(good, ip='not-an-ip'), dict(good, ip='2001:db8::40'),
            dict(good, ip='0.0.0.0'), dict(good, ip='224.0.0.1'),
            dict(good, version=''), dict(good, version='3.0'), dict(good, version='3.6'), dict(good, version='x'),
            dict(good, sub=True), dict(good, node_id='a1'), dict(good, parent='gateway01'),
        )
        for row in bad_rows:
            with self.subTest(row=row):
                self.assertIsNone(scanner._configured_device_info(row))

    def test_version_is_normalized(self):
        from tinytuya import scanner
        for version in ('3.3', '3.30', 3.3):
            with self.subTest(version=version):
                self.assertEqual(scanner._configured_device_info(self._row(version=version))['version'], '3.3')

    def test_first_row_wins_for_duplicate_ip_or_id(self):
        from tinytuya import scanner
        rows = [self._row(name='first'),
                self._row(name='same ip', id='yyyyyyyyyyyyyyyyyyyy'),
                self._row(name='same id', ip='192.0.2.30')]
        candidates = scanner._configured_candidates(rows, set(), set())
        self.assertEqual([info['name'] for info in candidates.values()], ['first'])

    # --- ConfiguredDevice ---

    def _configured_device(self):
        from tinytuya import scanner
        options = {'connect_timeout': 3, 'data_timeout': 3, 'termcolors': MagicMock(),
                   'verbose': False, 'retries': 2, 'tuyadevices': [], 'keylist': []}
        info = scanner._configured_device_info(self._row())
        return scanner.ConfiguredDevice(info['ip'], info, options, False)

    def test_single_connect_attempt(self):
        dev = self._configured_device()
        self.assertEqual(dev.retries, 0)
        dev.timeout()  # first timeout is final
        self.assertTrue(dev.remove)
        self.assertFalse(dev.found)

    def test_found_only_on_decoded_status(self):
        for finished, dps, err, expected in ((True, {'dps': {'1': True}}, '', True),
                                             (True, None, 'Unable to poll', False),
                                             (False, None, 'No response', False)):
            with self.subTest(finished=finished, err=err):
                dev = self._configured_device()
                dev.finished = finished
                dev.deviceinfo['dps'] = dps
                dev.deviceinfo['err'] = err
                dev.close()
                self.assertIs(dev.found, expected)

class TestServerStaticFiles(unittest.TestCase):
    """server/server.py get_static() must only serve files inside the web folder."""

    @classmethod
    def setUpClass(cls):
        # compile just get_static(): importing server.py loads devices.json and installs signal handlers
        import ast, os
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'server', 'server.py')
        tree = ast.parse(open(path, encoding='utf-8').read())
        func = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'get_static')
        cls.code = compile(ast.Module(body=[func], type_ignores=[]), path, 'exec')
        cls.get_static = staticmethod(cls.load(os))

    @classmethod
    def load(cls, os_module):
        """get_static() bound to os_module, so it can run with Windows path rules too."""
        namespace = {'os': os_module}
        exec(cls.code, namespace)
        return namespace['get_static']

    def setUp(self):
        import os, tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.web = os.path.join(self.tmp.name, 'web')
        os.makedirs(os.path.join(self.web, 'css'))
        for name, body in (('web/index.html', b'<html>'), ('web/css/site.css', b'body{}'), ('tinytuya.json', b'{"apiSecret": "s"}')):
            with open(os.path.join(self.tmp.name, name), 'wb') as f:
                f.write(body)

    def test_serves_files_in_the_web_folder(self):
        self.assertEqual(self.get_static(self.web, '/'), (b'<html>', 'text/html'))
        self.assertEqual(self.get_static(self.web, '/index.html?v=2'), (b'<html>', 'text/html'))
        self.assertEqual(self.get_static(self.web, '/css/site.css'), (b'body{}', 'text/css'))
        self.assertEqual(self.get_static(self.web, '/missing.js'), (None, None))
        self.assertEqual(self.get_static(self.web, '/css'), (None, None))  # a directory is not a file

    def test_refuses_paths_outside_the_web_folder(self):
        import os
        for path in ('/../tinytuya.json', '/css/../../tinytuya.json', '//' + os.path.join(self.tmp.name, 'tinytuya.json').lstrip('/'),
                     '//etc/passwd', '/' + os.path.join(self.tmp.name, 'tinytuya.json')):
            with self.subTest(path=path):
                self.assertEqual(self.get_static(self.web, path), (None, None))

    def test_refuses_another_windows_drive_without_raising(self):
        # on Windows, "D:/..." replaces web_root; os.path.commonpath() would raise ValueError here
        import ntpath, types
        win_get_static = self.load(types.SimpleNamespace(path=ntpath, sep='\\'))
        for path in ('/D:/secret.txt', '//D:/secret.txt', '/C:/Windows/win.ini', '/../tinytuya.json'):
            with self.subTest(path=path):
                self.assertEqual(win_get_static('C:\\tinytuya\\server\\web', path), (None, None))

    def test_refuses_an_embedded_nul_without_raising(self):
        # BaseHTTPRequestHandler passes a raw NUL through; realpath() would raise ValueError
        self.assertEqual(self.get_static(self.web, '/index.html\x00.js'), (None, None))

    def test_refuses_a_sibling_folder_with_the_same_prefix(self):
        # "web2" starts with "web"; the check must compare whole path components
        import os
        os.makedirs(os.path.join(self.tmp.name, 'web2'))
        with open(os.path.join(self.tmp.name, 'web2', 'x.html'), 'wb') as f:
            f.write(b'no')
        self.assertEqual(self.get_static(self.web, '/../web2/x.html'), (None, None))

    def test_refuses_a_symlink_that_leaves_the_web_folder(self):
        import os
        os.symlink(os.path.join(self.tmp.name, 'tinytuya.json'), os.path.join(self.web, 'creds.json'))
        self.assertEqual(self.get_static(self.web, '/creds.json'), (None, None))


class TestServerDevicesLock(unittest.TestCase):
    """server/server.py must protect deviceslist and tuyadevices with _devices_lock
    and never hold the lock across blocking network I/O."""

    @classmethod
    def setUpClass(cls):
        import ast, os
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'server', 'server.py')
        with open(path, encoding='utf-8') as f:
            tree = ast.parse(f.read())
        wanted_funcs = {
            'tuyaLookup', 'isRegistered', 'deviceError', 'appenddevice',
            'offlineDevices', 'formatreturn', 'tuyaSaveJson',
            'tuyaCloudRefresh', 'getDeviceIdByName', '_resolve_device',
        }
        nodes = []
        for n in tree.body:
            if isinstance(n, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == '_devices_lock' for t in n.targets
            ):
                nodes.append(n)
            elif isinstance(n, ast.FunctionDef) and n.name in wanted_funcs:
                nodes.append(n)
            elif isinstance(n, ast.ClassDef) and n.name == 'handler':
                nodes.append(n)
        cls.code = compile(ast.Module(body=nodes, type_ignores=[]), path, 'exec')

    def _make_ns(self, devicefile='devices.json'):
        import io, json, logging, os, threading, time, urllib.parse
        from http.server import BaseHTTPRequestHandler
        ns = {
            'threading': threading,
            'json': json,
            'urllib': urllib,
            'time': time,
            'os': os,
            'log': logging.getLogger('tinytuya.test.server'),
            'tinytuya': tinytuya,
            'BaseHTTPRequestHandler': BaseHTTPRequestHandler,
            'HAS_PSUTIL': False,
            'SAVEDEVICEFILE': True,
            'DEVICEFILE': devicefile,
            'RETRYTIME': 30,
            'tuyadevices': [],
            'deviceslist': {},
            'newdevices': [],
            'retrydevices': {},
            'retrytimer': 0,
            'cloudconfig': {'apiKey': 'k', 'apiSecret': 's', 'apiRegion': 'us', 'apiDeviceID': 'd'},
            'forcescan': False,
            'forcescandone': True,
            'cloudsync': False,
            'cloudsyncdone': True,
            'cloudsyncerror': None,
            'API_KEY': '',
            'cloudcreds': True,
            'running': True,
            'serverstats': {'gets': 0, 'errors': 0, 'timeout': 0, 'api': {}},
            'get_static': lambda root, p: (None, None),
            'web_root': '',
            'print': lambda *a, **kw: None,
        }
        exec(self.code, ns)
        return ns

    def _run_get(self, ns, path):
        import io
        h = ns['handler'].__new__(ns['handler'])
        h.path = path
        h.wfile = io.BytesIO()
        h.send_response = MagicMock()
        h.send_header = MagicMock()
        h.end_headers = MagicMock()
        h.do_GET()
        return h.wfile.getvalue().decode('utf-8')

    def _can_acquire_from_other_thread(self, lock):
        import threading
        result = [False]
        def probe():
            acquired = lock.acquire(blocking=False)
            if acquired:
                lock.release()
            result[0] = acquired
        t = threading.Thread(target=probe)
        t.start()
        t.join(timeout=2.0)
        return result[0]

    def test_concurrent_reads_and_mutations_no_runtime_error(self):
        import json, os, tempfile, threading
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        devfile = os.path.join(tmp.name, 'devices.json')
        ns = self._make_ns(devicefile=devfile)
        errors = []
        stop = threading.Event()

        def writer():
            try:
                i = 0
                while not stop.is_set():
                    dev_id = 'dev_%d' % (i % 40)
                    ns['appenddevice']({'id': dev_id, 'name': 'Plug %d' % i, 'ip': '192.0.2.1', 'key': 'k', 'version': '3.3'}, ns['deviceslist'])
                    with ns['_devices_lock']:
                        if i % 3 == 0 and len(ns['deviceslist']) > 10:
                            k = next(iter(ns['deviceslist']))
                            del ns['deviceslist'][k]
                        ns['tuyadevices'] = [{'id': 'reg_%d' % (j % 20), 'name': 'Reg %d' % j, 'key': 'k', 'mac': 'aa:bb'} for j in range(15)]
                    i += 1
            except Exception as exc:
                errors.append(exc)

        def reader():
            try:
                while not stop.is_set():
                    ns['tuyaLookup']('reg_1')
                    ns['isRegistered']('reg_1')
                    ns['offlineDevices']()
                    ns['getDeviceIdByName']('Plug 1')
                    ns['tuyaSaveJson']()
                    body = self._run_get(ns, '/devices')
                    json.loads(body)
                    self._run_get(ns, '/numdevices')
                    self._run_get(ns, '/offline')
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=writer) for _ in range(2)] + [threading.Thread(target=reader) for _ in range(3)]
        for t in threads:
            t.start()
        stop.wait(0.3)
        stop.set()
        for t in threads:
            t.join(timeout=5.0)
        self.assertEqual(errors, [])

    def test_lock_not_held_across_cloud_getdevices_io(self):
        import os, tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ns = self._make_ns(devicefile=os.path.join(tmp.name, 'devices.json'))
        ns['tuyadevices'] = [{'id': 'old1', 'name': 'Old', 'key': 'k'}]
        lock_free_during_io = [False]

        class FakeCloud:
            error = None
            def __init__(self, **kwargs):
                pass
            def getdevices(self, verbose=False, oldlist=None, include_map=True):
                lock_free_during_io[0] = self_outer._can_acquire_from_other_thread(ns['_devices_lock'])
                return [{'id': 'new1', 'name': 'New', 'key': 'k2'}]

        self_outer = self
        with patch.object(tinytuya, 'Cloud', FakeCloud):
            res = ns['tuyaCloudRefresh']()

        self.assertTrue(lock_free_during_io[0], '_devices_lock must not be held during cloud.getdevices()')
        self.assertEqual(res, {'devices': [{'id': 'new1', 'name': 'New', 'key': 'k2'}]})
        self.assertEqual(ns['tuyadevices'], [{'id': 'new1', 'name': 'New', 'key': 'k2'}])

    def test_denied_cloud_sync_keeps_the_saved_devices(self):
        import json, os, tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        devfile = os.path.join(tmp.name, 'devices.json')
        devices = [{'id': 'dev1', 'name': 'Lamp', 'key': 'k1'}]
        with open(devfile, 'w') as f:
            json.dump(devices, f)
        ns = self._make_ns(devicefile=devfile)
        ns['tuyadevices'] = list(devices)
        denied = {'Error': 'Error Response from Tuya Cloud', 'Err': '913', 'Payload': 'permission deny'}
        cloud = MagicMock(return_value=MagicMock(error=None, getdevices=MagicMock(return_value=denied)))
        with patch.object(tinytuya, 'Cloud', cloud):
            self.assertEqual(ns['tuyaCloudRefresh'](), denied)
        self.assertEqual(ns['tuyadevices'], devices)
        with open(devfile) as f:
            self.assertEqual(json.load(f), devices)
        self.assertEqual(ns['cloudsyncerror'], 'Error Response from Tuya Cloud: permission deny')
        cloud.return_value.getdevices.return_value = devices
        with patch.object(tinytuya, 'Cloud', cloud):
            ns['tuyaCloudRefresh']()
        self.assertIsNone(ns['cloudsyncerror'])

    def test_lock_not_held_across_device_status_and_set_value_io(self):
        import json
        ns = self._make_ns()
        ns['deviceslist']['dev1'] = {'id': 'dev1', 'name': 'Lamp', 'ip': '192.0.2.10', 'key': '0123456789abcdef', 'version': '3.3'}
        ns['tuyadevices'] = [{'id': 'dev1', 'name': 'Lamp', 'key': '0123456789abcdef', 'mapping': {'1': {'code': 'switch_1'}}}]
        lock_states = {}
        self_outer = self

        class FakeOutlet:
            def __init__(self, dev_id, ip, key):
                pass
            def set_version(self, v):
                pass
            def status(self):
                lock_states['status'] = self_outer._can_acquire_from_other_thread(ns['_devices_lock'])
                return {'dps': {'1': True}}
            def set_value(self, k, v, nowait=True):
                lock_states['set_value'] = self_outer._can_acquire_from_other_thread(ns['_devices_lock'])
                return {'ok': True}
            def close(self):
                pass

        with patch.object(tinytuya, 'OutletDevice', FakeOutlet):
            status_body = json.loads(self._run_get(ns, '/status/dev1'))
            set_body = json.loads(self._run_get(ns, '/set/dev1/switch_1/true'))

        self.assertTrue(lock_states.get('status'), '_devices_lock must not be held during d.status()')
        self.assertTrue(lock_states.get('set_value'), '_devices_lock must not be held during d.set_value()')
        self.assertEqual(status_body['dps'], {'1': True})
        self.assertEqual(status_body['dps_mapping'], {'1': {'code': 'switch_1'}})
        self.assertEqual(set_body, {'ok': True})

    def test_handler_device_lookup_by_name_and_numdevices(self):
        import json
        ns = self._make_ns()
        ns['deviceslist']['dev1'] = {'id': 'dev1', 'name': 'Desk Lamp', 'ip': '192.0.2.10', 'key': '0123456789abcdef', 'version': '3.3'}
        ns['tuyadevices'] = [{'id': 'dev1', 'name': 'Desk Lamp', 'key': '0123456789abcdef'}, {'id': 'dev2', 'name': 'Offline', 'key': 'k2'}]

        dev_resp = json.loads(self._run_get(ns, '/device/Desk%20Lamp'))
        num_resp = json.loads(self._run_get(ns, '/numdevices'))

        self.assertEqual(dev_resp['id'], 'dev1')
        self.assertEqual(num_resp['found'], 1)
        self.assertEqual(num_resp['registered'], 2)


class TestServerListenHostAndAuth(unittest.TestCase):
    """server/server.py LISTEN_HOST binding and optional API_KEY authentication."""

    @classmethod
    def setUpClass(cls):
        import ast, os
        cls.server_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'server', 'server.py')
        cls.tree = ast.parse(open(cls.server_path, encoding='utf-8').read())

    def _load_env_vars(self, env_dict):
        import ast
        assigns = [
            n for n in self.tree.body
            if isinstance(n, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id in ('LISTEN_HOST', 'API_KEY') for t in n.targets)
        ]
        code = compile(ast.Module(body=assigns, type_ignores=[]), self.server_path, 'exec')
        ns = {'os': type('FakeOS', (), {'getenv': staticmethod(lambda k, d=None: env_dict.get(k, d))})}
        exec(code, ns)
        return ns['LISTEN_HOST'], ns['API_KEY']

    def _load_handler_and_api(self, listen_host='', api_key='', web_root=''):
        import ast, hmac, json, os, logging, threading
        from http.server import BaseHTTPRequestHandler
        nodes = [
            n for n in self.tree.body
            if (isinstance(n, ast.FunctionDef) and n.name in ('get_static', 'api'))
            or (isinstance(n, ast.ClassDef) and n.name == 'handler')
        ]
        code = compile(ast.Module(body=nodes, type_ignores=[]), self.server_path, 'exec')
        ns = {
            'os': os,
            'json': json,
            'hmac': hmac,
            'BaseHTTPRequestHandler': BaseHTTPRequestHandler,
            'LISTEN_HOST': listen_host,
            'API_KEY': api_key,
            'web_root': web_root,
            'deviceslist': {'dev1': {'name': 'Plug'}},
            'serverstats': {'errors': 0, 'gets': 0},
            'running': False,
            'log': logging.getLogger('test.server'),
            'retrytimer': 0,
            'retrydevices': {},
            'cloudconfig': {},
            'forcescan': False,
            'forcescandone': False,
            'cloudcreds': False,
            'cloudsync': False,
            'cloudsyncdone': False,
            'cloudsyncerror': None,
            '_devices_lock': threading.RLock(),
            'tuyadevices': [],
            'newdevices': [],
        }
        exec(code, ns)
        return ns

    def _invoke(self, ns, method, path, headers=None):
        import io
        from email.message import Message
        h_cls = ns['handler']
        h = h_cls.__new__(h_cls)
        h.path = path
        msg = Message()
        for k, v in (headers or {}).items():
            msg[k] = v
        h.headers = msg
        h.wfile = io.BytesIO()
        status = []
        resp_headers = {}
        h.send_response = lambda code: status.append(code)
        h.send_header = lambda k, v: resp_headers.__setitem__(k, v)
        h.end_headers = lambda: None
        getattr(h, method)()
        return status[0], resp_headers, h.wfile.getvalue()

    def test_env_defaults_and_overrides(self):
        self.assertEqual(self._load_env_vars({}), ('', ''))
        self.assertEqual(self._load_env_vars({'LISTEN_HOST': '127.0.0.1', 'TINYTUYA_API_KEY': 'k1'}), ('127.0.0.1', 'k1'))

    def test_api_passes_listen_host_to_threading_http_server(self):
        import io
        from contextlib import redirect_stdout
        bound = []

        class FakeServer:
            def __init__(self, addr, req_handler):
                bound.append((addr, req_handler))
            def __enter__(self):
                return self
            def __exit__(self, exc_type, exc_val, exc_tb):
                return False

        ns = self._load_handler_and_api(listen_host='127.0.0.1')
        ns['ThreadingHTTPServer'] = FakeServer
        with redirect_stdout(io.StringIO()):
            ns['api'](8888)
        self.assertEqual(bound, [(('127.0.0.1', 8888), ns['handler'])])

    def test_api_explains_an_address_it_cannot_listen_on(self):
        import io
        from contextlib import redirect_stdout
        ns = self._load_handler_and_api(listen_host='192.0.2.1')
        ns['ThreadingHTTPServer'] = MagicMock(side_effect=OSError(99, 'Cannot assign requested address'))
        out = io.StringIO()
        with redirect_stdout(out):
            ns['api'](8888)
        self.assertIn('Unable to listen on 192.0.2.1:8888', out.getvalue())
        self.assertIn('LISTEN_HOST', out.getvalue())

    def test_auth_disabled_when_api_key_empty(self):
        import json
        ns = self._load_handler_and_api(api_key='')
        code, _, body = self._invoke(ns, 'do_GET', '/devices')
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body.decode('utf-8')), {'dev1': {'name': 'Plug'}})
        code, _, _ = self._invoke(ns, 'do_POST', '/')
        self.assertEqual(code, 200)

    def test_auth_enforced_when_api_key_set(self):
        import json, os, tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            with open(os.path.join(tmpdir, 'index.html'), 'wb') as f:
                f.write(b'<html>ui</html>')
            ns = self._load_handler_and_api(api_key='secret-key', web_root=tmpdir)

            # Unauthenticated API GET and POST return 401 and do not touch stats
            for method, path in (('do_GET', '/devices'), ('do_POST', '/')):
                code, _, body = self._invoke(ns, method, path)
                self.assertEqual(code, 401)
                self.assertIn('API key required', json.loads(body.decode('utf-8'))['Error'])
            self.assertEqual(ns['serverstats']['gets'], 0)

            # Wrong credentials return 401
            for hdrs in ({'Authorization': 'Bearer wrong'}, {'X-API-Key': 'wrong'}):
                code, _, body = self._invoke(ns, 'do_GET', '/devices', hdrs)
                self.assertEqual(code, 401)
                self.assertIn('API key required', json.loads(body.decode('utf-8'))['Error'])

            # Valid Bearer or X-API-Key succeeds on GET and POST
            for hdrs in ({'Authorization': 'Bearer secret-key'}, {'X-API-Key': 'secret-key'}):
                code, _, body = self._invoke(ns, 'do_GET', '/devices', hdrs)
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body.decode('utf-8')), {'dev1': {'name': 'Plug'}})
                code, _, _ = self._invoke(ns, 'do_POST', '/', hdrs)
                self.assertEqual(code, 200)

            # Static web UI root remains accessible without auth
            code, hdrs, body = self._invoke(ns, 'do_GET', '/')
            self.assertEqual(code, 200)
            self.assertEqual(hdrs.get('Content-type'), 'text/html')
            self.assertEqual(body, b'<html>ui</html>')


class TestScannerRobustness(unittest.TestCase):
    """scanner.devices() must not crash on malformed devices.json rows or an early
    Ctrl-C, and must not dispatch events for a socket a device has replaced."""

    DEV_ID = 'abcdefghijklmnopqrst'

    def _run(self, rows, select_fn=None, sleep_fn=None, payload=None, **kwargs):
        import io
        from contextlib import redirect_stdout
        from tinytuya import scanner

        udp, tcp = MagicMock(), MagicMock()  # UDP listeners, and the TCP socket a polled device opens
        if payload:
            udp.recvfrom.return_value = (b'packet', (payload['ip'], scanner.UDPPORT))
        delivered = []

        def default_select(read_socks, write_socks, error_socks, timeout):
            if payload and not delivered and read_socks:
                delivered.append(True)
                return ([read_socks[0]], [], [])
            return ([], [], [])

        out = io.StringIO()
        with patch.object(scanner.socket, 'socket', side_effect=lambda *a, **k: tcp if a[1:2] == (scanner.socket.SOCK_STREAM,) else udp), \
                patch.object(scanner.select, 'select', side_effect=select_fn or default_select), \
                patch.object(scanner, 'get_ip_to_broadcast', return_value={}), \
                patch.object(scanner, 'send_discovery_request'), \
                patch.object(scanner, 'save_snapshotfile'), \
                patch.object(scanner, 'DEVICEFILE', '/nonexistent/tinytuya-test-devices.json'), \
                patch.object(tinytuya, 'decrypt_udp', side_effect=lambda data: json.dumps(payload)), \
                patch.object(scanner.time, 'sleep', side_effect=sleep_fn), \
                redirect_stdout(out):
            result = scanner.devices(color=False, tuyadevices=rows, **kwargs)
        return result, out.getvalue()

    def test_malformed_rows_do_not_crash_a_scan(self):
        cases = {
            'row without key': [{'id': self.DEV_ID, 'name': 'No Key Field'}],
            'non-dict row': ['not-a-row', {'id': self.DEV_ID, 'key': '', 'name': 'ok'}],
            'row without id': [{'key': LOCAL_KEY, 'name': 'No Id'}],
        }
        for label, rows in cases.items():
            with self.subTest(label):
                result, _ = self._run(rows, verbose=True, scantime=0.1)
                self.assertEqual(result, {})

    def test_broadcast_lookup_skips_malformed_rows(self):
        rows = ['some-id-string', {'id': self.DEV_ID}]  # a non-dict row, and a row with only an id
        payload = {'gwId': self.DEV_ID, 'ip': '192.0.2.11', 'version': '3.3', 'productKey': 'p'}
        result, _ = self._run(rows, payload=payload, byID=True, scantime=0.1)
        self.assertEqual(result[self.DEV_ID]['name'], '')
        self.assertEqual(result[self.DEV_ID]['key'], '')

    def test_keyless_row_keeps_its_name(self):
        row = {'id': self.DEV_ID, 'key': '', 'name': 'Keyless Lamp'}
        payload = {'gwId': self.DEV_ID, 'ip': '192.0.2.11', 'version': '3.3', 'productKey': 'p'}
        result, out = self._run([row], payload=payload, verbose=True, byID=True, scantime=0.1)
        self.assertEqual(result[self.DEV_ID]['name'], 'Keyless Lamp')
        self.assertIn('Missing Local Key: 1', out)

    def test_force_scan_key_match_skips_malformed_rows(self):
        from types import SimpleNamespace
        from tinytuya import scanner
        rows = ['not-a-row', {'name': 'No Id', 'key': LOCAL_KEY}, {'id': self.DEV_ID, 'key': LOCAL_KEY}]
        dev = SimpleNamespace(options={'tuyadevices': rows}, deviceinfo={'key': LOCAL_KEY},
                              device=SimpleNamespace(id=None), key_found=False)
        scanner.ForceScannedDevice.found_key(dev)
        self.assertTrue(dev.key_found)
        self.assertEqual((dev.deviceinfo['id'], dev.deviceinfo['name'], dev.device.id), (self.DEV_ID, '', self.DEV_ID))

    def test_device_listing_skips_malformed_rows(self):
        import io
        from contextlib import redirect_stdout
        from tinytuya import scanner
        rows = ['not-a-row', {'key': LOCAL_KEY}, {'id': ['not', 'a', 'string'], 'key': LOCAL_KEY},
                {'id': self.DEV_ID, 'key': LOCAL_KEY}]
        with patch.object(scanner, 'devices', return_value={}) as scan, \
                patch.object(tinytuya, 'load_devicefile', return_value=rows), \
                patch.object(scanner, 'save_snapshotfile'), redirect_stdout(io.StringIO()):
            scanner.alldevices(color=False, assume_yes=True)
        self.assertEqual(scan.call_args.kwargs['wantids'], [self.DEV_ID])
        self.assertIs(scan.call_args.kwargs['tuyadevices'], rows)

    def test_unfound_device_names_the_device_now_at_its_saved_ip(self):
        # a stale saved IP that another device now answers on is named, so a key/payload error isn't misread
        import io
        from contextlib import redirect_stdout
        from tinytuya import scanner
        found = {'id': 'f' * 20, 'key': LOCAL_KEY, 'name': 'Kitchen', 'ip': '192.0.2.10'}
        rows = [found,
                {'id': 's' * 20, 'key': LOCAL_KEY, 'name': 'Stale', 'ip': '192.0.2.10'},
                {'id': 'g' * 20, 'key': LOCAL_KEY, 'name': 'Sub', 'ip': '192.0.2.10', 'parent': 'f' * 20, 'node_id': 'n1'},
                {'id': 'o' * 20, 'key': LOCAL_KEY, 'name': 'Offline', 'ip': '192.0.2.99'},
                {'id': 'u' * 20, 'key': LOCAL_KEY, 'name': 'WrongKey', 'ip': '192.0.2.20'}]
        result = {found['id']: {'gwId': found['id'], 'name': 'Kitchen', 'ip': '192.0.2.10', 'version': '3.3',
                                'key': LOCAL_KEY, 'mac': '', 'dps': {'dps': {'1': True}}},
                  # a force-scan answer it could not identify: maybe WrongKey itself, so no reassignment claim
                  '192.0.2.20': {'gwId': '', 'name': '', 'ip': '192.0.2.20', 'version': '3.3', 'key': '', 'mac': ''}}
        out = io.StringIO()
        with patch.object(scanner, 'devices', return_value=result), redirect_stdout(out):
            scanner.poll_and_display(rows, color=False)
        lines = {line.split(']')[0].strip(' ['): line for line in out.getvalue().splitlines() if line.startswith('    [')}
        self.assertTrue(lines['Stale'].endswith('No Response - saved IP now used by Kitchen (rescan or update its IP)'))
        self.assertTrue(lines['Sub'].endswith('No Response'))      # sub-devices share the gateway IP
        self.assertTrue(lines['Offline'].endswith('No Response'))  # nothing else at that IP: unchanged
        self.assertTrue(lines['WrongKey'].endswith('No Response'))  # unidentified answer at that IP: unchanged

    def _force_scanned(self, keys, ip='192.0.2.40'):
        # a ForceScannedDevice with its network calls stubbed out, ready to brute-force a v3.4 key
        from tinytuya import scanner
        term = scanner.TermColors(*tinytuya.termcolor(False))
        options = {'retries': 2, 'connect_timeout': 1, 'verbose': True, 'termcolors': term, 'tuyadevices': [],
                   'keylist': [scanner.KeyObj(k, k, kip) for k, kip in keys]}
        with patch.object(scanner.ForceScannedDevice, 'connect'):
            dev = scanner.ForceScannedDevice(ip, None, options, False)
        dev.connect = MagicMock()
        dev.step = scanner.FSCAN_INITIAL_CONNECT
        dev.retries = 2
        dev.deviceinfo['dev_type'] = 'device22'  # skip the device22 retry: go straight to v3.4 key negotiation
        return dev

    def test_force_scan_does_not_renegotiate_a_failed_key(self):
        # #581: each v3.4/3.5 key costs a connection and a session negotiation, and repeated
        # failures were reported to lock devices, so a key that failed at an IP is not retried there for an hour
        import io
        from contextlib import redirect_stdout
        from tinytuya import scanner
        keys = [('a' * 16, '192.0.2.9'), ('b' * 16, '192.0.2.40'), ('c' * 16, '')]
        now = [1000.0]
        with patch.object(scanner, '_failed_negotiations', {}), \
                patch.object(scanner.time, 'time', side_effect=lambda: now[0]), redirect_stdout(io.StringIO()) as out:
            dev = self._force_scanned(keys)
            dev.timeout()
            self.assertEqual(dev.cur_key.key, 'b' * 16)  # the key saved with this IP goes first
            tried = [dev.cur_key.key]
            while not dev.remove:
                dev.timeout(True)  # the device closed the connection: key rejected
                if dev.cur_key:
                    tried.append(dev.cur_key.key)
            self.assertEqual(tried, ['b' * 16, 'a' * 16, 'c' * 16])  # once each, no second pass of failed keys
            self.assertEqual(dev.connect.call_count, 3)

            later = self._force_scanned(keys)  # the next scan, 2 minutes later
            now[0] += 120
            later.timeout()
            self.assertTrue(later.remove)
            later.connect.assert_not_called()
            self.assertIn('Skipped: every key recently failed negotiation at this IP', out.getvalue())

            other_ip = self._force_scanned(keys, ip='192.0.2.41')  # the memory is per IP
            other_ip.timeout()
            self.assertIsNotNone(other_ip.cur_key)

            now[0] += scanner._FAILED_NEGOTIATION_TTL  # after an hour the keys are tried again
            retry = self._force_scanned(keys)
            retry.timeout()
            self.assertEqual(retry.cur_key.key, 'b' * 16)
            retry.connect.assert_called_once()

    def test_force_scan_falls_back_to_used_keys_when_unused_ones_failed_here(self):
        # with every unused key on cooldown at this IP, keys already matched elsewhere are still tried,
        # without going passive (a passive device doesn't keep the scan running for its reply)
        from tinytuya import scanner
        with patch.object(scanner, '_failed_negotiations', {}):
            dev = self._force_scanned([('a' * 16, ''), ('b' * 16, ''), ('c' * 16, '')])
            dev.options['keylist'][0].used = dev.options['keylist'][2].used = True
            scanner._record_failed_negotiation(dev.ip, 'b' * 16)
            dev.timeout()
            self.assertEqual(dev.cur_key.key, 'a' * 16)
            self.assertFalse(dev.passive)
            dev.timeout(True)  # rejected: on to the next used key
            self.assertEqual(dev.cur_key.key, 'c' * 16)
            self.assertEqual(dev.connect.call_count, 2)

    def _negotiate(self, fake):
        # one real force-scan key negotiation against `fake`: both hellos in, its reply through read_data()
        dev = self._force_scanned([(LOCAL_KEY, '')])
        dev.timeout()
        dev.device = tinytuya.OutletDevice('x' * 20, dev.ip, LOCAL_KEY, version=3.4)  # as connect() builds it
        dev.v34_connect_ok = True  # as write_data() sets once the connection is up
        sent = []
        dev.sock = MagicMock(sendall=sent.append)
        fake.connect()
        dev.v34_negotiate_sess_key_start()
        dev.sock.recv.return_value = b''.join(fake.receive_bytes(frame) for frame in sent)
        sent.clear()
        dev.read_data()
        for frame in sent:  # the client's finish step, which the fake checks
            fake.receive_bytes(frame)
        return dev

    def test_force_scan_negotiates_the_right_key_on_the_wire(self):
        # both hellos must carry the nonce the reply is checked against (a second step 1 replaced it)
        from tinytuya import scanner
        for version in (3.4, 3.5) if HAS_GCM else (3.4,):  # 3.5 needs AES-GCM
            with self.subTest(version=version), patch.object(scanner, '_failed_negotiations', {}):
                fake = FakeTuyaDevice(version)
                dev = self._negotiate(fake)
                self.assertEqual((dev.step, dev.deviceinfo['key'], dev.deviceinfo['version']),
                                 (scanner.FSCAN_FINAL_POLL, LOCAL_KEY, version))
                self.assertEqual(fake.negotiations, 1)
                self.assertEqual(scanner._failed_negotiations, {})

    def test_force_scan_records_a_rejected_negotiation(self):
        from tinytuya import scanner
        with patch.object(scanner, '_failed_negotiations', {}):
            fake = FakeTuyaDevice(3.4)
            fake.forge_hmac = True  # the device's reply doesn't prove it holds this key
            dev = self._negotiate(fake)
            self.assertNotEqual(dev.step, scanner.FSCAN_FINAL_POLL)
            self.assertEqual(list(scanner._failed_negotiations), [(dev.ip, LOCAL_KEY)])

    def test_force_scan_v31_keys_are_not_throttled(self):
        # v3.1 brute force needs no negotiation, so it neither records nor skips failed keys
        from tinytuya import scanner
        with patch.object(scanner, '_failed_negotiations', {}):
            dev = self._force_scanned([('a' * 16, ''), ('b' * 16, '')])
            scanner._record_failed_negotiation(dev.ip, 'b' * 16)
            dev.step = scanner.FSCAN_v31_BRUTE_FORCE_ACTIVE
            dev.keygen = dev._candidate_keys(include_used=False)
            dev.cur_key = next(dev.keygen)
            dev.v3x_brute_force_try_next_key()
            self.assertEqual(dev.cur_key.key, 'b' * 16)
            self.assertEqual(list(scanner._failed_negotiations), [(dev.ip, 'b' * 16)])

    def test_force_scan_connect_timeout_is_not_a_failed_negotiation(self):
        # a key is only remembered as failed when the device answered: an unreachable device is not throttled
        from tinytuya import scanner
        with patch.object(scanner, '_failed_negotiations', {}):
            dev = self._force_scanned([('a' * 16, '')])
            dev.timeout()
            for _ in range(3):
                dev.timeout()  # connect timed out
            self.assertTrue(dev.remove)
            self.assertEqual(scanner._failed_negotiations, {})

    def test_poll_send_failure_is_logged_not_printed(self):
        # a device that drops the connection mid-poll is reported as "Send Poll failed", without a traceback on stdout
        import io
        from contextlib import redirect_stdout
        from types import SimpleNamespace
        from tinytuya import scanner
        sock = MagicMock()
        sock.sendall.side_effect = BrokenPipeError(32, 'Broken pipe')
        dev = SimpleNamespace(ip='192.0.2.10', sock=sock, debug=False, deviceinfo={}, send_queue=[], write=True, read=False,
                              options={'data_timeout': 5}, get_peer=lambda: '192.0.2.10', timeout=MagicMock(),
                              device=tinytuya.Device(self.DEV_ID, '192.0.2.10', LOCAL_KEY, version=3.3))
        out = io.StringIO()
        with self.assertLogs(scanner.log, logging.DEBUG) as logs, redirect_stdout(out):
            scanner.PollDevice.write_data(dev)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(dev.deviceinfo['err'], 'Send Poll failed')
        dev.timeout.assert_called_once_with()
        self.assertTrue(any(r.exc_info and isinstance(r.exc_info[1], BrokenPipeError) for r in logs.records))
    def _force_scanned_device(self):
        from tinytuya import scanner
        options = {'connect_timeout': 3, 'data_timeout': 3, 'termcolors': scanner.TermColors(*tinytuya.termcolor(False)),
                   'verbose': False, 'retries': 2, 'tuyadevices': [], 'keylist': []}
        with patch.object(scanner.socket, 'socket', return_value=MagicMock()):
            dev = scanner.ForceScannedDevice('192.0.2.10', None, options, False)
        dev.sock.getpeername.return_value = ('192.0.2.10', 6668)
        return dev

    def test_force_scan_resends_a_queued_frame_once(self):
        # a failed first send is queued and retried on the next write event; the retry used to
        # re-encode the already-encoded bytes and crash the scan with AttributeError
        dev = self._force_scanned_device()
        dev.sock.sendall.side_effect = [BrokenPipeError(32, 'Broken pipe'), None]
        dev.write_data()
        self.assertEqual(len(dev.send_queue), 1)
        dev.write_data()
        self.assertEqual(dev.send_queue, [])
        # the retry is a fresh frame (next seqno) carrying the same command and payload
        first, retry = [mh.unpack_message(c.args[0], no_retcode=True) for c in dev.sock.sendall.call_args_list]
        self.assertEqual((retry.cmd, retry.payload, retry.crc_good), (first.cmd, first.payload, True))
        self.assertEqual(retry.seqno, first.seqno + 1)

    def test_brute_forced_key_poll_goes_through_the_guarded_write(self):
        # brute_force_found_key() also runs from timeout(), which the scan loop calls outside
        # its socket-error guard; it used to send the poll directly and abort the scan on a dropped connection
        from tinytuya import scanner
        dev = self._force_scanned_device()
        dev.cur_key = scanner.KeyObj(self.DEV_ID, LOCAL_KEY)
        dev.sock.sendall.side_effect = BrokenPipeError(32, 'Broken pipe')
        dev.brute_force_found_key()
        dev.sock.sendall.assert_not_called()
        self.assertEqual((dev.step, dev.write, dev.read, len(dev.send_queue)), (scanner.FSCAN_FINAL_POLL, True, False, 1))
        dev.sock.sendall.side_effect = None
        dev.write_data()
        sent = mh.unpack_message(dev.sock.sendall.call_args.args[0], no_retcode=True)
        self.assertEqual((sent.cmd, dev.send_queue, dev.read), (tinytuya.DP_QUERY, [], True))

    def test_poll_device_read_data_coalesced_6699_frames(self):
        # v3.5 devices can coalesce a null ACK and status reply into one recv()
        if not mh.AESCipher(LOCAL_KEY.encode('latin1')).CRYPTOLIB_HAS_GCM:
            self.skipTest("crypto backend has no GCM support")
        from tinytuya import scanner
        options = {'connect_timeout': 3, 'data_timeout': 3, 'termcolors': scanner.TermColors(*tinytuya.termcolor(False)),
                   'verbose': False, 'retries': 2, 'tuyadevices': [], 'keylist': []}
        info = {'ip': '192.0.2.10', 'id': self.DEV_ID, 'gwId': self.DEV_ID, 'key': LOCAL_KEY,
                'version': 3.5, 'productKey': 'p', 'dps': {}}
        with patch.object(scanner.socket, 'socket', return_value=MagicMock()):
            dev = scanner.PollDevice('192.0.2.10', info, options, False)
        dev.sock = MagicMock()
        dev.device = tinytuya.OutletDevice(self.DEV_ID, '192.0.2.10', LOCAL_KEY, version=3.5)
        key = dev.device.local_key
        ack_frame = mh.pack_message(
            mh.TuyaMessage(1, tinytuya.DP_QUERY, 0, b'', 0, True, mh.H.PREFIX_6699_VALUE, b'\x00' * 12),
            hmac_key=key,
        )
        status_frame = mh.pack_message(
            mh.TuyaMessage(2, tinytuya.DP_QUERY, 0, b'{"dps":{"1":true}}', 0, True, mh.H.PREFIX_6699_VALUE, b'\x01' * 12),
            hmac_key=key,
        )
        dev.sock.recv.return_value = b'\x00\xff' + ack_frame + status_frame
        dev.read_data()
        self.assertTrue(dev.finished)
        self.assertEqual(dev.deviceinfo['err'], '')
        self.assertEqual(dev.deviceinfo['dps'], {'dps': {'1': True}})

    def test_force_scan_read_data_coalesced_6699_frames(self):
        # advancing by header.total_length avoids false prefix matches inside an earlier 0x6699 frame
        if not mh.AESCipher(LOCAL_KEY.encode('latin1')).CRYPTOLIB_HAS_GCM:
            self.skipTest("crypto backend has no GCM support")
        from tinytuya import scanner
        dev = self._force_scanned_device()
        dev.deviceinfo['version'] = 3.5
        dev.device.set_version(3.5)
        dev.device.local_key = LOCAL_KEY.encode('latin1')
        dev.step = scanner.FSCAN_FINAL_POLL
        key = dev.device.local_key
        ack_frame = mh.pack_message(
            mh.TuyaMessage(1, tinytuya.DP_QUERY, 0, b'', 0, True, mh.H.PREFIX_6699_VALUE,
                           tinytuya.PREFIX_6699_BIN + b'\x00' * 8),
            hmac_key=key,
        )
        status_frame = mh.pack_message(
            mh.TuyaMessage(2, tinytuya.DP_QUERY, 0, b'{"dps":{"1":true,"2":false,"3":10}}', 0, True,
                           mh.H.PREFIX_6699_VALUE, b'\x01' * 12),
            hmac_key=key,
        )
        dev.sock.recv.return_value = ack_frame + status_frame
        dev.read_data()
        self.assertTrue(dev.remove)
        self.assertIn("Status: {'1': True, '2': False, '3': 10}", dev.message)

    def test_socket_error_times_out_the_device_not_the_scan(self):
        # e.g. a v3.4/3.5 device drops the connection during key negotiation
        from tinytuya import scanner
        dev = MagicMock(ip='192.0.2.10')
        with self.assertLogs(scanner.log, logging.DEBUG):
            scanner._handle_socket_event(dev, MagicMock(side_effect=ConnectionResetError(54, 'reset')))
        dev.timeout.assert_called_once_with()
        # anything other than a socket error is a bug and still surfaces
        with self.assertRaises(KeyError):
            scanner._handle_socket_event(dev, MagicMock(side_effect=KeyError('x')))

    def test_socket_error_in_a_device_does_not_abort_a_scan(self):
        from tinytuya import scanner
        payload = {'gwId': self.DEV_ID, 'ip': '192.0.2.11', 'version': '3.3', 'productKey': 'p'}
        rows = [{'id': self.DEV_ID, 'key': LOCAL_KEY, 'name': 'Lamp'}]
        for event in ('write_data', 'read_data'):
            calls = []

            def select(read_socks, write_socks, error_socks, timeout):
                calls.append(1)
                if len(calls) == 1 and read_socks:
                    return ([read_socks[0]], [], [])  # the broadcast
                if write_socks and len(calls) < 4:
                    dev_sock = write_socks[0]  # the polled device's TCP socket
                    return ([], [dev_sock], []) if event == 'write_data' else ([dev_sock], [], [])
                return ([], [], [])
            # the fake clock lets the device's timeout and retries play out instantly
            with self.subTest(event=event), patch.object(scanner, 'time', _FakeScanClock()), \
                    patch.object(scanner.PollDevice, event, side_effect=BrokenPipeError(32, 'Broken pipe')) as handler:
                result, _ = self._run(rows, select_fn=select, payload=payload, byID=True, scantime=0.1)
                self.assertTrue(handler.called)
                self.assertIn(self.DEV_ID, result)

    def test_interrupt_on_first_pass_does_not_raise(self):
        calls = []

        def sleep(seconds):
            calls.append(seconds)
            if len(calls) == 1:
                raise KeyboardInterrupt
        result, _ = self._run([], sleep_fn=sleep, discover=False)
        self.assertEqual(result, {})

    def test_event_for_replaced_socket_is_not_dispatched(self):
        from tinytuya import scanner
        old_sock, new_sock = MagicMock(), MagicMock()
        calls = []

        def connect(dev):
            dev.sock, dev.write, dev.read = old_sock, True, False
            dev.timeo = scanner.time.time() + 0.05
            dev.retries = 0

        def write_data(dev):
            calls.append('write')
            dev.sock = new_sock  # the device reconnected while handling this event

        def read_data(dev):
            calls.append('read')

        def select(read_socks, write_socks, error_socks, timeout):
            if old_sock in write_socks:
                return ([old_sock], [old_sock], [])
            return ([], [], [])

        snapshot = {'192.0.2.10': {'gwId': self.DEV_ID, 'version': '3.3', 'key': LOCAL_KEY, 'ip': '192.0.2.10'}}
        with patch.object(scanner.PollDevice, 'connect', connect), \
                patch.object(scanner.PollDevice, 'write_data', write_data), \
                patch.object(scanner.PollDevice, 'read_data', read_data):
            self._run([], select_fn=select, discover=False, snapshot=snapshot)
        self.assertEqual(calls, ['write'])

    def test_getmyIPaddr_closes_socket_on_connect_error(self):
        sock = MagicMock()
        sock.connect.side_effect = OSError('network unreachable')
        with patch.object(tinytuya.scanner.socket, 'socket', return_value=sock):
            with self.assertRaises(OSError):
                tinytuya.scanner.getmyIPaddr()
        sock.close.assert_called_once()

    def test_send_discovery_request_closes_socket_on_bind_error(self):
        if not tinytuya.AESCipher.CRYPTOLIB_HAS_GCM:
            self.skipTest('GCM not available')
        sock = MagicMock()
        sock.bind.side_effect = OSError('cannot assign requested address')
        iface_list = {'192.0.2.99': {'broadcast': '192.0.2.255'}}
        with patch.object(tinytuya.scanner.socket, 'socket', return_value=sock):
            res = tinytuya.scanner.send_discovery_request(iface_list)
        self.assertIs(res, iface_list)
        sock.close.assert_called_once()
        self.assertNotIn('socket', iface_list['192.0.2.99'])

    def test_devices_closes_udp_sockets_on_bind_error_and_empty_networks(self):
        created = []

        def make_fail_third(*_a, **_kw):
            s = MagicMock()
            created.append(s)
            if len(created) == 3:
                s.bind.side_effect = OSError('port in use')
            return s

        with patch.object(tinytuya.scanner.socket, 'socket', side_effect=make_fail_third):
            with self.assertRaises(OSError):
                tinytuya.scanner.devices(discover=True)
        self.assertEqual(len(created), 3)
        for s in created:
            s.close.assert_called_once()

        created_empty = []
        with patch.object(tinytuya.scanner.socket, 'socket', side_effect=lambda *_a, **_kw: created_empty.append(MagicMock()) or created_empty[-1]), \
                patch.object(tinytuya.scanner, 'PSULIBS', True), \
                patch.object(tinytuya.scanner, 'getmyIPs', return_value=None):
            res = tinytuya.scanner.devices(discover=True, forcescan=True, tuyadevices=[{'id': '1', 'key': LOCAL_KEY}])
        self.assertIsNone(res)
        self.assertEqual(len(created_empty), 3)
        for s in created_empty:
            s.close.assert_called_once()

        created_exc = []
        with patch.object(tinytuya.scanner.socket, 'socket', side_effect=lambda *_a, **_kw: created_exc.append(MagicMock()) or created_exc[-1]), \
                patch.object(tinytuya.scanner, 'get_ip_to_broadcast', side_effect=RuntimeError('boom')):
            with self.assertRaises(RuntimeError):
                tinytuya.scanner.devices(discover=True)
        self.assertEqual(len(created_exc), 3)
        for s in created_exc:
            s.close.assert_called_once()

    def test_devices_skips_malformed_udp_json(self):
        from tinytuya import scanner
        for raw_json in (b'null', b'[]', b'123', b'{"gwId": null}', b'{"gwId": 5}'):
            with self.subTest(raw_json=raw_json):
                udp, tcp = MagicMock(), MagicMock()
                udp.recvfrom.return_value = (b'packet', ('192.0.2.11', scanner.UDPPORT))
                delivered = []

                def select_once(read_socks, write_socks, error_socks, timeout):
                    if not delivered and read_socks:
                        delivered.append(True)
                        return ([read_socks[0]], [], [])
                    return ([], [], [])

                with patch.object(scanner.socket, 'socket', side_effect=lambda *a, **k: tcp if a[1:2] == (scanner.socket.SOCK_STREAM,) else udp), \
                        patch.object(scanner.select, 'select', side_effect=select_once), \
                        patch.object(scanner, 'get_ip_to_broadcast', return_value={}), \
                        patch.object(scanner, 'send_discovery_request'), \
                        patch.object(scanner, 'save_snapshotfile'), \
                        patch.object(scanner, 'DEVICEFILE', '/nonexistent/tinytuya-test-devices.json'), \
                        patch.object(tinytuya, 'decrypt_udp', return_value=raw_json), \
                        patch.object(scanner.time, 'sleep'):
                    result = scanner.devices(color=False, tuyadevices=[], scantime=0.1)
                self.assertEqual(result, {})

    def test_snapshotjson_handles_missing_and_none_name(self):
        import io
        from contextlib import redirect_stdout
        from tinytuya import scanner
        snapshot_data = {
            'devices': [
                {'id': 'a' * 20, 'ip': '192.0.2.10', 'name': None},
                {'id': 'b' * 20, 'ip': '192.0.2.11'},
                {'id': 'c' * 20, 'ip': '192.0.2.12', 'name': 'Lamp'},
            ]
        }
        out = io.StringIO()
        with patch.object(scanner, 'load_snapshotfile', return_value=snapshot_data), \
                patch.object(scanner, 'devices', return_value={}), \
                redirect_stdout(out):
            scanner.snapshotjson()
        parsed = json.loads(out.getvalue())
        self.assertEqual([d['id'] for d in parsed['devices']], ['a' * 20, 'b' * 20, 'c' * 20])


# ---------------------------------------------------------------------------
# Wire-path tests: real Device API -> framing -> crypto -> fake device -> back
# ---------------------------------------------------------------------------

import hashlib
import hmac as _hmac_mod
import sys
import types
import zlib

from tinytuya.core import command_types as CT

# tinytuya.core re-exports classes over some module names, so patch via sys.modules
_xenon_mod = sys.modules['tinytuya.core.XenonDevice']
_device_mod = sys.modules['tinytuya.core.Device']
_cloud_mod = sys.modules['tinytuya.Cloud']

HAS_GCM = bool(mh.AESCipher.CRYPTOLIB_HAS_GCM)
WRONG_KEY = 'fedcba9876543210'


# PROTOCOL.md "Command IDs".  Kept apart from command_types (like HEADERLESS below) so a
# wrong ID in the library fails the round trips instead of agreeing with itself.
CMD = types.SimpleNamespace(
    SESS_KEY_NEG_START=0x03, SESS_KEY_NEG_RESP=0x04, SESS_KEY_NEG_FINISH=0x05, CONTROL=0x07, STATUS=0x08,
    HEART_BEAT=0x09, DP_QUERY=0x0A, CONTROL_NEW=0x0D, DP_QUERY_NEW=0x10, UPDATEDPS=0x12, UDP_NEW=0x13,
    BOARDCAST_LPV34=0x23, REQ_DEVINFO=0x25, LAN_EXT_STREAM=0x40)


class FakeTuyaDevice(object):
    """Device side of the Tuya LAN protocol (3.1/3.3/3.4/3.5), per PROTOCOL.md.

    Transport-agnostic: connect() starts a TCP session and receive_bytes(data)
    returns the bytes the device answers with, so any I/O layer (the sync
    socket shim below, or a future asyncio transport) can drive it.  It frames
    and parses 55AA/6699 itself, from PROTOCOL.md, so a framing change made on
    both sides of message_helper still fails; only AES comes from AESCipher.
    Frames it cannot authenticate or decrypt, or that break the version-header rule
    (3.2+ commands outside HEADERLESS carry it), or lack this version's frame
    prefix and suffix are dropped.

    Knobs: dps / children ({cid: dps}) hold state; device22 answers DP_QUERY
    with "data unvalid"; raw_reply replaces the status body of query replies;
    raw_ack replaces the payload of CONTROL acks (a non-JSON reply);
    retcode is put in CONTROL acks; silent records requests but never answers;
    corrupt_tags sends that many data replies with a broken GCM tag; push()
    queues unsolicited STATUS updates; noise is junk sent ahead of the next
    reply; connect_error / send_error are raised by connect() / receive_bytes();
    forge_hmac answers session negotiation with a bad HMAC (an impostor).
    """

    NONCE = b'fedcba9876543210'
    # PROTOCOL.md "Version Header": commands sent without it.  Kept apart from
    # header.NO_PROTOCOL_HEADER_CMDS so a change to that list fails the round trips.
    HEADERLESS = frozenset((CMD.DP_QUERY, CMD.DP_QUERY_NEW, CMD.UPDATEDPS, CMD.HEART_BEAT, CMD.SESS_KEY_NEG_START,
                            CMD.SESS_KEY_NEG_RESP, CMD.SESS_KEY_NEG_FINISH, CMD.LAN_EXT_STREAM))
    # PROTOCOL.md "Packet Format": 55AA = prefix, seq, cmd, length (from the retcode/payload
    # through the footer); 6699 = prefix, 2 reserved bytes, seq, cmd, length (IV through tag),
    # with those 14 bytes after the prefix as the GCM AAD, then a footer outside the length.
    PREFIX_55AA, SUFFIX_55AA, HEADER_55AA = b'\x00\x00\x55\xaa', b'\x00\x00\xaa\x55', 16
    PREFIX_6699, SUFFIX_6699, HEADER_6699 = b'\x00\x00\x66\x99', b'\x00\x00\x99\x66', 18

    def __init__(self, version, local_key=LOCAL_KEY, dev_id='DEVICE_ID_HERE', dps=None, children=None, device22=False):
        self.version = float(version)
        self.vbytes = str(self.version).encode('latin1')
        self.real_key = local_key.encode('latin1')
        self.key = self.real_key
        self.dev_id = dev_id
        self.dps = dict(dps) if dps else {'1': False, '2': 0}
        self.children = children or {}
        self.device22 = device22
        self.raw_reply = None
        self.raw_ack = None
        self.retcode = 0
        self.silent = False
        self.corrupt_tags = 0
        self.noise = b''
        self.connect_error = None
        self.send_error = None
        self.forge_hmac = False
        self.requests = []      # (cmd, decoded JSON) for every data command received
        self.dropped = 0        # frames rejected for any of the reasons above
        self.connections = 0
        self.negotiations = 0
        self._pushes = []
        self._rx = b''
        self._seqno = 100       # v3.5 devices use a global counter, not the request seqno
        self._client_nonce = None

    def connect(self):
        if self.connect_error:
            raise self.connect_error
        self.connections += 1
        self.key = self.real_key
        self._rx = b''

    def push(self, dps, cid=None):
        self._pushes.append(self._status(dps, cid))

    def receive_bytes(self, data):
        if self.send_error:
            raise self.send_error
        self._rx += data
        out = b''
        while len(self._rx) >= 4:
            is_6699 = self._rx[:4] == self.PREFIX_6699
            if not is_6699 and self._rx[:4] != self.PREFIX_55AA:
                self.dropped += 1   # not a frame start: discard what we have
                self._rx = b''
                break
            header_len = self.HEADER_6699 if is_6699 else self.HEADER_55AA
            if len(self._rx) < header_len:
                break  # wait for the rest of the header
            total = header_len + struct.unpack('>I', self._rx[header_len - 4:header_len])[0] + (4 if is_6699 else 0)
            if len(self._rx) < total:
                break
            frame, self._rx = self._rx[:total], self._rx[total:]
            out += self._handle(frame)
        return out

    def _status(self, dps, cid=None):
        if self.version >= 3.4:
            body = {'protocol': 4, 't': 1700000000, 'data': {'dps': dps}}
            if cid:
                body['data']['cid'] = cid
        else:
            body = {'devId': self.dev_id, 'dps': dps}
            if cid:
                body['cid'] = cid
        return json.dumps(body).encode()

    def _open(self, cmd, payload):
        cipher = mh.AESCipher(self.key)
        if self.version < 3.2:
            if cmd != CMD.CONTROL:
                return payload  # 3.1 sends everything but CONTROL in the clear
            enc = payload[19:]
            if payload[:19] != self._envelope_31(enc):
                raise ValueError('3.1 CONTROL lacks the "3.1" + MD5 envelope')
            return cipher.decrypt(enc, decode_text=False)
        want_header = cmd not in self.HEADERLESS
        if self.version < 3.4:
            # the 3.2/3.3 header is sent in the clear, ahead of the ciphertext
            if payload.startswith(self.vbytes + 12 * b'\x00') != want_header:
                raise ValueError('version header rule broken')
            return cipher.decrypt(payload[15 if want_header else 0:], False, decode_text=False)
        if self.version < 3.5:
            payload = cipher.decrypt(payload, False, decode_text=False)
        # 3.4/3.5 carry the header inside the encryption (3.5: the GCM frame layer)
        if want_header:
            if not payload.startswith(self.vbytes + 12 * b'\x00'):
                raise ValueError('version header missing')
            payload = payload[15:]
        return payload

    def _seal(self, body, header=False):
        """Encrypt a reply payload the way this protocol version does."""
        hdr = self.vbytes + 12 * b'\x00' if header else b''
        if not body or self.version >= 3.5:
            return hdr + body if body else b''
        cipher = mh.AESCipher(self.key)
        if self.version >= 3.4:
            return cipher.encrypt(hdr + body, False)
        if self.version >= 3.2:
            return hdr + cipher.encrypt(body, False)
        if not header:
            return body  # v3.1 query replies are plaintext
        enc = cipher.encrypt(body)
        return self._envelope_31(enc) + enc

    def _envelope_31(self, enc):
        """The "3.1" + MD5-slice prefix of an encrypted 3.1 CONTROL payload."""
        md5 = hashlib.md5(b'data=' + enc + b'||lpv=3.1||' + self.key).hexdigest()
        return b'3.1' + md5[8:24].encode()

    def _mac(self, data):
        """55AA integrity field: HMAC-SHA256 for 3.4, CRC32 before that."""
        if self.version >= 3.4:
            return _hmac_mod.new(self.key, data, hashlib.sha256).digest()
        return struct.pack('>I', zlib.crc32(data) & 0xFFFFFFFF)

    def _frame(self, cmd, payload, seqno, retcode=0, data=True):
        """A device->client frame; the retcode leads the payload (inside the GCM ciphertext for 6699)."""
        body = struct.pack('>I', retcode) + payload
        if self.version >= 3.5:
            self._seqno += 1
            header = struct.pack('>4sHIII', self.PREFIX_6699, 0, self._seqno, cmd, 12 + len(body) + 16)
            iv = struct.pack('>III', self._seqno, cmd, 0x5a5a5a5a)  # unique per frame
            sealed = mh.AESCipher(self.key).encrypt(body, use_base64=False, pad=False, iv=iv, header=header[4:])
            if data and self.corrupt_tags:
                self.corrupt_tags -= 1
                sealed = sealed[:-1] + bytes([sealed[-1] ^ 1])
            frame = header + sealed + self.SUFFIX_6699
        else:
            header = struct.pack('>4sIII', self.PREFIX_55AA, seqno, cmd, len(body) + len(self._mac(b'')) + 4)
            frame = header + body + self._mac(header + body) + self.SUFFIX_55AA
        noise, self.noise = self.noise, b''
        return noise + frame

    def _unframe(self, frame):
        """(seqno, cmd, payload) of a client->device frame (no retcode), or ValueError."""
        if self.version >= 3.5:
            if frame[:4] != self.PREFIX_6699 or frame[-4:] != self.SUFFIX_6699:
                raise ValueError('not a 6699 frame')
            seqno, cmd = struct.unpack('>II', frame[6:14])
            iv, ciphertext, tag = frame[18:30], frame[30:-20], frame[-20:-4]
            try:
                payload = mh.AESCipher(self.key).decrypt(ciphertext, use_base64=False, decode_text=False, iv=iv,
                                                        header=frame[4:18], tag=tag)
            except Exception:  # each backend raises its own InvalidTag/ValueError
                raise ValueError('bad GCM tag')
            return seqno, cmd, payload
        mac_len = len(self._mac(b''))
        if frame[:4] != self.PREFIX_55AA or frame[-4:] != self.SUFFIX_55AA:
            raise ValueError('not a 55AA frame')
        if frame[-4 - mac_len:-4] != self._mac(frame[:-4 - mac_len]):
            raise ValueError('bad CRC/HMAC')
        seqno, cmd = struct.unpack('>II', frame[4:12])
        return seqno, cmd, frame[16:-4 - mac_len]

    def _handle(self, frame):
        try:
            seqno, cmd, payload = self._unframe(frame)
            payload = self._open(cmd, payload)
            if cmd == CMD.SESS_KEY_NEG_START:
                return self._negotiate_start(payload, seqno)
            if cmd == CMD.SESS_KEY_NEG_FINISH:
                return self._negotiate_finish(payload)
            request = json.loads(payload) if payload else {}
        except ValueError:
            self.dropped += 1
            return b''
        self.requests.append((cmd, request))
        if self.silent:
            return b''
        out = b''.join(self._frame(CMD.STATUS, self._seal(p, True), seqno) for p in self._pushes)
        self._pushes = []
        return out + self._reply(cmd, seqno, request)

    def _negotiate_start(self, client_nonce, seqno):
        self._client_nonce = client_nonce
        body = self.NONCE + _hmac_mod.new(self.real_key, client_nonce, hashlib.sha256).digest()
        if self.forge_hmac:
            body = body[:16] + bytes(32)
        return self._frame(CMD.SESS_KEY_NEG_RESP, self._seal(body), seqno, data=False)

    def _negotiate_finish(self, rkey_hmac):
        if rkey_hmac != _hmac_mod.new(self.real_key, self.NONCE, hashlib.sha256).digest():
            raise ValueError('client HMAC of the device nonce is wrong')
        tmp = bytes(a ^ b for (a, b) in zip(self._client_nonce, self.NONCE))
        cipher = mh.AESCipher(self.real_key)
        if self.version >= 3.5:
            self.key = cipher.encrypt(tmp, use_base64=False, pad=False, iv=self._client_nonce[:12])[12:28]
        else:
            self.key = cipher.encrypt(tmp, False, pad=False)
        self.negotiations += 1
        return b''

    def _reply(self, cmd, seqno, request):
        data = request.get('data') if isinstance(request.get('data'), dict) else {}
        cid = request.get('cid') or data.get('cid')
        state = self.children[cid] if cid else self.dps
        if cmd in (CMD.DP_QUERY, CMD.DP_QUERY_NEW):
            if self.device22 and cmd == CMD.DP_QUERY:
                return self._frame(cmd, self._seal(b'json obj data unvalid'), seqno)
            body = self.raw_reply if self.raw_reply is not None else self._status(state, cid)
            return self._frame(cmd, self._seal(body), seqno)
        if cmd in (CMD.CONTROL, CMD.CONTROL_NEW):
            dps = data.get('dps', request.get('dps', {}))
            if self.device22 and cmd == CMD.CONTROL_NEW and all(v is None for v in dps.values()):
                # device22 status query: answer with the requested DPs only
                found = {k: state[k] for k in dps if k in state}
                return self._frame(cmd, self._seal(self._status(found, cid)), seqno)
            state.update(dps)
            if self.raw_ack is not None:
                # the write landed, but the device answers with a payload the
                # client will not be able to decode as JSON
                return self._frame(cmd, self._seal(self.raw_ack), seqno)
            # empty ack carrying the retcode, then a STATUS push with the new values
            ack = self._frame(cmd, b'', seqno, self.retcode)
            return ack + self._frame(CMD.STATUS, self._seal(self._status(dps, cid), True), seqno)
        if cmd == CMD.HEART_BEAT:
            return self._frame(cmd, b'', seqno)
        return b''


class _FakeSocket(object):
    """In-memory TCP socket wired to a FakeTuyaDevice.  recv() on an empty
    buffer raises socket.timeout immediately, so no test waits on a clock."""

    def __init__(self, device, chunk=None):
        self.device = device
        self.chunk = chunk
        self.rx = b''

    def setsockopt(self, *args):
        pass

    def settimeout(self, timeout):
        pass

    def connect(self, address):
        self.device.connect()

    def sendall(self, data):
        self.rx += self.device.receive_bytes(data)

    def recv(self, length):
        if not self.rx:
            raise _socket_mod.timeout('timed out')
        length = min(length, self.chunk or length)
        data, self.rx = self.rx[:length], self.rx[length:]
        return data

    def close(self):
        pass


class _FakeClock(object):
    """Stand-in for the time module: sleep() advances time instantly."""

    def __init__(self):
        self.now = 1700000000.0
        self.slept = 0.0

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds
        self.slept += seconds


class _WireTestCase(unittest.TestCase):
    """Base for tests that run the real Device API against a FakeTuyaDevice."""

    VERSION = None

    def setUp(self):
        self.clock = _FakeClock()
        self._patch(_xenon_mod, 'time', self.clock)
        self._patch(_device_mod, 'time', self.clock)
        self._patch(_xenon_mod, 'DEVICEFILE', '/nonexistent/devices.json')

    def _patch(self, target, name, value):
        p = patch.object(target, name, value)
        p.start()
        self.addCleanup(p.stop)

    def attach(self, fake, chunk=None):
        """Route every socket the library opens to `fake`."""
        names = ('AF_INET', 'AF_INET6', 'SOCK_STREAM', 'IPPROTO_TCP', 'TCP_NODELAY', 'timeout')
        sockmod = types.SimpleNamespace(**{n: getattr(_socket_mod, n) for n in names})
        sockmod.socket = lambda family, kind: _FakeSocket(fake, chunk)
        self._patch(_xenon_mod, 'socket', sockmod)
        return fake

    def make(self, version=None, local_key=LOCAL_KEY, dev_id='DEVICE_ID_HERE', chunk=None, **fake_kw):
        version = version or self.VERSION
        if version >= 3.5 and not HAS_GCM:
            self.skipTest("crypto backend has no GCM support")
        fake = self.attach(FakeTuyaDevice(version, dev_id=dev_id, **fake_kw), chunk)
        d = tinytuya.Device(dev_id, '192.0.2.10', local_key, version=version)
        self.addCleanup(d.close)
        return d, fake


class _RoundTrip(object):
    """Public API round trips; mixed into one TestCase per protocol version."""

    def test_status(self):
        d, fake = self.make(dps={'1': True, '2': 42})
        result = d.status()
        self.assertEqual(result['dps'], {'1': True, '2': 42})
        cmd, request = fake.requests[-1]
        self.assertEqual(cmd, CMD.DP_QUERY_NEW if self.VERSION >= 3.4 else CMD.DP_QUERY)
        if self.VERSION < 3.4:
            self.assertEqual(request['devId'], 'DEVICE_ID_HERE')
        self.assertEqual(fake.negotiations, 1 if self.VERSION >= 3.4 else 0)

    def test_set_value(self):
        d, fake = self.make()
        result = d.set_value(2, 77)
        self.assertEqual(result['dps'], {'2': 77})
        self.assertEqual(fake.dps['2'], 77)
        cmd, request = fake.requests[-1]
        if self.VERSION >= 3.4:
            self.assertEqual(cmd, CMD.CONTROL_NEW)
            self.assertEqual(request['data']['dps'], {'2': 77})
        else:
            self.assertEqual(cmd, CMD.CONTROL)
            self.assertEqual(request['dps'], {'2': 77})
        self.assertEqual(d.cmd_retcode, 0)

    def test_set_multiple_values(self):
        d, fake = self.make()
        result = d.set_multiple_values({1: True, '2': 50})
        self.assertEqual(result['dps'], {'1': True, '2': 50})
        self.assertEqual(fake.dps, {'1': True, '2': 50})
        self.assertEqual(len(fake.requests), 1, 'both DPs go out in one CONTROL frame')

    def test_heartbeat(self):
        d, fake = self.make()
        # devices answer a heartbeat with an empty payload, which reads as None
        self.assertIsNone(d.heartbeat(nowait=False))
        self.assertEqual(fake.requests[-1][0], CMD.HEART_BEAT)
        self.assertEqual(d.cmd_retcode, 0)

    def test_new_connection_per_call(self):
        d, fake = self.make()
        d.status()
        d.set_value(1, True)
        # non-persistent sockets reconnect (and renegotiate 3.4+ session keys) per call
        self.assertEqual(fake.connections, 2)
        self.assertEqual(fake.negotiations, 2 if self.VERSION >= 3.4 else 0)

    def test_persistent_socket_reused(self):
        d, fake = self.make()
        d.set_socketPersistent(True)
        d.status()
        self.assertEqual(d.set_value(1, True)['dps'], {'1': True})
        self.assertEqual(fake.connections, 1)
        self.assertEqual(d.cached_status(nowait=True)['dps'], {'1': True, '2': 0})

    def test_partial_reads_and_leading_junk(self):
        # 3-byte recv() chunks and junk before the prefix exercise the resync loop
        d, fake = self.make(dps={'1': True}, chunk=3)
        fake.noise = b'\x01\x02\x03junk'
        self.assertEqual(d.status()['dps'], {'1': True})
        self.assertEqual(len(fake.requests), 1, 'resynced without a retry')

    def test_requests_fed_one_byte_at_a_time(self):
        # a streaming transport may hand the device any fragment, even a partial header
        d, fake = self.make()
        whole = fake.receive_bytes
        fake.receive_bytes = lambda data: b''.join(whole(data[i:i + 1]) for i in range(len(data)))
        self.assertEqual(d.set_value(2, 5)['dps'], {'2': 5})
        self.assertEqual(d.status()['dps'], {'1': False, '2': 5})
        self.assertEqual(fake.dropped, 0)


class TestWireV31(_RoundTrip, _WireTestCase):
    VERSION = 3.1


class TestWireV33(_RoundTrip, _WireTestCase):
    VERSION = 3.3


class TestWireV34(_RoundTrip, _WireTestCase):
    VERSION = 3.4


class TestWireV35(_RoundTrip, _WireTestCase):
    VERSION = 3.5


class TestWireBehavior(_WireTestCase):
    """Error handling, retries and device quirks on the wire path."""

    def test_device22_detected_and_retried_with_dps_list(self):
        d, fake = self.make(3.3, dev_id='abcdefghijklmnop123456', device22=True, dps={'1': True, '2': 5})
        result = d.status()
        self.assertEqual(result['dps'], {'1': True})
        self.assertEqual(d.dev_type, 'device22')
        # first a plain DP_QUERY, then CONTROL_NEW with an explicit null-valued DPS list
        self.assertEqual([c for c, _ in fake.requests], [CMD.DP_QUERY, CMD.CONTROL_NEW])
        self.assertEqual(fake.requests[1][1]['dps'], {'1': None})

    def test_v32_detects_available_dps_at_set_version(self):
        # 3.2 is forced to device22 and brute-forces the DP list on set_version()
        d, fake = self.make(3.2, device22=True, dps={'1': True, '5': 3, '102': 0})
        self.assertEqual(d.dev_type, 'device22')
        self.assertEqual(d.dps_to_request, {'1': None, '5': None, '102': None})
        self.assertTrue(all(cmd == CMD.CONTROL_NEW for cmd, _ in fake.requests))
        self.assertEqual(d.status()['dps'], {'1': True, '5': 3, '102': 0})

    def test_invalid_json_reply(self):
        d, fake = self.make(3.3)
        fake.raw_reply = b'{"dps":{"1":tru'
        result = d.status()
        self.assertEqual(result['Err'], str(tinytuya.ERR_JSON))
        self.assertEqual(result['invalid_json'], '{"dps":{"1":tru')
        # undecodable UTF-8 is replaced, and the raw bytes are handed back too
        fake.raw_reply = b'{"dps":{"1":"\xff"}}'
        result = d.status()
        self.assertEqual(result['dps'], {'1': '\ufffd'})
        self.assertEqual(result['invalid_json'], b'{"dps":{"1":"\xff"}}')

    def test_connection_reset_returns_connect_error(self):
        d, fake = self.make(3.3)
        fake.send_error = ConnectionResetError()
        self.assertEqual(d.status()['Err'], str(tinytuya.ERR_CONNECT))
        self.assertEqual(fake.connections, d.socketRetryLimit + 1)

    def test_retcode_captured_from_matching_ack(self):
        for version in (3.3, 3.5):
            with self.subTest(version=version):
                d, fake = self.make(version)
                fake.retcode = 1
                d.set_value(1, True)
                # the STATUS push that follows must not overwrite the ack's retcode
                self.assertEqual(d.cmd_retcode, 1)

    def test_bad_gcm_tag_rejected_then_retried(self):
        d, fake = self.make(3.5, dps={'1': True})
        fake.corrupt_tags = 1
        with self.assertLogs(_xenon_mod.log, logging.DEBUG) as logs:
            self.assertEqual(d.status()['dps'], {'1': True})
        self.assertEqual(self._gcm_rejections(logs), 1)
        # the forged frame was discarded; the library reconnected and asked again
        self.assertEqual(fake.connections, 2)
        self.assertEqual(len(fake.requests), 2)

    def test_bad_gcm_tag_every_time_returns_payload_error(self):
        d, fake = self.make(3.5)
        fake.corrupt_tags = 1000
        with self.assertLogs(_xenon_mod.log, logging.DEBUG) as logs:
            result = d.status()
        self.assertEqual(result['Err'], str(tinytuya.ERR_PAYLOAD))
        self.assertNotIn('dps', result)
        self.assertGreater(self._gcm_rejections(logs), 1)

    @staticmethod
    def _gcm_rejections(logs):
        # assertLogs also keeps these expected tracebacks off stderr, where CI's
        # Python problem matcher would turn each one into a failure annotation
        return sum(1 for r in logs.records if r.exc_info and 'GCM authentication failed' in str(r.exc_info[1]))

    def test_command_ids_match_protocol_md(self):
        self.assertEqual({name: getattr(CT, name) for name in vars(CMD)}, vars(CMD))

    def test_header_skip_list_matches_protocol_md(self):
        self.assertEqual(set(mh.H.NO_PROTOCOL_HEADER_CMDS), FakeTuyaDevice.HEADERLESS)

    def test_fake_drops_a_bad_frame_suffix(self):
        fake = FakeTuyaDevice(3.3)
        fake.connect()
        msg = mh.TuyaMessage(1, CMD.DP_QUERY, None, mh.AESCipher(fake.key).encrypt(b'{}', False), 0, True, mh.H.PREFIX_55AA_VALUE, False)
        frame = mh.pack_message(msg)
        self.assertEqual(fake.receive_bytes(frame[:-4] + bytes(4)), b'')
        self.assertEqual((fake.dropped, fake.requests), (1, []))
        self.assertNotEqual(fake.receive_bytes(frame), b'', 'the same frame with its suffix is answered')

    def test_fake_drops_the_other_versions_frame_prefix(self):
        frames = {3.5: mh.TuyaMessage(1, CMD.DP_QUERY_NEW, None, b'{}', 0, True, mh.H.PREFIX_55AA_VALUE, False)}
        if HAS_GCM:
            frames[3.4] = mh.TuyaMessage(1, CMD.DP_QUERY_NEW, None, b'{}', 0, True, mh.H.PREFIX_6699_VALUE, True)
        for version, msg in frames.items():
            with self.subTest(version=version):
                fake = FakeTuyaDevice(version)
                fake.connect()
                self.assertEqual(fake.receive_bytes(mh.pack_message(msg, hmac_key=fake.key)), b'')
                self.assertEqual((fake.dropped, fake.requests), (1, []))

    def test_silent_device_times_out(self):
        d, fake = self.make(3.3)
        fake.silent = True
        result = d.status()
        self.assertEqual(result['Err'], str(tinytuya.ERR_TIMEOUT))
        # one try plus socketRetryLimit retries, with fake-clock back-off only
        self.assertEqual(len(fake.requests), d.socketRetryLimit + 1)
        self.assertGreater(self.clock.slept, 0)

    def test_offline_device(self):
        d, fake = self.make(3.3)
        fake.connect_error = _socket_mod.timeout('timed out')
        self.assertEqual(d.status()['Err'], str(tinytuya.ERR_OFFLINE))
        fake.connect_error = ConnectionRefusedError()
        self.assertEqual(d.status()['Err'], str(tinytuya.ERR_CONNECT))
        self.assertEqual(fake.connections, 0)

    def test_wrong_key_fails_session_negotiation(self):
        for version in (3.4, 3.5):
            with self.subTest(version=version):
                d, fake = self.make(version, local_key=WRONG_KEY)
                self.assertEqual(d.status()['Err'], str(tinytuya.ERR_KEY_OR_VER))
                self.assertGreater(fake.dropped, 0)
                self.assertEqual(fake.negotiations, 0)
                self.assertEqual(fake.requests, [])

    def test_forged_negotiation_hmac_rejected(self):
        for version in (3.4, 3.5):
            with self.subTest(version=version):
                d, fake = self.make(version)
                fake.forge_hmac = True
                self.assertEqual(d.status()['Err'], str(tinytuya.ERR_KEY_OR_VER))
                # the client must abort before FINISH and never send data
                self.assertEqual(fake.negotiations, 0)
                self.assertEqual(fake.requests, [])

    def test_bad_key_length_rejected_before_connecting(self):
        d, fake = self.make(3.3, local_key='short')
        self.assertEqual(d.status()['Err'], str(tinytuya.ERR_KEY_OR_VER))
        self.assertEqual(fake.connections, 0)

    def _gateway(self, version, dev_type="default"):
        if version >= 3.5 and not HAS_GCM:
            self.skipTest("crypto backend has no GCM support")
        fake = self.attach(FakeTuyaDevice(version, dev_id='GATEWAY_ID', children={'cidA': {'1': True}, 'cidB': {'1': False}}))
        gw = tinytuya.Device('GATEWAY_ID', '192.0.2.10', LOCAL_KEY, version=version, persist=True)
        self.addCleanup(gw.close)
        child_a = tinytuya.Device('CHILD_A', cid='cidA', parent=gw, dev_type=dev_type)
        child_b = tinytuya.Device('CHILD_B', cid='cidB', parent=gw, dev_type=dev_type)
        return fake, child_a, child_b

    def test_gateway_routes_replies_by_cid(self):
        for version in (3.3, 3.5):
            with self.subTest(version=version):
                fake, child_a, child_b = self._gateway(version)
                # an async update for child B arrives ahead of child A's reply
                fake.push({'1': True}, cid='cidB')
                result = child_a.status()
                self.assertEqual(result['dps'], {'1': True})
                self.assertIs(result['device'], child_a)
                cmd, request = fake.requests[-1]
                self.assertEqual(request.get('cid') or request['data']['cid'], 'cidA')
                # child B's update was queued for it, not lost or handed to A
                queued = child_b.receive()
                self.assertIs(queued['device'], child_b)
                self.assertEqual(queued['dps'], {'1': True})
                self.assertEqual(child_b.set_value(1, False)['dps'], {'1': False})
                self.assertEqual(fake.children['cidB'], {'1': False})

    def test_explicit_zigbee_type_preserves_control_envelope(self):
        for version in (3.3, 3.4, 3.5):
            with self.subTest(version=version):
                fake, _, child = self._gateway(version, dev_type='zigbee')
                self.assertEqual(child.set_value(1, True)['dps'], {'1': True})
                cmd, request = fake.requests[-1]
                if version >= 3.4:
                    self.assertEqual(cmd, CMD.CONTROL_NEW)
                    self.assertEqual(request.get('protocol'), 5)
                    self.assertEqual(request['data'], {'cid': 'cidB', 'ctype': 0, 'dps': {'1': True}})
                else:
                    self.assertEqual(cmd, CMD.CONTROL)
                    self.assertEqual(request['cid'], 'cidB')
                    self.assertEqual(request['dps'], {'1': True})
                self.assertEqual(fake.children['cidB'], {'1': True})

    def test_gateway_child_cid_with_spaces(self):
        # some RF bridges name sub-devices like "15 87 03 B7"; with preserve_spaces
        # the id reaches the gateway intact, so status and writes round-trip
        for version in (3.3, 3.5):
            with self.subTest(version=version):
                if version >= 3.5 and not HAS_GCM:
                    self.skipTest("crypto backend has no GCM support")
                fake = self.attach(FakeTuyaDevice(version, dev_id='GATEWAY_ID', children={'15 87 03 B7': {'3': 100}}))
                gw = tinytuya.Device('GATEWAY_ID', '192.0.2.10', LOCAL_KEY, version=version, persist=True)
                self.addCleanup(gw.close)
                child = tinytuya.Device('CHILD_ID', cid='15 87 03 B7', parent=gw, preserve_spaces=True)
                self.assertEqual(child.status()['dps'], {'3': 100})
                self.assertEqual(child.set_value(2, 50)['dps'], {'2': 50})
                self.assertEqual(fake.children['15 87 03 B7'], {'3': 100, '2': 50})
                for _, request in fake.requests:
                    self.assertEqual(request.get('cid') or request['data']['cid'], '15 87 03 B7')


class TestStatusNonDictWire(_WireTestCase):
    """End-to-end Device.status() must not crash on non-dict JSON or non-dict data."""

    def test_status_non_dict_json_returns_err_json(self):
        d, fake = self.make(3.4)
        for raw in (b'123', b'null'):
            with self.subTest(raw=raw):
                fake.raw_reply = raw
                result = d.status()
                self.assertIsInstance(result, dict)
                self.assertEqual(result['Err'], str(ERR_JSON))
                self.assertEqual(result['invalid_json'], raw.decode())

    def test_status_non_dict_data_field_returns_cleanly(self):
        d, fake = self.make(3.4)
        fake.raw_reply = b'{"data": null}'
        result = d.status()
        self.assertEqual(result, {'data': None})


class TestSendRetryLimitWire(_WireTestCase):
    """send_retry_limit must bound payload re-sends after a lost reply or a
    network error, independently of socketRetryLimit (connection establishment).
    A write that gets no reply must be sent exactly once when sendRetryLimit is
    0, while connection retries still work.  Real set_value() writes against a
    FakeTuyaDevice, counting connection attempts and writes separately.
    Regression test for issue #753."""

    VERSION = 3.3

    def _writes(self, fake):
        return [r for r in fake.requests if r[0] in (CMD.CONTROL, CMD.CONTROL_NEW)]

    def _dev(self, **device_kw):
        """Like make(), but passes kwargs to tinytuya.Device, not the fake."""
        fake = self.attach(FakeTuyaDevice(self.VERSION))
        d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=self.VERSION, **device_kw)
        self.addCleanup(d.close)
        return d, fake

    @staticmethod
    def _exc_with(logs, needle):
        # assertLogs also keeps these expected tracebacks off stderr, where CI's
        # Python problem matcher would turn each one into a failure annotation
        return sum(1 for r in logs.records if r.exc_info and needle in str(r.exc_info[1]))

    def test_lost_reply_with_send_retry_zero_sends_exactly_once(self):
        d, fake = self._dev(connection_retry_limit=1, send_retry_limit=0)
        fake.silent = True  # accept writes, never answer
        res = d.set_value(2, 77)
        self.assertEqual(res['Err'], str(ERR_TIMEOUT))
        self.assertEqual(len(self._writes(fake)), 1)
        self.assertEqual(fake.connections, 1)

    def test_receive_only_is_not_bounded_by_send_retry_limit(self):
        # receive() re-sends nothing, so send_retry_limit=0 must not cut short its
        # reconnects after a network error (a receive-only timeout returns None at once)
        counts = []
        for send_retry_limit in (None, 0):
            d, fake = self._dev(connection_retry_limit=2, send_retry_limit=send_retry_limit)
            with patch.object(d, '_receive', side_effect=ConnectionResetError(54, 'reset')), \
                    self.assertLogs(_xenon_mod.log, logging.DEBUG):
                self.assertEqual(d.receive()['Err'], str(ERR_CONNECT))
            counts.append(fake.connections)
        self.assertEqual(counts, [3, 3])  # first connect + socketRetryLimit (2) reconnects

    def test_reset_after_empty_ack_still_recovers_without_resending(self):
        # an empty ACK means the write landed, and payload is cleared, so a connection
        # reset afterwards only listens again (socketRetryLimit), never re-sends
        d, fake = self._dev(connection_retry_limit=2, send_retry_limit=0)
        ack = mh.TuyaMessage(1, CMD.CONTROL, 0, b'', 0, True, mh.H.PREFIX_55AA_VALUE, None)
        replies = iter([ack, ConnectionResetError(54, 'reset'), _socket_mod.timeout('timed out')])

        def receive():
            reply = next(replies)
            if isinstance(reply, Exception):
                raise reply
            return reply
        with patch.object(d, '_receive', side_effect=receive), self.assertLogs(_xenon_mod.log, logging.DEBUG):
            result = d.set_value(2, 77)
        self.assertIsNone(result)  # reconnected and listened, rather than ERR_CONNECT
        self.assertEqual(len(self._writes(fake)), 1)
        self.assertEqual(fake.connections, 2)

    def test_lost_reply_default_follows_connection_retry(self):
        d, fake = self._dev(connection_retry_limit=1)
        fake.silent = True
        res = d.set_value(2, 77)
        self.assertEqual(res['Err'], str(ERR_TIMEOUT))
        # default keeps historical behavior: initial send + 1 retry = 2 frames
        self.assertEqual(len(self._writes(fake)), 2)

    def test_set_send_retry_limit_after_construction(self):
        d, fake = self._dev(send_retry_limit=2)
        d.set_sendRetryLimit(0)
        fake.silent = True
        res = d.set_value(2, 77)
        self.assertEqual(res['Err'], str(ERR_TIMEOUT))
        self.assertEqual(len(self._writes(fake)), 1)

    def test_failed_first_connect_then_success_still_retries_connection(self):
        # send retries off must not turn off connection retries
        d, fake = self._dev(connection_retry_limit=2, send_retry_limit=0)
        attempts = []
        real_connect = fake.connect
        def flaky_connect():
            attempts.append(1)
            if len(attempts) == 1:
                raise OSError('connection refused')
            real_connect()
        fake.connect = flaky_connect
        # assertLogs keeps the expected connect-refusal traceback off stderr,
        # where CI's Python problem matcher would flag it as a failure
        with self.assertLogs(_xenon_mod.log, logging.DEBUG) as logs:
            result = d.set_value(2, 77)
        self.assertEqual(self._exc_with(logs, 'connection refused'), 1)
        self.assertEqual(result['dps'], {'2': 77})
        self.assertEqual(fake.dps['2'], 77)
        # connection retried after the refusal, but the write went out once
        self.assertEqual(len(attempts), 2)
        self.assertEqual(len(self._writes(fake)), 1)

    def test_generic_network_error_with_send_retry_zero_sends_once(self):
        d, fake = self._dev(connection_retry_limit=1, send_retry_limit=0)
        fake.send_error = OSError('broken pipe')
        attempts = []
        real_error = fake.send_error
        def exploding_rx(data):
            attempts.append(1)
            raise real_error
        fake.receive_bytes = exploding_rx
        with self.assertLogs(_xenon_mod.log, logging.DEBUG) as logs:
            res = d.set_value(2, 77)
        self.assertEqual(self._exc_with(logs, 'broken pipe'), 1)
        self.assertEqual(res['Err'], str(ERR_CONNECT))
        # one connection, and the payload handed to sendall exactly once
        # (the write never parses, so count socket-level sends)
        self.assertEqual(len(attempts), 1)
        self.assertEqual(fake.connections, 1)

    def test_child_send_retry_limit_honored_through_gateway(self):
        # a child's explicit send_retry_limit wins over the gateway's limit
        fake = self.attach(FakeTuyaDevice(3.3, dev_id='GATEWAY_ID', children={'cidA': {'1': True}}))
        gw = tinytuya.Device('GATEWAY_ID', '192.0.2.10', LOCAL_KEY, version=3.3, persist=True)
        self.addCleanup(gw.close)
        child = tinytuya.Device('CHILD_A', cid='cidA', parent=gw, send_retry_limit=0)
        fake.silent = True
        res = child.set_value(1, False)
        self.assertEqual(res['Err'], str(ERR_TIMEOUT))
        child_writes = [r for r in fake.requests
                        if r[0] in (CMD.CONTROL, CMD.CONTROL_NEW)
                        and (r[1].get('cid') or (r[1].get('data') or {}).get('cid')) == 'cidA']
        self.assertEqual(len(child_writes), 1)

    def test_child_without_explicit_limit_uses_gateway_limit(self):
        fake = self.attach(FakeTuyaDevice(3.3, dev_id='GATEWAY_ID', children={'cidA': {'1': True}}))
        gw = tinytuya.Device('GATEWAY_ID', '192.0.2.10', LOCAL_KEY, version=3.3, persist=True)
        gw.set_socketRetryLimit(1)  # also the default send limit
        self.addCleanup(gw.close)
        child = tinytuya.Device('CHILD_A', cid='cidA', parent=gw)
        fake.silent = True
        res = child.set_value(1, False)
        self.assertEqual(res['Err'], str(ERR_TIMEOUT))
        child_writes = [r for r in fake.requests
                        if r[0] in (CMD.CONTROL, CMD.CONTROL_NEW)
                        and (r[1].get('cid') or (r[1].get('data') or {}).get('cid')) == 'cidA']
        self.assertEqual(len(child_writes), 2)

    def test_set_multiple_values_no_resend_policy_returns_error(self):
        # with send retries off, a lost reply must not trigger the single-DP
        # fallback: the write may already have landed, so re-sending the first
        # DP could apply a relative command twice
        d, fake = self._dev(connection_retry_limit=1, send_retry_limit=0)
        fake.silent = True
        res = d.set_multiple_values({1: True, 2: 50})
        self.assertEqual(res['Err'], str(ERR_TIMEOUT))
        self.assertEqual(len(self._writes(fake)), 1)
        self.assertEqual(fake.dps, {'1': False, '2': 0}, 'no DP was applied twice')

    def test_child_default_limit_inherits_gateway_no_resend_in_fallback(self):
        # regression: the fallback guard used to read the child's own limit
        # (its socketRetryLimit), not the effective limit
        # the gateway actually enforces, so a gateway no-resend policy was
        # bypassed and the first DP of a failed batch was sent again
        fake = self.attach(FakeTuyaDevice(3.3, dev_id='GATEWAY_ID', children={'cidA': {'1': True, '2': 50}}))
        gw = tinytuya.Device('GATEWAY_ID', '192.0.2.10', LOCAL_KEY, version=3.3, persist=True,
                             send_retry_limit=0)
        self.addCleanup(gw.close)
        child = tinytuya.Device('CHILD_A', cid='cidA', parent=gw)
        fake.silent = True
        res = child.set_multiple_values({'1': True, '2': 60})
        self.assertEqual(res['Err'], str(ERR_TIMEOUT))
        child_writes = [r for r in fake.requests
                        if r[0] in (CMD.CONTROL, CMD.CONTROL_NEW)
                        and (r[1].get('cid') or (r[1].get('data') or {}).get('cid')) == 'cidA']
        self.assertEqual(len(child_writes), 1,
                         'no-resend gateway policy must suppress the single-DP fallback')

    def test_set_multiple_values_no_resend_on_corrupt_reply_tag(self):
        # ERR_PAYLOAD, real wire path: the fake applies the batch, then the
        # CONTROL reply's GCM tag is broken, so the client cannot decode it.
        # retry=False makes the first decode failure terminal
        # (max_recv_retries=0) instead of a read timeout.  A send_retry_limit=0
        # device must return the error and never fall back to a single-DP re-send
        if not HAS_GCM:
            self.skipTest('crypto backend has no GCM support')
        fake = self.attach(FakeTuyaDevice(3.5))
        d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=3.5,
                            connection_retry_limit=1, send_retry_limit=0)
        self.addCleanup(d.close)
        fake.corrupt_tags = 1
        d.set_retry(False)  # max_recv_retries=0: first decode failure is terminal
        with self.assertLogs(_xenon_mod.log, logging.DEBUG) as logs:
            res = d.set_multiple_values({1: True, 2: 50})
        self.assertEqual(self._exc_with(logs, 'GCM authentication failed'), 1)
        self.assertEqual(res['Err'], str(ERR_PAYLOAD))
        self.assertEqual(len(self._writes(fake)), 1, 'no-resend policy must not fall back to a single-DP re-send')
        self.assertEqual(fake.dps, {'1': True, '2': 50}, 'the batch was applied before the reply broke')

    def test_set_multiple_values_no_resend_on_non_json_ack(self):
        # ERR_JSON, real wire path: the fake applies the batch, then answers
        # the CONTROL with a payload that decrypts fine but is not valid JSON.
        # The write may have landed, so no single-DP fallback re-send
        d, fake = self._dev(send_retry_limit=0)
        fake.raw_ack = b'{"dps": tru'
        res = d.set_multiple_values({1: True, 2: 50})
        self.assertEqual(res['Err'], str(ERR_JSON))
        self.assertEqual(len(self._writes(fake)), 1, 'no-resend policy must not fall back to a single-DP re-send')
        self.assertEqual(fake.dps, {'1': True, '2': 50}, 'the batch was applied before the unreadable ack')

    def test_set_multiple_values_no_resend_after_post_ack_reconnect_failure(self):
        # empty ACK (the batch landed), a reset, then a reconnect timeout (ERR_OFFLINE):
        # the fallback must not send the first DP again once the device is back
        d, fake = self._dev(connection_retry_limit=1, send_retry_limit=0)
        ack = mh.TuyaMessage(1, CMD.CONTROL, 0, b'', 0, True, mh.H.PREFIX_55AA_VALUE, None)
        connect, refuse_next = fake.connect, []

        def flaky_connect():
            if refuse_next:
                refuse_next.pop()
                raise _socket_mod.timeout('timed out')
            connect()
        fake.connect = flaky_connect
        replies = iter([ack])

        def receive():
            reply = next(replies, None)
            if reply is None:
                refuse_next.append(True)  # the reconnect after this reset times out once
                raise ConnectionResetError(54, 'reset')
            return reply
        with patch.object(d, '_receive', side_effect=receive), self.assertLogs(_xenon_mod.log, logging.DEBUG):
            result = d.set_multiple_values({1: True, '2': 50})
        self.assertEqual(result['Err'], str(tinytuya.ERR_OFFLINE))
        self.assertEqual(len(self._writes(fake)), 1, 'no-resend policy must not fall back to a single-DP re-send')

    def test_set_multiple_values_fallback_unchanged_without_send_retry_limit(self):
        # send_retry_limit unset keeps the historical single-DP fallback, even when
        # connection retries are 0 (the batch fails on an open, persistent socket)
        d, fake = self._dev(persist=True)
        self.assertNotIn('Err', d.status())
        d.set_socketRetryLimit(0)
        fake.raw_ack = b'{"dps": tru'
        res = d.set_multiple_values({1: True, 2: 50})
        self.assertEqual(res['Err'], str(ERR_JSON))
        self.assertEqual(len(self._writes(fake)), 2, 'batch, then the first DP alone')

    def test_set_multiple_values_fallback_still_works_with_retries_on(self):
        d, fake = self._dev(connection_retry_limit=1)
        fake.silent = True
        res = d.set_multiple_values({1: True, 2: 50})
        self.assertEqual(res['Err'], str(ERR_TIMEOUT))
        # historical behavior with retry limit 1: the multi-DP frame goes out
        # twice (initial + retry), then the fallback re-sends the first DP twice
        self.assertEqual(len(self._writes(fake)), 4)
        self.assertEqual(fake.connections, 4)


import select
import threading
import time


def _refused_port():
    """A local port nothing listens on"""
    s = _socket_mod.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _SignallingSocket(_socket_mod.socket):
    """Sets self.reading in recv(), so the test knows the read has started on
    this socket (and not on one installed later)."""
    reading = None

    def recv(self, *args):
        self.reading.set()
        return super().recv(*args)


class _SocketCase(object):
    """Helpers for the socket tests below: a Device on a local port nothing
    listens on (a reconnect fails at once), and socketpairs closed at the end."""

    ACK = mh.pack_message(mh.TuyaMessage(1, 10, 0, b'\x00' * 4, 0, True, 0x55AA, None))
    REPLY_31 = mh.pack_message(mh.TuyaMessage(1, 10, 0, b'\x00' * 4 + b'{"dps":{"1":true}}', 0, True, 0x55AA, None))

    def device(self, dev_id='DEVICE_ID_HERE', version=3.3, cls=tinytuya.Device, **kw):
        kw.setdefault('connection_retry_delay', 0)
        d = cls(dev_id, '127.0.0.1', LOCAL_KEY, version=version, port=_refused_port(), **kw)
        self.addCleanup(d.close)
        return d

    def pair(self, timeout=None):
        """A socketpair.  timeout: set on the first socket; a short one makes a
        wrong read fail the test instead of hanging."""
        a, b = _socket_mod.socketpair()
        for sock in (a, b):
            self.addCleanup(sock.close)
        if timeout is not None:
            a.settimeout(timeout)
        return a, b

    def assertUntouched(self, sock, data):
        """sock is open and `data` is still unread on it"""
        self.assertNotEqual(sock.fileno(), -1)
        self.assertEqual(sock.recv(4096, _socket_mod.MSG_PEEK), data)


class TestSocketPersistentOffWakesReceive(_SocketCase, unittest.TestCase):
    """set_socketPersistent(False) from another thread must end a receive()
    that is blocked on a quiet device right away, not after the socket
    timeout, and must not reconnect to listen again.  A real socketpair stands
    in for the connection; a reconnect goes to a loopback listener that never
    accepts, or to a port that refuses it, so no network is used."""

    def test_blocked_receive_ends_at_once(self):
        # the closing thread is slow to close() after shutdown(), as on macOS, where a
        # close() right after the shutdown() drops the wake-up: the woken receive()
        # must still return at once, without reconnecting
        listener = _socket_mod.socket()
        self.addCleanup(listener.close)
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        d = tinytuya.Device('DEVICE_ID_HERE', '127.0.0.1', LOCAL_KEY, version=3.3,
                            persist=True, connection_timeout=10, port=listener.getsockname()[1])
        self.addCleanup(d.close)
        ours, device_end = self.pair()

        class SlowClose(_SignallingSocket):
            def shutdown(self, how):
                super().shutdown(how)
                time.sleep(0.05)
        sock = SlowClose(fileno=ours.detach())
        sock.reading = reading = threading.Event()
        sock.settimeout(10)
        d.socket = sock
        ended = []
        reader = threading.Thread(target=lambda: ended.append((d.receive(), time.monotonic())), daemon=True)
        reader.start()
        self.assertTrue(reading.wait(5))
        time.sleep(0.2)  # reading is set just before recv(): let it block first
        stopped = time.monotonic()
        d.set_socketPersistent(False)
        reader.join(5)
        self.assertFalse(reader.is_alive())
        self.assertTrue(ended, "receive() raised in the reader thread")
        self.assertIsNone(ended[0][0])
        self.assertLess(ended[0][1] - stopped, 2.0)
        listener.setblocking(False)
        with self.assertRaises(BlockingIOError, msg="receive() reconnected"):
            listener.accept()[0].close()

    @unittest.skipIf(sys.platform == 'darwin', "macOS drops the wakeup when close() follows "
                     "shutdown() at once; the call then ends at its socket timeout")
    def test_new_socket_installed_during_wake_is_left_alone(self):
        # another thread (e.g. a gateway sibling) connects again right after the close:
        # the woken receive() must neither read from nor close the new socket
        d = self.device(persist=True, connection_timeout=10)
        ours, device_end = self.pair()
        new, new_peer = self.pair()
        new_peer.sendall(b'x')  # a reply meant for the other thread

        class Swapping(_SignallingSocket):
            def shutdown(self, how):
                d.socket = new  # the sibling's reconnect lands between clear and wake
                super().shutdown(how)
        sock = Swapping(fileno=ours.detach())
        sock.reading = reading = threading.Event()
        sock.settimeout(d.connection_timeout)
        d.socket = sock
        result = []
        reader = threading.Thread(target=lambda: result.append(d.receive()), daemon=True)
        reader.start()
        self.assertTrue(reading.wait(5))
        d.set_socketPersistent(False)
        reader.join(5)
        self.assertFalse(reader.is_alive())
        self.assertEqual(result, [None])
        self.assertIs(d.socket, new)
        self.assertUntouched(new, b'x')


class TestSocketSwappedDuringReceive(_SocketCase, unittest.TestCase):
    """set_socketPersistent(False) and a sibling's reconnect land at one point of
    a receive(): the call returns None and neither reads nor closes the new
    socket, which holds the sibling's reply."""

    def test_new_socket_is_neither_read_nor_closed(self):
        frame = mh.pack_message(mh.TuyaMessage(1, 10, 0, b'{"dps":{"1":true}}' * 4, 0, True, 0x55AA, None))
        for where, data in (('before the first read', frame),
                            ('during the prefix resync', b'\x00\x01\x02' + frame),
                            ('between header and body', frame),
                            ('after an empty ACK', self.ACK)):
            with self.subTest(where):
                d = self.device(persist=True, connection_timeout=10)
                ours, device_end = self.pair()
                new, new_peer = self.pair(timeout=0.5)
                device_end.sendall(data)
                reply = b'y' * 64  # the sibling's reply
                new_peer.sendall(reply)

                def swap():
                    d.set_socketPersistent(False)
                    d.socket = new

                class SwapAfterFirstRead(_socket_mod.socket):
                    calls = 0

                    def recv(self, *args):
                        data = super().recv(*args)
                        SwapAfterFirstRead.calls += 1
                        if SwapAfterFirstRead.calls == 1 and where != 'before the first read':
                            swap()
                        return data
                sock = SwapAfterFirstRead(fileno=ours.detach())
                sock.settimeout(10)
                self.addCleanup(sock.close)
                d.socket = sock
                real = d._receive

                def receive():
                    if where == 'before the first read':
                        swap()  # after _send_receive() took its socket
                    return real()
                with patch.object(d, '_receive', side_effect=receive):
                    self.assertIsNone(d.receive())
                self.assertIs(d.socket, new)
                self.assertUntouched(new, reply)

    def test_cancel_after_an_ack_returns_it_undecoded(self):
        # the close lands right after an empty ACK: the next pass ends at its top and
        # returns the ACK, as when the retries run out, without connecting again
        d = self.device(persist=True, connection_timeout=10)
        ours, device_end = self.pair()
        device_end.sendall(self.ACK)

        class CancelAfterRead(_socket_mod.socket):
            def recv(self, *args):
                data = super().recv(*args)
                d.set_socketPersistent(False)
                return data
        sock = CancelAfterRead(fileno=ours.detach())
        sock.settimeout(10)
        self.addCleanup(sock.close)
        d.socket = sock
        with patch.object(d, '_get_socket', wraps=d._get_socket) as get_socket:
            msg = d._send_receive(None, decode_response=False)
        self.assertEqual(msg.payload, b'')
        self.assertEqual(get_socket.call_count, 1)  # no connect after the close

    def test_cancel_with_retries_off_returns_none(self):
        # socketRetryLimit 0: the woken read ends as a cancel (None), not as a decode error
        d = self.device(persist=True, connection_timeout=10, connection_retry_limit=0)
        ours, device_end = self.pair()

        class CancelOnRead(_socket_mod.socket):
            def recv(self, *args):
                if d.socket is self:
                    d.set_socketPersistent(False)
                return b''
        sock = CancelOnRead(fileno=ours.detach())
        self.addCleanup(sock.close)
        d.socket = sock
        self.assertIsNone(d.receive())

    def test_direct_receive_reads_one_socket(self):
        # _receive() called on its own reads the whole frame from the socket it started on
        d = self.device(version=3.1, persist=True, connection_timeout=10)
        ours, device_end = self.pair()
        new, new_peer = self.pair(timeout=0.5)
        device_end.sendall(self.REPLY_31)
        new_peer.sendall(b'y' * 64)

        class SwapAfterFirstRead(_socket_mod.socket):
            calls = 0

            def recv(self, *args):
                data = super().recv(*args)
                SwapAfterFirstRead.calls += 1
                if SwapAfterFirstRead.calls == 1:
                    d.socket = new
                return data
        sock = SwapAfterFirstRead(fileno=ours.detach())
        sock.settimeout(10)
        self.addCleanup(sock.close)
        d.socket = sock
        self.assertEqual(d._receive().payload, b'{"dps":{"1":true}}')
        self.assertUntouched(new, b'y' * 64)

    def test_recv_all_outside_a_call_reads_self_socket(self):
        d = self.device(persist=True)
        ours, device_end = self.pair(timeout=10)
        d.socket = ours
        device_end.sendall(b'abcd')
        self.assertEqual(d._recv_all(4), b'abcd')
        other = self.device('OTHER_DEVICE_ID', persist=True)
        o, o_end = self.pair(timeout=0.5)
        device_end.sendall(b'efgh')  # inside another device's call
        self.assertEqual(other._with_socket(o, lambda: d._recv_all(4)), b'efgh')
        device_end.close()  # the peer closes its own socket: no cancel, so as before
        with self.assertRaises(DecodeError):
            d._recv_all(4)

    def test_close_clears_the_socket_before_closing_it(self):
        # where close() wakes a read blocked in another thread (Windows), the woken
        # read must already see the socket cleared, or it reconnects
        d = self.device(persist=True)
        seen = []

        class Recording(_socket_mod.socket):
            def close(self):
                seen.append(d.socket is self)
                super().close()
        ours, device_end = self.pair()
        d.socket = Recording(fileno=ours.detach())
        d.close()
        self.assertEqual(seen, [False])
        self.assertIsNone(d.socket)

    def test_cancel_before_the_call_takes_its_socket(self):
        # the close lands right after _get_socket() succeeded, before the call took
        # the socket, and a sibling connects again before the read: the call ends as
        # a cancel, without connecting again or touching the new socket
        d = self.device(persist=True, connection_timeout=10)
        ours, device_end = self.pair()
        new, new_peer = self.pair(timeout=0.5)
        new_peer.sendall(b'y' * 64)  # the sibling's reply
        d.socket = ours
        real_get_socket, real_receive = d._get_socket, d._receive

        def get_socket(renew):
            result = real_get_socket(renew)
            d.set_socketPersistent(False)
            return result

        def receive():
            d.socket = new
            return real_receive()
        with patch.object(d, '_get_socket', side_effect=get_socket) as gs, \
                patch.object(d, '_receive', side_effect=receive):
            self.assertIsNone(d.receive())
        self.assertEqual(gs.call_count, 1)
        self.assertUntouched(new, b'y' * 64)

    def test_send_uses_the_socket_the_call_took(self):
        # a sibling replaces the socket while the payload is encoded: the command
        # goes out on the call's own socket, the one it then reads
        d = self.device(version=3.1, persist=True, connection_timeout=10)
        ours, device_end = self.pair(timeout=10)
        new, new_peer = self.pair(timeout=0.5)
        device_end.sendall(self.REPLY_31)
        d.socket = ours
        real = d._encode_message

        def encode(msg):
            d.socket = new
            return real(msg)
        with patch.object(d, '_encode_message', side_effect=encode):
            d.status()
        device_end.settimeout(0.5)
        self.assertTrue(device_end.recv(4096))
        new_peer.setblocking(False)
        with self.assertRaises(BlockingIOError, msg="the command went to the new socket"):
            new_peer.recv(4096)

    def test_set_socket_persistent_false_on_an_unconnected_socket(self):
        # shutdown() raises ENOTCONN on a socket that never connected: it is still closed
        d = self.device(persist=True)
        sock = _socket_mod.socket(_socket_mod.AF_INET, _socket_mod.SOCK_STREAM)
        d.socket = sock
        d.set_socketPersistent(False)
        self.assertEqual(sock.fileno(), -1)
        self.assertIsNone(d.socket)

    def test_set_socket_persistent_false_on_a_socket_without_shutdown(self):
        # a stand-in socket may have close() only: it is still closed, without an error
        d = self.device(persist=True)

        class CloseOnly(object):
            closed = False

            def close(self):
                self.closed = True
        sock = d.socket = CloseOnly()
        d.set_socketPersistent(False)
        self.assertTrue(sock.closed)
        self.assertIsNone(d.socket)

    def test_an_override_of_receive_without_arguments_still_works(self):
        class Legacy(tinytuya.Device):
            def _receive(self):
                return super()._receive()
        d = self.device(version=3.1, cls=Legacy, persist=True, connection_timeout=10)
        ours, device_end = self.pair(timeout=10)
        device_end.sendall(self.REPLY_31)
        d.socket = ours
        self.assertEqual(d.receive(), {'dps': {'1': True}})

    def test_a_nested_call_of_another_device_keeps_this_call_socket(self):
        # another device's call runs inside this call (here from an override of
        # _receive()): afterwards this call still reads the socket it took
        d = self.device(version=3.1, persist=True, connection_timeout=10)
        other = self.device('OTHER_DEVICE_ID', version=3.1, persist=True, connection_timeout=10)
        ours, device_end = self.pair(timeout=10)
        theirs, their_end = self.pair(timeout=10)
        new, new_peer = self.pair(timeout=0.5)
        device_end.sendall(self.REPLY_31)
        their_end.sendall(self.REPLY_31)
        new_peer.sendall(b'y' * 64)
        d.socket, other.socket = ours, theirs
        real = d._receive

        def receive():
            self.assertEqual(other.receive(), {'dps': {'1': True}})
            d.socket = new  # replaced after this call took its socket
            return real()
        with patch.object(d, '_receive', side_effect=receive):
            self.assertEqual(d.receive(), {'dps': {'1': True}})
        self.assertUntouched(new, b'y' * 64)


class TestSocketClearedDuringReceive(_SocketCase, _WireTestCase):
    """A socket cleared during a call is only left alone when the call is
    receive-only and the device is no longer persistent; otherwise the
    call recovers as before."""

    VERSION = 3.3

    def _dev(self, **device_kw):
        fake = self.attach(FakeTuyaDevice(self.VERSION, dps={'1': True}))
        d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=self.VERSION, **device_kw)
        self.addCleanup(d.close)
        return d, fake

    def _clear_socket_once(self, d):
        real, calls = d._receive, []

        def receive():
            calls.append(1)
            if len(calls) == 1:
                d.socket = None
                raise ConnectionResetError(54, 'reset')
            return real()
        return patch.object(d, '_receive', side_effect=receive)

    def test_persistent_receive_still_reconnects(self):
        d, fake = self._dev(persist=True)
        with self._clear_socket_once(d), self.assertLogs(_xenon_mod.log, logging.DEBUG):
            d.receive()
        self.assertEqual(fake.connections, 2)

    def test_receive_reads_a_socket_already_in_place(self):
        # a receive-only call on a non-persistent device reads the socket it finds
        d = self.device(version=3.1, connection_timeout=10)
        ours, device_end = self.pair()
        device_end.sendall(self.REPLY_31)
        d.socket = ours
        self.assertEqual(d.receive(), {'dps': {'1': True}})

    def test_persistent_receive_follows_a_replaced_socket(self):
        # a persistent device shares its socket: a sibling that connects again
        # between two passes of a receive-only call is followed, as before
        d = self.device(version=3.1, persist=True, connection_timeout=10)
        ours, device_end = self.pair()
        new, new_peer = self.pair(timeout=10)
        device_end.sendall(self.ACK)
        new_peer.sendall(self.REPLY_31)

        class ReplacedAfterAck(_socket_mod.socket):
            def recv(self, *args):
                data = super().recv(*args)
                d.socket = new  # the sibling's reconnect
                return data
        sock = ReplacedAfterAck(fileno=ours.detach())
        sock.settimeout(10)
        self.addCleanup(sock.close)
        d.socket = sock
        self.assertEqual(d.receive(), {'dps': {'1': True}})
        self.assertIs(d.socket, new)

    def test_timeout_leaves_new_socket_alone(self):
        # a receive-only call that times out after another thread replaced the
        # socket must not close the new one
        d, fake = self._dev()
        new = MagicMock()

        def receive():
            d.socket = new
            raise _socket_mod.timeout('timed out')
        with patch.object(d, '_receive', side_effect=receive):
            self.assertIsNone(d.receive())
        new.close.assert_not_called()
        self.assertIs(d.socket, new)

    def test_send_still_resends(self):
        d, fake = self._dev()
        with self._clear_socket_once(d), self.assertLogs(_xenon_mod.log, logging.DEBUG):
            result = d.status()
        self.assertEqual(result['dps'], {'1': True})
        self.assertEqual(fake.connections, 2)


class _EOFOnDropSocket(_FakeSocket):
    """_FakeSocket that returns b'' (EOF) on recv() once peer_closed is set."""

    def __init__(self, device, chunk=None):
        super().__init__(device, chunk)
        self.peer_closed = False
        self.closed = False

    def sendall(self, data):
        if self.peer_closed:
            return
        super().sendall(data)

    def recv(self, length):
        if self.peer_closed and not self.rx:
            return b''
        return super().recv(length)

    def close(self):
        self.closed = True


class TestDecodeErrorClosesSocket(_WireTestCase):
    """DecodeError in _send_receive() must close the dead/corrupt socket
    before retrying so _get_socket(False) opens a fresh connection instead of
    reusing the dead socket."""

    def _attach_eof(self, fake):
        sockets = []
        names = ('AF_INET', 'AF_INET6', 'SOCK_STREAM', 'IPPROTO_TCP', 'TCP_NODELAY', 'timeout')
        sockmod = types.SimpleNamespace(**{n: getattr(_socket_mod, n) for n in names})

        def make_sock(family, kind):
            s = _EOFOnDropSocket(fake)
            sockets.append(s)
            return s
        sockmod.socket = make_sock
        self._patch(_xenon_mod, 'socket', sockmod)
        return sockets

    def test_persistent_status_reconnects_after_remote_close(self):
        fake = FakeTuyaDevice(3.4, dps={'1': True, '2': 42})
        sockets = self._attach_eof(fake)
        d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=3.4, persist=True)
        self.addCleanup(d.close)

        res1 = d.status()
        self.assertEqual(res1['dps'], {'1': True, '2': 42})
        self.assertEqual(fake.connections, 1)
        self.assertEqual(fake.negotiations, 1)
        first_sock = d.socket

        # Remote peer closes the idle persistent socket
        first_sock.peer_closed = True
        with self.assertLogs(_xenon_mod.log, logging.DEBUG):
            res2 = d.status()
        self.assertEqual(res2['dps'], {'1': True, '2': 42})
        self.assertTrue(first_sock.closed)
        self.assertIsNot(d.socket, first_sock)
        self.assertEqual(fake.connections, 2)
        self.assertEqual(fake.negotiations, 2)
        self.assertEqual(len(sockets), 2)

    def test_receive_only_reconnects_after_remote_close(self):
        for persist in (True, False):
            with self.subTest(persist=persist):
                fake = FakeTuyaDevice(3.3, dps={'1': False})
                sockets = self._attach_eof(fake)
                d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=3.3, persist=persist)
                self.addCleanup(d.close)

                # Close the first connection on accept, then push data on the second
                real_connect = fake.connect

                def connect_drop_first():
                    real_connect()
                    if fake.connections == 1:
                        sockets[-1].peer_closed = True
                    else:
                        sockets[-1].rx += fake._frame(CMD.STATUS, fake._seal(fake._status({'1': False}), True), 1)
                fake.connect = connect_drop_first

                with self.assertLogs(_xenon_mod.log, logging.DEBUG):
                    res = d.receive()
                self.assertEqual(res['dps'], {'1': False})
                self.assertTrue(sockets[0].closed)
                self.assertEqual(fake.connections, 2)

    def test_corrupt_gcm_tag_closes_socket_and_retries(self):
        if not HAS_GCM:
            self.skipTest('crypto backend has no GCM support')
        fake = FakeTuyaDevice(3.5, dps={'1': True})
        sockets = self._attach_eof(fake)
        fake.corrupt_tags = 1
        d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=3.5)
        self.addCleanup(d.close)

        with self.assertLogs(_xenon_mod.log, logging.DEBUG):
            res = d.status()
        self.assertEqual(res['dps'], {'1': True})
        self.assertTrue(sockets[0].closed)
        self.assertEqual(fake.connections, 2)

    def test_corrupt_gcm_tag_respects_send_retry_limit_zero(self):
        if not HAS_GCM:
            self.skipTest('crypto backend has no GCM support')
        fake = FakeTuyaDevice(3.5, dps={'1': True})
        self._attach_eof(fake)
        fake.corrupt_tags = 1
        d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=3.5, send_retry_limit=0)
        self.addCleanup(d.close)

        with self.assertLogs(_xenon_mod.log, logging.DEBUG):
            res = d.status()
        self.assertEqual(res['Err'], str(ERR_TIMEOUT))
        self.assertEqual(fake.connections, 1)
        self.assertEqual(len(fake.requests), 1)

    def test_corrupt_55aa_crc_rejected_v33(self):
        fake = FakeTuyaDevice(3.3, dps={'1': True})
        self._attach_eof(fake)
        d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=3.3,
                            connection_retry_limit=1, send_retry_limit=0)
        self.addCleanup(d.close)
        d.set_retry(False)

        real_rb = fake.receive_bytes

        def corrupt_crc(data):
            good = real_rb(data)
            bad = bytearray(good)
            bad[-5] ^= 0xFF
            return bytes(bad)
        fake.receive_bytes = corrupt_crc

        with self.assertLogs(_xenon_mod.log, logging.DEBUG) as logs:
            res = d.status()
        self.assertEqual(res['Err'], str(ERR_PAYLOAD))
        self.assertEqual(sum(1 for r in logs.records if r.exc_info and 'CRC/HMAC check failed' in str(r.exc_info[1])), 1)

    def test_corrupt_55aa_hmac_rejected_v34(self):
        fake = FakeTuyaDevice(3.4, dps={'1': True})
        self._attach_eof(fake)
        d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=3.4,
                            persist=True, connection_retry_limit=1, send_retry_limit=0)
        self.addCleanup(d.close)

        res1 = d.status()
        self.assertEqual(res1['dps'], {'1': True})

        real_rb = fake.receive_bytes

        def corrupt_hmac(data):
            good = real_rb(data)
            bad = bytearray(good)
            bad[-5] ^= 0xFF
            return bytes(bad)
        fake.receive_bytes = corrupt_hmac
        d.set_retry(False)

        with self.assertLogs(_xenon_mod.log, logging.DEBUG) as logs:
            res2 = d.status()
        self.assertEqual(res2['Err'], str(ERR_PAYLOAD))
        self.assertEqual(sum(1 for r in logs.records if r.exc_info and 'CRC/HMAC check failed' in str(r.exc_info[1])), 1)

    def test_corrupt_55aa_crc_closes_socket_and_retries(self):
        fake = FakeTuyaDevice(3.3, dps={'1': True})
        sockets = self._attach_eof(fake)
        d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=3.3)
        self.addCleanup(d.close)

        real_rb = fake.receive_bytes

        def corrupt_first(data):
            good = real_rb(data)
            if len(fake.requests) == 1:
                bad = bytearray(good)
                bad[-5] ^= 0xFF
                return bytes(bad)
            return good
        fake.receive_bytes = corrupt_first

        with self.assertLogs(_xenon_mod.log, logging.DEBUG):
            res = d.status()
        self.assertEqual(res['dps'], {'1': True})
        self.assertTrue(sockets[0].closed)
        self.assertEqual(fake.connections, 2)

    def test_corrupt_gcm_tag_recovers_following_good_frame(self):
        if not HAS_GCM:
            self.skipTest('crypto backend has no GCM support')
        fake = FakeTuyaDevice(3.5, dps={'1': True})
        sockets = self._attach_eof(fake)
        d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=3.5, persist=True, send_retry_limit=0)
        self.addCleanup(d.close)

        real_rb = fake.receive_bytes

        def bad_then_good(data):
            good = real_rb(data)
            if len(fake.requests) == 1:
                bad = bytearray(good)
                bad[-20] ^= 0xFF
                return bytes(bad) + good
            return good
        fake.receive_bytes = bad_then_good

        with self.assertLogs(_xenon_mod.log, logging.DEBUG):
            res = d.status()
        self.assertEqual(res['dps'], {'1': True})
        self.assertFalse(sockets[0].closed)
        self.assertIs(d.socket, sockets[0])
        self.assertEqual(fake.connections, 1)
        self.assertEqual(len(fake.requests), 1)

    def test_decode_error_leaves_new_socket_alone_when_persist_cleared(self):
        fake = FakeTuyaDevice(3.3, dps={'1': True})
        self._attach_eof(fake)
        d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=3.3, persist=True)
        self.addCleanup(d.close)
        new = MagicMock()

        def receive():
            d.socketPersistent = False
            d.socket = new
            raise DecodeError('corrupt frame')
        with patch.object(d, '_receive', side_effect=receive):
            self.assertIsNone(d.receive())
        new.close.assert_not_called()
        self.assertIs(d.socket, new)

    def test_partial_success_decode_error_closes_socket_and_returns_none(self):
        fake = FakeTuyaDevice(3.3, dps={'1': False})
        sockets = self._attach_eof(fake)
        d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=3.3, persist=True)
        self.addCleanup(d.close)

        real_rb = fake.receive_bytes

        def ack_then_drop(data):
            reply = real_rb(data)
            sockets[-1].peer_closed = True
            return reply[:28]  # valid empty 55AA ACK only, then EOF on follow-up read
        fake.receive_bytes = ack_then_drop

        with self.assertLogs(_xenon_mod.log, logging.DEBUG):
            res = d.turn_on()
        self.assertIsNone(res)
        self.assertTrue(sockets[0].closed)
        self.assertIsNone(d.socket)
        self.assertEqual(fake.connections, 1)


class _PairSocket(_socket_mod.socket):
    """One end of a real socketpair: sendall() hands the data to a FakeTuyaDevice at
    once and queues its answer on the other end, so a test can close the device
    side for real, without threads or waiting."""

    def __init__(self, device):
        ours, self.device_end = _socket_mod.socketpair()
        super().__init__(ours.family, ours.type, ours.proto, fileno=ours.detach())
        self.device = device

    def setsockopt(self, *args):
        pass

    def connect(self, address):
        self.device.connect()

    def sendall(self, data):
        if self.device_end.fileno() == -1:
            return  # a send into a link the device closed is accepted, then lost
        reply = self.device.receive_bytes(data)
        if reply:
            self.device_end.sendall(reply)

    def device_push(self, dps):
        fake = self.device
        self.device_end.sendall(fake._frame(CMD.STATUS, fake._seal(fake._status(dps), True), 0))

    def device_close(self):
        self.device_end.close()
        select.select([self], [], [], 5)  # until the close has arrived


class TestSendOnClosedPersistentSocket(_WireTestCase):
    """A device closes an idle connection, often right after pushing a last status.
    The next command must go out on a new connection, exactly once."""

    needs_rdhup = unittest.skipUnless(hasattr(select, 'poll') and hasattr(select, 'POLLRDHUP'),
                                      'a close behind unread data is only visible with POLLRDHUP')

    def _open(self, version, persist=True, **device_kw):
        """A device after a first status(), its fake and the list of sockets it opened"""
        if version >= 3.5 and not HAS_GCM:
            self.skipTest('crypto backend has no GCM support')
        fake, sockets = FakeTuyaDevice(version, dps={'1': False}), []

        def make_sock(family, kind):
            sockets.append(_PairSocket(fake))
            self.addCleanup(sockets[-1].close)
            self.addCleanup(sockets[-1].device_end.close)
            return sockets[-1]
        names = ('AF_INET', 'AF_INET6', 'SOCK_STREAM', 'IPPROTO_TCP', 'TCP_NODELAY', 'MSG_PEEK', 'timeout')
        sockmod = types.SimpleNamespace(**{n: getattr(_socket_mod, n) for n in names})
        sockmod.socket = make_sock
        self._patch(_xenon_mod, 'socket', sockmod)
        d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=version, persist=persist, **device_kw)
        self.addCleanup(d.close)
        self.assertEqual(d.status()['dps'], {'1': False})
        fake.requests.clear()
        return d, fake, sockets

    def assertSentOnce(self, fake, connections):
        self.assertEqual([cmd for cmd, _ in fake.requests],
                         [CMD.CONTROL_NEW if fake.version >= 3.4 else CMD.CONTROL])
        self.assertEqual(fake.dps, {'1': True})
        self.assertEqual(fake.connections, connections)

    def _check_closed(self, push, nowait):
        for version in (3.3, 3.4, 3.5):
            with self.subTest(version=version):
                # send_retry_limit=0: the command is not re-sent, its first send must work
                d, fake, sockets = self._open(version, send_retry_limit=0)
                if push:
                    sockets[0].device_push({'1': False})
                sockets[0].device_close()
                result = d.set_value('1', True, nowait=nowait)
                self.assertSentOnce(fake, connections=2)
                self.assertEqual(sockets[0].fileno(), -1)
                if nowait:
                    self.assertIsNone(result)
                else:
                    self.assertNotIn('Err', result or {})
                    self.assertNotEqual((result or {}).get('dps'), {'1': False})  # not the old push

    def test_close_then_nowait(self):
        self._check_closed(push=False, nowait=True)

    @needs_rdhup
    def test_push_and_close_then_nowait(self):
        self._check_closed(push=True, nowait=True)

    @needs_rdhup
    def test_push_and_close_then_wait(self):
        self._check_closed(push=True, nowait=False)

    def test_close_without_poll(self):
        # e.g. Windows: select() and a peek still find a close with nothing unread before it
        self._patch(_xenon_mod, 'select', types.SimpleNamespace(select=select.select))
        self._check_closed(push=False, nowait=True)

    def test_open_link_keeps_unread_push(self):
        for poll in (True, False):
            with self.subTest(poll=poll):
                if not poll:
                    self._patch(_xenon_mod, 'select', types.SimpleNamespace(select=select.select))
                d, fake, sockets = self._open(3.3)
                sockets[0].device_push({'1': 'pushed'})
                self.assertIsNone(d.set_value('1', True, nowait=True))
                self.assertSentOnce(fake, connections=1)
                self.assertEqual(d.receive()['dps'], {'1': 'pushed'})

    @needs_rdhup
    def test_receive_still_returns_last_push(self):
        # receive-only calls are not checked: the last status is read, not dropped
        d, fake, sockets = self._open(3.3)
        sockets[0].device_push({'1': 'pushed'})
        sockets[0].device_close()
        self.assertEqual(d.receive()['dps'], {'1': 'pushed'})
        self.assertEqual(fake.connections, 1)

    def test_child_send_reconnects_parent(self):
        parent, fake, sockets = self._open(3.4)
        fake.children = {'child-cid': {'1': False}}
        child = tinytuya.Device('CHILD_ID_HERE', cid='child-cid', parent=parent)
        sockets[0].device_close()
        child.set_value('1', True, nowait=True)
        self.assertEqual(fake.children, {'child-cid': {'1': True}})
        self.assertEqual((len(fake.requests), fake.connections, fake.negotiations), (1, 2, 2))

    def test_non_persistent_is_not_checked(self):
        d, fake, sockets = self._open(3.3, persist=False)
        with patch.object(d, '_peer_closed') as check:
            d.set_value('1', True, nowait=True)
        check.assert_not_called()
        self.assertSentOnce(fake, connections=2)

    def test_device_that_closes_every_connection(self):
        # the new connection is not checked again, so this cannot reconnect in a loop
        d, fake, sockets = self._open(3.4, connection_retry_limit=1)
        sockets[0].device_close()
        real_connect = fake.connect

        def connect_and_drop():
            real_connect()
            sockets[-1].device_close()
        fake.connect = connect_and_drop
        self.assertIn('Err', d.set_value('1', True, nowait=True))
        self.assertEqual(fake.connections, 2)
        self.assertEqual(fake.requests, [])

    def test_monitored_device_is_left_to_the_monitor(self):
        # Monitor sets the retry limits to 0 and reconnects by itself: a command must
        # not open a socket its selector does not know about
        d, fake, sockets = self._open(3.3)
        d.socketRetryLimit = d.sendRetryLimit = 0
        sockets[0].device_close()
        self.assertIn('Err', d.heartbeat(nowait=True))
        self.assertIsNone(d.socket)
        self.assertEqual(fake.connections, 1)


# ---------------------------------------------------------------------------
# Cloud tests: requests is replaced by a scripted fake Tuya Cloud
# ---------------------------------------------------------------------------

from urllib.parse import parse_qs, urlsplit

API_KEY = 'abcdefghijklmnop1234'
API_SECRET = '0123456789abcdef0123456789abcdef'
TOKEN_REPLY = {'success': True, 't': 1700000000000, 'result': {'access_token': 'TOKEN1', 'expire_time': 7200}}
TOKEN_INVALID = {'success': False, 'code': 1010, 'msg': 'token invalid'}


def _tuya_sign(t, method, path, token='', body='', headers=''):
    """Tuya's documented request signature, computed independently of Cloud.py."""
    string_to_sign = '\n'.join([method, hashlib.sha256(body.encode()).hexdigest(), headers, path])
    msg = API_KEY + token + t + string_to_sign
    return _hmac_mod.new(API_SECRET.encode(), msg.encode(), hashlib.sha256).hexdigest().upper()


class _FakeCloud(object):
    """Stands in for requests.get/requests.request; each call pops the next
    canned reply (a dict sent as JSON, or raw bytes) and is recorded."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def get(self, url, headers=None, timeout=None):
        return self.request('GET', url, headers=headers, timeout=timeout)

    def request(self, method, url, headers=None, data=None, timeout=None):
        self.calls.append(types.SimpleNamespace(method=method, url=url, headers=headers, body=data, timeout=timeout))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        content = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
        return types.SimpleNamespace(status_code=200, content=content, text=content.decode('utf-8', 'replace'))


class TestCloud(unittest.TestCase):

    def setUp(self):
        self.clock = _FakeClock()
        p = patch.object(_cloud_mod, 'time', self.clock)
        p.start()
        self.addCleanup(p.stop)

    def start(self, *replies, **kw):
        """Cloud() with the given replies, starting with the token request."""
        self.server = _FakeCloud(replies)
        for name in ('get', 'request'):
            p = patch.object(_cloud_mod.requests, name, getattr(self.server, name))
            p.start()
            self.addCleanup(p.stop)
        return tinytuya.Cloud(apiRegion='us', apiKey=API_KEY, apiSecret=API_SECRET, **kw)

    def test_token_request_signed(self):
        c = self.start(TOKEN_REPLY)
        self.assertEqual(c.token, 'TOKEN1')
        call = self.server.calls[0]
        self.assertEqual(call.url, 'https://openapi.tuyaus.com/v1.0/token?grant_type=1')
        self.assertEqual(call.headers['t'], '1700000000000')
        self.assertEqual(call.headers['client_id'], API_KEY)
        self.assertEqual(call.headers['sign'], _tuya_sign('1700000000000', 'GET', '/v1.0/token?grant_type=1'))
        self.assertNotIn('access_token', call.headers)

    def test_getmapping_caches_empty_dict_on_unsupported_device(self):
        c = self.start(TOKEN_REPLY, {'success': False, 'code': 2009, 'msg': 'not support this device'})
        self.assertEqual(c.getmapping('p1', 'dev1'), {})
        self.assertEqual(c.mappings['p1'], {})
        # Second call for the same product_id must use the cached mapping without re-querying
        self.assertEqual(c.getmapping('p1', 'dev1'), {})
        self.assertEqual(len(self.server.calls), 2)

    def test_getmapping_caches_empty_dict_on_code_2009_with_different_msg(self):
        c = self.start(TOKEN_REPLY, {'success': False, 'code': 2009, 'msg': 'device unsupported'})
        self.assertEqual(c.getmapping('p2', 'dev2'), {})
        self.assertEqual(c.mappings['p2'], {})

    def test_getmapping_returns_none_on_a_reply_that_is_not_a_dict(self):
        c = self.start(TOKEN_REPLY, 'garbled', {'success': True, 'result': {}})
        self.assertIsNone(c.getmapping('PID', 'DEVID'))
        self.assertEqual(c.getmapping('PID', 'DEVID'), {})  # not cached, so the next call asks again

    def test_getmapping_returns_none_on_other_cloud_error(self):
        c = self.start(TOKEN_REPLY, {'success': False, 'code': 1106, 'msg': 'permission deny'})
        self.assertIsNone(c.getmapping('p3', 'dev3'))
        self.assertNotIn('p3', c.mappings)

    def test_post_signed_with_token_body_and_headers(self):
        c = self.start(TOKEN_REPLY, {'success': True, 'result': True})
        commands = {'commands': [{'code': 'switch_1', 'value': True}]}
        self.assertEqual(c.sendcommand('DEVID', commands), {'success': True, 'result': True})
        call = self.server.calls[1]
        self.assertEqual(call.method, 'POST')
        self.assertEqual(call.url, 'https://openapi.tuyaus.com/v1.0/iot-03/devices/DEVID/commands')
        self.assertEqual(json.loads(call.body), commands)
        self.assertEqual(call.headers['access_token'], 'TOKEN1')
        self.assertEqual(call.headers['Signature-Headers'], 'Content-type')
        expected = _tuya_sign('1700000000000', 'POST', '/v1.0/iot-03/devices/DEVID/commands', 'TOKEN1',
                              call.body, 'Content-type:application/json\n')
        self.assertEqual(call.headers['sign'], expected)

    def test_query_signed_sorted_before_url_encoding(self):
        c = self.start(TOKEN_REPLY, {'success': True, 'result': {}})
        c.cloudrequest('/v1.0/devices/DEVID/logs', query={'type': '1,7', 'codes': 'a b', 'end_time': 5})
        call = self.server.calls[1]
        self.assertEqual(call.url, 'https://openapi.tuyaus.com/v1.0/devices/DEVID/logs?codes=a+b&end_time=5&type=1%2C7')
        path = '/v1.0/devices/DEVID/logs?codes=a b&end_time=5&type=1,7'
        self.assertEqual(call.headers['sign'], _tuya_sign('1700000000000', 'GET', path, 'TOKEN1'))

    def test_old_sign_algorithm(self):
        c = self.start(TOKEN_REPLY, {'success': True, 'result': []}, new_sign_algorithm=False)
        c.getstatus('DEVID')
        old_sign = lambda msg: _hmac_mod.new(API_SECRET.encode(), msg.encode(), hashlib.sha256).hexdigest().upper()
        self.assertEqual(self.server.calls[0].headers['sign'], old_sign(API_KEY + '1700000000000'))
        self.assertEqual(self.server.calls[1].headers['sign'], old_sign(API_KEY + 'TOKEN1' + '1700000000000'))

    def test_token_refresh_retry_keeps_query_and_content_type(self):
        # regression for #723: the retried request must be the same request
        token2 = {'success': True, 'result': {'access_token': 'TOKEN2'}}
        c = self.start(TOKEN_REPLY, TOKEN_INVALID, token2, {'success': True, 'result': 'ok'})
        result = c._tuyaplatform('devices/DEVID/logs', query={'size': 2}, content_type='text/plain')
        self.assertEqual(result, {'success': True, 'result': 'ok'})
        first, renew, retry = self.server.calls[1:]
        self.assertEqual(renew.url, 'https://openapi.tuyaus.com/v1.0/token?grant_type=1')
        self.assertEqual(retry.url, first.url)
        self.assertEqual(retry.url, 'https://openapi.tuyaus.com/v1.0/devices/DEVID/logs?size=2')
        self.assertEqual(retry.headers['Content-type'], 'text/plain')
        self.assertEqual(retry.headers['access_token'], 'TOKEN2')

    def test_token_refresh_gives_up(self):
        token2 = {'success': True, 'result': {'access_token': 'TOKEN2'}}
        c = self.start(TOKEN_REPLY, TOKEN_INVALID, token2, TOKEN_INVALID)
        self.assertIsNone(c.cloudrequest('/v1.0/devices/DEVID'))
        # a failed renewal stops at once and leaves the token error behind
        c = self.start(TOKEN_REPLY, TOKEN_INVALID, {'success': False, 'msg': 'sign invalid'})
        self.assertIsNone(c.cloudrequest('/v1.0/devices/DEVID'))
        self.assertEqual(c.error['Err'], str(tinytuya.ERR_CLOUDTOKEN))

    def test_token_failure_at_init(self):
        c = self.start({'success': False, 'code': 1004, 'msg': 'sign invalid'})
        self.assertIsNone(c.token)
        self.assertEqual(c.error['Err'], str(tinytuya.ERR_CLOUDTOKEN))
        self.assertIn('sign invalid', c.error['Payload'])
        self.assertIs(c.getstatus('DEVID'), c.error)
        self.assertEqual(len(self.server.calls), 1, 'no request is sent without a token')

    def test_error_dicts(self):
        c = self.start(TOKEN_REPLY, {'success': False, 'code': 1106, 'msg': 'permission deny'}, b'<html>502 Bad Gateway</html>')
        result = c.getstatus('DEVID')
        self.assertEqual(result['Err'], str(tinytuya.ERR_CLOUD))
        self.assertIn('permission deny', result['Payload'])
        # a non-JSON reply is an error dict, never an exception
        result = c.getstatus('DEVID')
        self.assertEqual(result['Err'], str(tinytuya.ERR_CLOUD))
        self.assertEqual(c.getstatus()['Err'], str(tinytuya.ERR_PARAMS))
        self.assertEqual(c.sendcommand('DEVID')['Err'], str(tinytuya.ERR_PARAMS))
        self.assertEqual(len(self.server.calls), 3)

    def test_getdevices_follows_pages_and_merges(self):
        c = self.start(
            TOKEN_REPLY,
            {'success': True, 'result': {'devices': [{'id': 'dev1', 'name': 'Lamp ', 'local_key': '', 'uid': 'u1', 'product_id': 'p1'}],
                                         'has_more': True, 'last_row_key': 'k1', 'total': 2}},
            {'success': True, 'result': {'devices': [{'id': 'dev2', 'name': 'Plug', 'local_key': 'key2', 'uid': 'u1', 'product_id': 'p2'}],
                                         'has_more': False, 'total': 2}},
            # per-user list fills in the missing local key
            {'success': True, 'result': {'list': [{'id': 'dev1', 'local_key': 'key1'}], 'has_more': False}},
            {'success': True, 'result': [{'id': 'dev1', 'mac': 'aa:bb:cc:dd:ee:ff', 'uuid': 'uuid1'}]},
        )
        devices = c.getdevices()
        self.assertEqual(devices, [
            {'name': 'Lamp', 'id': 'dev1', 'key': 'key1', 'mac': 'aa:bb:cc:dd:ee:ff', 'uuid': 'uuid1', 'product_id': 'p1'},
            {'name': 'Plug', 'id': 'dev2', 'key': 'key2', 'mac': '', 'product_id': 'p2'},
        ])
        page1, page2, by_user, factory = [urlsplit(call.url) for call in self.server.calls[1:]]
        self.assertEqual(page1.path, '/v1.0/iot-01/associated-users/devices')
        self.assertNotIn('last_row_key', parse_qs(page1.query))
        self.assertEqual(parse_qs(page2.query)['last_row_key'], ['k1'])
        self.assertEqual(by_user.path, '/v1.3/iot-03/devices')
        self.assertEqual(parse_qs(by_user.query)['source_id'], ['u1'])
        self.assertEqual(parse_qs(factory.query)['device_ids'], ['dev1,dev2'])

    def test_getdevices_by_device_id_reuses_unchanged_and_maps_changed(self):
        # the wizard path: apiDeviceID -> uid -> user's devices, diffed against devices.json
        spec = {'category': 'cz', 'status': [
            {'code': 'switch_1', 'dp_id': 1, 'type': 'Boolean', 'values': '{}'},
            {'code': 'cur_power', 'dp_id': 19, 'type': 'Integer', 'values': '{"unit":"W","min":0}'}]}
        c = self.start(
            TOKEN_REPLY,
            {'success': True, 'result': {'uid': 'u1'}},
            {'success': True, 'result': {'uid': 'u1'}},
            {'success': True, 'result': [
                {'id': 'dev1', 'name': 'Lamp', 'local_key': 'key1', 'product_id': 'p1'},
                {'id': 'dev2', 'name': 'Plug', 'local_key': 'newkey', 'product_id': 'p2'}]},
            {'success': True, 'result': spec},
            {'success': True, 'result': [{'id': 'dev2', 'mac': '11:22:33:44:55:66'}]},
            apiDeviceID='dev1, dev2')
        unchanged = {'id': 'dev1', 'name': 'Lamp', 'key': 'key1', 'product_id': 'p1', 'mapping': {}}
        oldlist = [unchanged, {'id': 'dev2', 'name': 'Plug', 'key': 'oldkey', 'product_id': 'p2'}]
        devices = c.getdevices(oldlist=oldlist, include_map=True)
        self.assertEqual(devices, [
            {'name': 'Plug', 'id': 'dev2', 'key': 'newkey', 'mac': '11:22:33:44:55:66', 'product_id': 'p2', 'mapping': {
                '1': {'code': 'switch_1', 'type': 'Boolean', 'values': {}},
                '19': {'code': 'cur_power', 'type': 'Integer', 'values': {'unit': 'W', 'min': 0}}}},
            unchanged,
        ])
        self.assertIs(devices[1], unchanged)
        paths = [urlsplit(call.url).path for call in self.server.calls[1:]]
        self.assertEqual(paths, ['/v1.0/devices/dev1', '/v1.0/devices/dev2', '/v1.0/users/u1/devices',
                                 '/v1.1/devices/dev2/specifications', '/v1.0/devices/factory-infos'])

    def test_getdevices_uid_error(self):
        c = self.start(TOKEN_REPLY, {'success': False, 'code': 1106, 'msg': 'permission deny'}, apiDeviceID='dev1')
        result = c.getdevices()
        self.assertEqual(result['Err'], str(tinytuya.ERR_CLOUD))
        self.assertIn('permission deny', result['Payload'])

    def test_setregion_none(self):
        c = self.start(TOKEN_REPLY)
        c.apiRegion = None
        with self.assertRaises(TypeError):
            c.setregion(None)
        with self.assertRaises(TypeError):
            tinytuya.Cloud(apiKey=API_KEY, apiSecret=API_SECRET, initial_token='TOKEN1')

    def test_get_hw_addresses_none_response(self):
        c = self.start(TOKEN_REPLY, TOKEN_INVALID, {'success': False, 'msg': 'sign invalid'})
        maclist = {}
        c._get_hw_addresses(maclist, ['dev1'])
        self.assertEqual(maclist, {})

    def test_get_all_devices_none_response(self):
        c = self.start(TOKEN_REPLY, TOKEN_INVALID, {'success': False, 'msg': 'sign invalid'})
        self.assertIsNone(c._get_all_devices())
        c2 = self.start(
            TOKEN_REPLY,
            {'success': True, 'result': {'devices': [{'id': 'dev1'}], 'has_more': True, 'last_row_key': 'k1', 'total': 2}},
            TOKEN_INVALID,
            {'success': False, 'msg': 'sign invalid'},
        )
        self.assertIsNone(c2._get_all_devices())

    def test_getdevices_none_response(self):
        c = self.start(TOKEN_REPLY, {'success': True, 'result': {'uid': 'u1'}},
                       TOKEN_INVALID, {'success': False, 'msg': 'sign invalid'}, apiDeviceID='dev1')
        result = c.getdevices()
        self.assertIsInstance(result, dict)
        self.assertEqual(result['Err'], str(tinytuya.ERR_CLOUDTOKEN))
        c2 = self.start(TOKEN_REPLY, {'success': True, 'result': {'uid': 'u1'}},
                        TOKEN_INVALID, {'success': False, 'msg': 'sign invalid'}, apiDeviceID='dev1')
        result_verbose = c2.getdevices(verbose=True)
        self.assertIsInstance(result_verbose, dict)
        self.assertEqual(result_verbose['Err'], str(tinytuya.ERR_CLOUDTOKEN))
        c3 = self.start(TOKEN_REPLY, TOKEN_INVALID, {'success': False, 'msg': 'sign invalid'})
        c3.use_old_device_list = False
        result3 = c3.getdevices()
        self.assertIsInstance(result3, dict)
        self.assertEqual(result3['Err'], str(tinytuya.ERR_CLOUDTOKEN))
        c4 = self.start(
            TOKEN_REPLY,
            {'success': True, 'result': {'devices': [{'id': 'dev1', 'uid': 'u1'}], 'has_more': False, 'total': 1}},
            TOKEN_INVALID,
            {'success': False, 'msg': 'sign invalid'},
        )
        c4.use_old_device_list = False
        result4 = c4.getdevices()
        self.assertIsInstance(result4, dict)
        self.assertEqual(result4['Err'], str(tinytuya.ERR_CLOUDTOKEN))

    def test_getdevices_denied_second_account(self):
        c = self.start(
            TOKEN_REPLY,
            {'success': True, 'result': {'uid': 'u1'}},
            {'success': True, 'result': {'uid': 'u2'}},
            {'success': True, 'result': {'uid': 'u3'}},
            {'success': True, 'result': [{'id': 'dev1', 'name': 'Lamp', 'local_key': 'key1', 'product_id': 'p1'}]},
            {'success': False, 'code': 1106, 'msg': 'permission deny'},
            apiDeviceID='dev1, dev2, dev3',
        )
        c.use_old_device_list = True
        result = c.getdevices()
        self.assertIsInstance(result, dict)
        self.assertEqual(result['Err'], str(tinytuya.ERR_CLOUD))
        # u3 must not be queried after u2 fails
        paths = [urlsplit(call.url).path for call in self.server.calls[1:]]
        self.assertEqual(paths, [
            '/v1.0/devices/dev1', '/v1.0/devices/dev2', '/v1.0/devices/dev3',
            '/v1.0/users/u1/devices', '/v1.0/users/u2/devices',
        ])

    def test_getdevices_denied_page(self):
        denied = {'success': False, 'code': 1106, 'msg': 'permission deny'}
        c = self.start(TOKEN_REPLY, dict(denied))
        result = c.getdevices()
        self.assertIsInstance(result, dict)
        self.assertEqual(result['Err'], str(tinytuya.ERR_CLOUD))
        c2 = self.start(TOKEN_REPLY, dict(denied))
        raw = c2.getdevices(verbose=True)
        self.assertIsInstance(raw, dict)
        self.assertFalse(raw['success'])
        self.assertEqual(raw['code'], 1106)
        self.assertEqual(raw['msg'], 'permission deny')

    def test_getdevices_keeps_list_when_uid_fetch_is_denied(self):
        # the per-user fetch only adds details, and needs its own API permission
        for verbose in (False, True):
            c = self.start(
                TOKEN_REPLY,
                {'success': True, 'result': {'devices': [{'id': 'dev1', 'uid': 'u1', 'local_key': 'key1'}], 'has_more': False, 'total': 1}},
                {'success': False, 'code': 1106, 'msg': 'permission deny'},
            )
            c.use_old_device_list = False
            c._get_hw_addresses = MagicMock()
            with self.subTest(verbose=verbose):
                result = c.getdevices(verbose=verbose)
                devices = result['result'] if verbose else result
                self.assertEqual([d['id'] for d in devices], ['dev1'])
                self.assertEqual(devices[0]['local_key' if verbose else 'key'], 'key1')

    def test_getdevices_error_json_second_account_old_list(self):
        err = tinytuya.error_json(tinytuya.ERR_CLOUD, 'second account failed')
        c = self.start(
            TOKEN_REPLY,
            {'success': True, 'result': {'uid': 'u1'}},
            {'success': True, 'result': {'uid': 'u2'}},
            {'success': True, 'result': {'uid': 'u3'}},
            {'success': True, 'result': [{'id': 'dev1', 'name': 'Lamp', 'local_key': 'key1', 'product_id': 'p1'}]},
            dict(err),
            apiDeviceID='dev1, dev2, dev3',
        )
        c.use_old_device_list = True
        result = c.getdevices()
        self.assertIsInstance(result, dict)
        self.assertEqual(result['Err'], str(tinytuya.ERR_CLOUD))
        # u3 must not be queried after u2 fails
        paths = [urlsplit(call.url).path for call in self.server.calls[1:]]
        self.assertEqual(paths, [
            '/v1.0/devices/dev1', '/v1.0/devices/dev2', '/v1.0/devices/dev3',
            '/v1.0/users/u1/devices', '/v1.0/users/u2/devices',
        ])

    def test_getdevices_error_json_second_account_new_list(self):
        err = tinytuya.error_json(tinytuya.ERR_CLOUD, 'second account failed')
        c = self.start(
            TOKEN_REPLY,
            {'success': True, 'result': {'devices': [{'id': 'dev1', 'uid': 'u1'}, {'id': 'dev2', 'uid': 'u2'}], 'has_more': False, 'total': 2}},
            {'success': True, 'result': {'list': [{'id': 'dev1', 'name': 'Lamp', 'local_key': 'key1', 'product_id': 'p1'}], 'has_more': False, 'total': 1}},
            dict(err),
        )
        c.use_old_device_list = False
        result = c.getdevices()
        self.assertIsInstance(result, dict)
        self.assertEqual(result['Err'], str(tinytuya.ERR_CLOUD))

    def test_getdevices_denied_uid_fetch_without_local_key(self):
        c = self.start(
            TOKEN_REPLY,
            {'success': True, 'result': {'devices': [{'id': 'dev1', 'uid': 'u1'}], 'has_more': False, 'total': 1}},
            {'success': False, 'code': 1106, 'msg': 'permission deny'},
        )
        c.use_old_device_list = False
        result = c.getdevices()
        self.assertIsInstance(result, dict)
        self.assertEqual(result['Err'], str(tinytuya.ERR_CLOUD))

    def test_getdevices_garbled_second_page(self):
        c = self.start(
            TOKEN_REPLY,
            {'success': True, 'result': {'devices': [{'id': 'dev1', 'uid': 'u1', 'local_key': 'key1'}], 'has_more': True, 'total': 2, 'last_row_key': 'x'}},
            tinytuya.error_json(tinytuya.ERR_CLOUD, 'invalid response'),
            {'success': True, 'result': {'list': [], 'has_more': False, 'total': 0}},
        )
        result = c.getdevices()
        self.assertIsInstance(result, dict)
        self.assertEqual(result['Err'], str(tinytuya.ERR_CLOUD))

    def test_getdevicelog_follows_pages(self):
        c = self.start(
            TOKEN_REPLY,
            {'success': True, 'result': {'logs': [{'value': '1'}], 'has_next': True, 'next_row_key': 'r1'}},
            {'success': True, 'result': {'logs': [{'value': '2'}], 'has_next': False, 'next_row_key': 'r2'}},
        )
        result = c.getdevicelog('DEVID', start=-1, evtype=[1, 7])
        self.assertEqual(result['result']['logs'], [{'value': '1'}, {'value': '2'}])
        self.assertEqual(result['fetches'], 2)
        first, second = [parse_qs(urlsplit(call.url).query) for call in self.server.calls[1:]]
        self.assertEqual(first['end_time'], ['1700000000000'])
        self.assertEqual(first['start_time'], [str((1700000000 - 86400) * 1000)])
        self.assertEqual(first['type'], ['1,7'])
        self.assertNotIn('start_row_key', first)
        self.assertEqual(second['start_row_key'], ['r1'])

    def test_getdevicelog_stops_on_repeated_row_key(self):
        page = {'success': True, 'result': {'logs': [{'value': '1'}], 'has_next': True, 'next_row_key': 'r1'}}
        c = self.start(TOKEN_REPLY, page, json.loads(json.dumps(page)))
        result = c.getdevicelog('DEVID')
        # a server that keeps returning the same row key must not loop forever
        self.assertEqual(result['fetches'], 2)
        self.assertEqual(len(self.server.calls), 3)

    def test_default_and_custom_timeout(self):
        c = self.start(TOKEN_REPLY, {'success': True, 'result': True})
        c.sendcommand('DEVID', {'commands': [{'code': 'switch_1', 'value': True}]})
        self.assertEqual(self.server.calls[0].timeout, 15)
        self.assertEqual(self.server.calls[1].timeout, 15)

        c2 = self.start(TOKEN_REPLY, {'success': True, 'result': []}, timeout=5)
        c2.getstatus('DEVID')
        self.assertEqual(self.server.calls[0].timeout, 5)
        self.assertEqual(self.server.calls[1].timeout, 5)

    def test_unreachable_cloud_says_so_everywhere(self):
        rx = _cloud_mod.requests.exceptions
        for exc, why in ((rx.Timeout('x'), 'timed out'), (rx.ConnectionError('x'), 'connection failed')):
            with self.subTest(why=why):
                self.assertIn(why, self.start(exc).error['Payload'])
                self.assertIn(why, self.start(TOKEN_REPLY, exc).getstatus('DEVID')['Payload'])
                self.assertIn(why, self.start(TOKEN_REPLY, exc).getdevices()['Payload'])
                reply = self.start(TOKEN_REPLY, exc).cloudrequest('/v1.0/x')
                self.assertFalse(reply['success'])
                self.assertIn('Check your internet connection', reply['msg'])


class TestCliNoneGuards(unittest.TestCase):
    """Regression tests for None/non-dict guards in tinytuya.cli."""

    def test_build_device_skips_none_name(self):
        import argparse
        import os
        import tempfile
        from tinytuya import cli

        devices = [
            {'name': None, 'id': 'dev1', 'key': LOCAL_KEY, 'ip': '192.0.2.1', 'version': '3.3'},
            {'name': 'LivingRoom', 'id': 'dev2', 'key': LOCAL_KEY, 'ip': '192.0.2.2', 'version': '3.3'},
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            devices_path = os.path.join(tmpdir, 'devices.json')
            with open(devices_path, 'w') as f:
                json.dump(devices, f)
            args = argparse.Namespace(
                id=None, key=None, ip=None, dev_version=None,
                device_file=devices_path, name='livingroom',
            )
            dev = cli._build_device(args)
        self.assertEqual(dev.id, 'dev2')
        self.assertEqual(dev.address, '192.0.2.2')

    def test_run_device_command_get_with_none_dps(self):
        import argparse
        import io
        from contextlib import redirect_stdout
        from tinytuya import cli

        mock_dev = MagicMock()
        mock_dev.status.return_value = {'dps': None}

        # Without --dps: prints full status JSON cleanly
        args_no_dps = argparse.Namespace(command='get', dps=None)
        buf = io.StringIO()
        with patch.object(cli, '_build_device', return_value=mock_dev), redirect_stdout(buf):
            cli._run_device_command(args_no_dps)
        self.assertEqual(json.loads(buf.getvalue()), {'dps': None})

        # With --dps: reports missing DPS cleanly instead of raising TypeError/AttributeError
        args_with_dps = argparse.Namespace(command='get', dps=1)
        buf = io.StringIO()
        with patch.object(cli, '_build_device', return_value=mock_dev), redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                cli._run_device_command(args_with_dps)
        self.assertEqual(ctx.exception.code, 1)
        output = buf.getvalue()
        self.assertIn('Error: DPS 1 not found in device response.', output)
        self.assertIn('Available DPS keys: []', output)


# ---------------------------------------------------------------------------
# Contract tests: API.md and the mechanically checkable AGENTS.md rules.
# Known deviations are listed for discussion, not encoded as correct: each
# gets its own @expectedFailure test asserting the documented behavior, so it
# turns into an "unexpected success" (a failure) once fixed and the entry
# must then be deleted.
# ---------------------------------------------------------------------------

import ast
import collections
import functools
import glob
import inspect
import os
import re

REPO = os.path.dirname(os.path.abspath(__file__))


def _read(*path):
    with open(os.path.join(REPO, *path), encoding='utf-8') as f:
        return f.read()


def _add_deviation_tests(cls, deviations, check):
    """Attach one @expectedFailure test per known deviation to `cls`."""
    for key in sorted(deviations):
        def test(self, key=key):
            check(self, key)
        test.__doc__ = deviations[key]
        name = 'test_deviation_' + re.sub(r'\W+', '_', key).strip('_')
        setattr(cls, name, unittest.expectedFailure(test))


_API_SECTIONS = {
    'Module-Level Functions': tinytuya, 'XenonDevice (Base Class)': tinytuya.XenonDevice,
    'Device': tinytuya.Device, 'OutletDevice': tinytuya.OutletDevice, 'BulbDevice': tinytuya.BulbDevice,
    'CoverDevice': tinytuya.CoverDevice, 'Cloud': tinytuya.Cloud,
}


@functools.lru_cache(maxsize=None)
def _api_md_sections():
    """{'## heading': [(lineno, line), ...]} for API.md."""
    sections, current = {}, None
    for lineno, line in enumerate(_read('API.md').splitlines(), 1):
        if line.startswith('## '):
            current = sections.setdefault(line[3:].strip(), [])
        elif current is not None:
            current.append((lineno, line))
    return sections


def _params_from_def(text):
    """[(name, default, kind)] from a documented parameter list, defaults evaluated."""
    args, P = ast.parse('def f(%s): pass' % text).body[0].args, inspect.Parameter
    positional = [(a, P.POSITIONAL_ONLY) for a in args.posonlyargs] + [(a, P.POSITIONAL_OR_KEYWORD) for a in args.args]
    defaults = [P.empty] * (len(positional) - len(args.defaults)) + [ast.literal_eval(d) for d in args.defaults]
    params = [(a.arg, default, kind) for (a, kind), default in zip(positional, defaults)]
    if args.vararg:
        params.append((args.vararg.arg, P.empty, P.VAR_POSITIONAL))
    params += [(a.arg, P.empty if d is None else ast.literal_eval(d), P.KEYWORD_ONLY) for a, d in zip(args.kwonlyargs, args.kw_defaults)]
    if args.kwarg:
        params.append((args.kwarg.arg, P.empty, P.VAR_KEYWORD))
    return params


@functools.lru_cache(maxsize=None)
def _api_md_signatures():
    """{'Owner.name': (lineno, owner, name, [(param, default)])} for every
    documented signature heading plus the XenonDevice constructor block."""
    found = {}
    for section, lines in _api_md_sections().items():
        owner = _API_SECTIONS.get(section)
        if owner is None:
            continue
        owner_name = getattr(owner, '__name__', 'tinytuya')
        for lineno, line in lines:
            m = re.match(r'^#{3,4} `(?:\w+\.)?(\w+)\((.*)\)`\s*$', line)
            if m:
                found['%s.%s' % (owner_name, m.group(1))] = (lineno, owner, m.group(1), _params_from_def(m.group(2)))
    # the constructor is documented as a commented call in a code block
    lines = _api_md_sections()['XenonDevice (Base Class)']
    start = next(i for i, (_, line) in enumerate(lines) if line.startswith('XenonDevice('))
    end = next(i for i in range(start, len(lines)) if lines[i][1].startswith(')'))
    text = ' '.join(line.split('#')[0].strip() for _, line in lines[start + 1:end])
    found['XenonDevice.__init__'] = (lines[start][0], tinytuya.XenonDevice, '__init__', _params_from_def(text))
    return found


def _code_params(owner, name):
    """[(param, default, kind)] of owner.name in the code, or None when it does not exist."""
    obj = getattr(owner, name, None)
    if obj is None or (inspect.isclass(owner) and name not in vars(owner) and name != '__init__'
                       and not any(name in vars(base) for base in owner.__mro__[1:] if base is not object)):
        return None
    return [(p.name, p.default, p.kind) for p in inspect.signature(obj).parameters.values() if p.name != 'self']


def _signature_problem(key):
    """None when the code matches API.md for this entry, else a description."""
    lineno, owner, name, documented = _api_md_signatures()[key]
    actual = _code_params(owner, name)
    if actual is None:
        return 'API.md:%d documents %s, which does not exist' % (lineno, key)
    if actual != documented:
        return 'API.md:%d documents %s%r, code has %r' % (lineno, key, documented, actual)
    return None


def _breaking_change(baseline, actual):
    """Why the code's `actual` parameters would break callers of `baseline`, or None."""
    P = inspect.Parameter
    if actual is None:
        return 'no longer exists'
    if len(actual) < len(baseline):
        return 'parameters removed: %r' % actual
    for (name, default, kind), (new_name, new_default, new_kind) in zip(baseline, actual):
        if (new_name, new_kind) != (name, kind):
            return '%s (%s) is now %s (%s)' % (name, kind, new_name, new_kind)
        if default is not P.empty and new_default != default:
            return '%s default changed from %r to %r' % (name, default, new_default)
    for name, default, kind in actual[len(baseline):]:
        if default is P.empty and kind not in (P.VAR_POSITIONAL, P.VAR_KEYWORD):
            return 'new required parameter %s' % name
    return None


# Public API at the time this test was written: the code's parameters for every API.md signature
# (None = documented but not in the code).  Edit API.md and the code together all you like; callers
# of these must keep working, so parameters may gain defaults and new ones go last with a default.
# Add an entry when API.md documents something new; never edit one to make a breaking change pass.
API_BASELINE = {
    'tinytuya.deviceScan': 'verbose=False, maxretry=None, color=True, poll=True, forcescan=False, byID=False, poll_configured=False',
    'tinytuya.scan': 'maxretry=None, color=True, forcescan=False, poll_configured=False',
    'tinytuya.find_device': 'dev_id=None, address=None',
    'tinytuya.device_info': 'dev_id',
    'tinytuya.assign_dp_mappings': 'tuyadevices, mappings',
    'tinytuya.decrypt_udp': 'msg',
    'tinytuya.set_debug': 'toggle=True, color=True',
    'tinytuya.load_devicefile': 'fname=None',
    'XenonDevice.set_version': 'version',
    'XenonDevice.set_socketPersistent': 'persist',
    'XenonDevice.set_socketNODELAY': 'nodelay',
    'XenonDevice.set_socketRetryLimit': 'limit',
    'XenonDevice.set_sendRetryLimit': 'limit',
    'XenonDevice.set_preserve_spaces': 'preserve',
    'XenonDevice.set_socketRetryDelay': 'delay',
    'XenonDevice.set_socketTimeout': 's',
    'XenonDevice.set_sendWait': 's',
    'XenonDevice.set_retry': 'retry',
    'XenonDevice.status': 'nowait=False',
    'XenonDevice.cached_status': 'historic=False, nowait=False',
    'XenonDevice.receive': '',
    'XenonDevice.send': 'payload',
    'XenonDevice.set_dpsUsed': 'dps_to_request',
    'XenonDevice.add_dps_to_request': 'dp_indicies',
    'XenonDevice.detect_available_dps': '',
    'XenonDevice.generate_payload': 'command, data=None, gwId=None, devId=None, uid=None, rawData=None, reqType=None',
    'XenonDevice.heartbeat': None,
    'XenonDevice.updatedps': None,
    'XenonDevice.subdev_query': 'nowait=False',
    'Device.status': 'nowait=False',
    'Device.set_status': 'on, switch=1, nowait=False',
    'Device.turn_on': 'switch=1, nowait=False',
    'Device.turn_off': 'switch=1, nowait=False',
    'Device.set_value': 'index, value, nowait=False',
    'Device.set_multiple_values': 'data, nowait=False',
    'Device.set_timer': 'num_secs, dps_id=0, nowait=False',
    'Device.heartbeat': 'nowait=True',
    'Device.product': '',
    'OutletDevice.set_dimmer': 'percentage=None, value=None, dps_id=3, nowait=False',
    'BulbDevice.set_mode': "mode='white', nowait=False",
    'BulbDevice.set_colour': 'r, g, b, nowait=False',
    'BulbDevice.set_hsv': 'h, s, v, nowait=False',
    'BulbDevice.set_white_percentage': 'brightness=100, colourtemp=0, nowait=False',
    'BulbDevice.set_brightness_percentage': 'brightness=100, nowait=False',
    'BulbDevice.set_colourtemp_percentage': 'colourtemp=100, nowait=False',
    'BulbDevice.set_scene': 'scene, scene_data=None, nowait=False',
    'BulbDevice.set_timer': 'num_secs, dps_id=0, nowait=False',
    'BulbDevice.set_musicmode': None,
    'BulbDevice.set_music_colour': 'transition, red, green, blue, brightness=None, colourtemp=None, nowait=False',
    'BulbDevice.state': 'nowait=False',
    'BulbDevice.get_mode': 'state=None, nowait=False',
    'BulbDevice.brightness': 'state=None, nowait=False',
    'BulbDevice.get_brightness_percentage': 'state=None, nowait=False',
    'BulbDevice.colourtemp': 'state=None, nowait=False',
    'BulbDevice.get_colourtemp_percentage': 'state=None, nowait=False',
    'BulbDevice.colour_rgb': 'state=None, nowait=False',
    'BulbDevice.colour_hsv': 'state=None, nowait=False',
    'BulbDevice.rgb_to_hexvalue': 'r, g, b, hexformat',
    'BulbDevice.hsv_to_hexvalue': 'h, s, v, hexformat',
    'BulbDevice.hexvalue_to_rgb': 'hexvalue, hexformat=None',
    'BulbDevice.hexvalue_to_hsv': 'hexvalue, hexformat=None',
    'BulbDevice.bulb_has_capability': 'feature, nowait=False',
    'BulbDevice.detect_bulb': 'response=None, nowait=False',
    'BulbDevice.set_bulb_type': 'bulb_type=None, mapping=None',
    'CoverDevice.open_cover': 'switch=None, nowait=False',
    'CoverDevice.close_cover': 'switch=None, nowait=False',
    'CoverDevice.stop_cover': 'switch=None, nowait=False',
    'Cloud.setregion': 'apiRegion=None',
    'Cloud.cloudrequest': 'url, action=None, post=None, query=None',
    'Cloud.getdevices': 'verbose=False, oldlist=[], include_map=False',
    'Cloud.getstatus': 'deviceid=None',
    'Cloud.getfunctions': 'deviceid=None',
    'Cloud.getproperties': 'deviceid=None',
    'Cloud.getdps': 'deviceid=None',
    'Cloud.sendcommand': "deviceid=None, commands=None, uri='iot-03/devices/'",
    'Cloud.getconnectstatus': 'deviceid=None',
    'Cloud.getdevicelog': 'deviceid=None, start=None, end=None, evtype=None, size=0, max_fetches=50, start_row_key=None, params=None',
    'XenonDevice.__init__': "dev_id, address=None, local_key='', dev_type='default', connection_timeout=5, version=3.1, persist=False, cid=None, node_id=None, parent=None, connection_retry_limit=5, connection_retry_delay=5, port=6668, max_simultaneous_dps=0, send_retry_limit=None",
}

# file:line in the code for each, so the list can be acted on directly
API_SIGNATURE_DEVIATIONS = {
    'XenonDevice.add_dps_to_request': 'XenonDevice.py:1154 names the parameter dp_indicies, not index',
    'XenonDevice.heartbeat': 'documented under XenonDevice, but only Device (core/Device.py:47) has it',
    'XenonDevice.updatedps': 'documented under XenonDevice with index=[1]; core/Device.py:62 is Device.updatedps(index=None)',
    'BulbDevice.set_musicmode': 'no such method (BulbDevice.py:24 docstring lists it too)',
    'CoverDevice.open_cover': 'CoverDevice.py:236 defaults switch=None, not 1',
    'CoverDevice.close_cover': 'CoverDevice.py:251 defaults switch=None, not 1',
    'CoverDevice.stop_cover': 'CoverDevice.py:266 defaults switch=None, not 1',
    'Cloud.setregion': 'Cloud.py:128 defaults apiRegion=None; API.md shows it required',
    'Cloud.getstatus': 'Cloud.py:626 defaults deviceid=None (returns ERR_PARAMS); API.md shows it required',
    'Cloud.getfunctions': 'Cloud.py:632 defaults deviceid=None; API.md shows it required',
    'Cloud.getproperties': 'Cloud.py:638 defaults deviceid=None; API.md shows it required',
    'Cloud.getdps': 'Cloud.py:644 defaults deviceid=None; API.md shows it required',
    'Cloud.sendcommand': 'Cloud.py:669 defaults deviceid=None, commands=None; API.md shows them required',
    'Cloud.getconnectstatus': 'Cloud.py:694 defaults deviceid=None; API.md shows it required',
    'Cloud.getdevicelog': 'Cloud.py:717 defaults deviceid=None; API.md shows it required',
}

API_CONTRIB_DEVIATIONS = {
    'FloorFanDevice': 'missing from the API.md Contrib Modules table',
    'SoriaInverterDevice': 'missing from the API.md Contrib Modules table',
    'TowelRailHeaterDevice': 'missing from the API.md Contrib Modules table',
}


def _contrib_modules():
    return sorted(os.path.basename(p)[:-3] for p in glob.glob(os.path.join(REPO, 'tinytuya', 'Contrib', '*Device.py')))


def _api_md_contrib_table():
    return re.findall(r'^\| `(\w+)` \| `(\w+)` \|', '\n'.join(l for _, l in _api_md_sections()['Contrib Modules']), re.M)


class TestApiContract(unittest.TestCase):
    """API.md is the public contract (AGENTS.md: Public API stability)."""

    def test_signatures_match_api_md(self):
        signatures = _api_md_signatures()
        self.assertGreater(len(signatures), 60, 'API.md headings no longer parse')
        for key in API_SIGNATURE_DEVIATIONS:
            self.assertIn(key, signatures, 'stale deviation entry')
        for key in sorted(set(signatures) - set(API_SIGNATURE_DEVIATIONS)):
            with self.subTest(key=key):
                self.assertIsNone(_signature_problem(key))

    def test_documented_api_stays_backward_compatible(self):
        signatures = _api_md_signatures()
        self.assertEqual(set(signatures) - set(API_BASELINE), set(), 'add new API.md signatures to API_BASELINE')
        for key, params in API_BASELINE.items():
            with self.subTest(key=key):
                self.assertIn(key, signatures, 'removed from API.md')
                if params is not None:
                    _, owner, name, _ = signatures[key]
                    self.assertIsNone(_breaking_change(_params_from_def(params), _code_params(owner, name)))

    def test_device_classes_accept_documented_constructor(self):
        # API.md: "All device classes share the constructor signature" of XenonDevice
        kwargs = {name: default for name, default, _ in _api_md_signatures()['XenonDevice.__init__'][3][1:]}
        kwargs.update(address='192.0.2.10', local_key=LOCAL_KEY, version=3.3)
        for cls in (tinytuya.Device, tinytuya.OutletDevice, tinytuya.BulbDevice, tinytuya.CoverDevice):
            with self.subTest(cls=cls.__name__):
                d = cls('DEVICE_ID_HERE', **kwargs)
                self.assertEqual((d.id, d.address, d.version, d.port), ('DEVICE_ID_HERE', '192.0.2.10', 3.3, 6668))

    def test_cloud_constructor_accepts_documented_keywords(self):
        params = inspect.signature(tinytuya.Cloud).parameters
        for name in ('apiRegion', 'apiKey', 'apiSecret', 'apiDeviceID', 'configFile'):
            self.assertIn(name, params)

    def test_cloud_region_table(self):
        rows = re.findall(r'^\| (`[\w-]+`(?: / `[\w-]+`)*) \| (.+?) \|$',
                          '\n'.join(l for _, l in _api_md_sections()['Cloud']), re.M)
        self.assertEqual(len(rows), 7)
        c = tinytuya.Cloud(apiRegion='us', apiKey=API_KEY, apiSecret=API_SECRET, initial_token='TOKEN')
        hosts = []
        for codes, _center in rows:
            row_hosts = set()
            for code in re.findall(r'`([\w-]+)`', codes):
                c.setregion(code)
                row_hosts.add(c.urlhost)
            self.assertEqual(len(row_hosts), 1, 'aliases on one row must share a data center: %s' % codes)
            hosts.append(row_hosts.pop())
        self.assertEqual(len(set(hosts)), len(hosts), 'each documented region needs its own host')

    def test_setter_defaults(self):
        # attribute behind each setter and the default API.md states for it
        attrs = {'set_socketNODELAY': 'socketNODELAY', 'set_socketRetryLimit': 'socketRetryLimit',
                 'set_socketRetryDelay': 'socketRetryDelay', 'set_socketTimeout': 'connection_timeout',
                 'set_sendWait': 'sendWait', 'set_retry': 'retry', 'set_preserve_spaces': 'preserve_spaces'}
        text = '\n'.join(l for _, l in _api_md_sections()['XenonDevice (Base Class)'])
        d = tinytuya.Device('DEVICE_ID_HERE', '192.0.2.10', LOCAL_KEY, version=3.3)
        for setter, attr in attrs.items():
            with self.subTest(setter=setter):
                default = re.search(r'#### `%s\(.*?Default: `([^`]+)`' % setter, text, re.S).group(1)
                self.assertEqual(getattr(d, attr), ast.literal_eval(default))
        self.assertFalse(d.socketPersistent, 'API.md: close after each command (False, default)')

    def test_error_code_table(self):
        documented = {int(code): name for code, name in re.findall(
            r'^\| (\d{3}) \| `(ERR_\w+)` \|', '\n'.join(l for _, l in _api_md_sections()['Error Codes']), re.M)}
        actual = {code: name for name, code in vars(tinytuya).items() if name.startswith('ERR_') and isinstance(code, int)}
        self.assertEqual(documented, actual)
        self.assertEqual(set(actual), {k for k in tinytuya.error_codes if k is not None})

    def test_find_device_result_shape(self):
        # API.md: {'ip', 'version', 'id', 'product_id', 'data'}, found or not
        keys = {'ip', 'version', 'id', 'product_id', 'data'}
        self.assertEqual(set(tinytuya.find_device()), keys)
        from tinytuya import scanner
        found = {'DEVICE_ID_HERE': {'ip': '192.0.2.10', 'version': '3.3', 'productKey': 'p1'}}
        for reply in ({}, found):
            with patch.object(scanner, 'devices', return_value=reply):
                self.assertEqual(set(tinytuya.find_device(dev_id='DEVICE_ID_HERE')), keys)
        with patch.object(scanner, 'devices', return_value=found):
            self.assertEqual(tinytuya.find_device(dev_id='DEVICE_ID_HERE')['product_id'], 'p1')

    def test_contrib_table_lists_real_classes(self):
        import importlib
        table = _api_md_contrib_table()
        self.assertGreater(len(table), 10)
        for module, cls in table:
            with self.subTest(module=module):
                self.assertTrue(inspect.isclass(getattr(importlib.import_module('tinytuya.Contrib.' + module), cls)))
        listed = {m for m, _ in table}
        for module in sorted(set(_contrib_modules()) - set(API_CONTRIB_DEVIATIONS)):
            with self.subTest(module=module):
                self.assertIn(module, listed)


_add_deviation_tests(TestApiContract, API_SIGNATURE_DEVIATIONS,
                     lambda self, key: self.assertIsNone(_signature_problem(key)))
_add_deviation_tests(TestApiContract, {'contrib_' + k: v for k, v in API_CONTRIB_DEVIATIONS.items()},
                     lambda self, key: self.assertIn(key[len('contrib_'):], {m for m, _ in _api_md_contrib_table()}))


def _library_sources():
    """{repo-relative path: AST} for every module in the tinytuya package."""
    paths = sorted(glob.glob(os.path.join(REPO, 'tinytuya', '**', '*.py'), recursive=True))
    return {os.path.relpath(p, REPO).replace(os.sep, '/'): ast.parse(_read(p), p) for p in paths}


def _calls(tree, names):
    """(lineno, name) of calls to any of `names` (plain or attribute calls)."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, 'attr', None)
            if name in names:
                yield node.lineno, name


# AGENTS.md: "only the CLI, wizard, and scanner user-facing output may print"
PRINT_ALLOWED = {'tinytuya/__main__.py', 'tinytuya/cli.py', 'tinytuya/wizard.py', 'tinytuya/scanner.py'}
# 'path:function': (print() calls, note); a new print anywhere, even in one of these functions, fails
PRINT_DEVIATIONS = {
    'tinytuya/Cloud.py:<module>': (3, 'Cloud.py:39-41 print a WARN banner at import time when requests is missing'),
    'tinytuya/Contrib/IRRemoteControlDevice.py:head_key_to_pulses': (14, 'IRRemoteControlDevice.py:413-494 debug prints in head_key_to_pulses(), inside "if False:" blocks'),
    'tinytuya/Contrib/IRRemoteControlDevice.py:pulses_to_space_encoded_head_key': (2, 'IRRemoteControlDevice.py:930,968 print on every call of pulses_to_space_encoded_head_key()'),
    'tinytuya/Contrib/WiFiDualMeterDevice.py:print_all': (1, 'WiFiDualMeterDevice.py:246: print_all() is a public method that prints'),
}
HEXLIFY_DEVIATIONS = {  # 'path:function': (unguarded calls, note), as for PRINT_DEVIATIONS
    'tinytuya/core/XenonDevice.py:_negotiate_session_key_generate_step_3': (1, 'XenonDevice.py:944 HMAC-mismatch log.debug() hexlifies without an isEnabledFor() guard'),
    'tinytuya/core/message_helper.py:unpack_message': (1, 'message_helper.py:150 HMAC-mismatch log.debug() hexlifies without an isEnabledFor() guard'),
}
# AGENTS.md binds __all__ only for *new* wildcard-exported modules; these predate the rule
WILDCARD_WITHOUT_ALL = {
    'crypto_helper', 'message_helper', 'exceptions', 'error_helper', 'const', 'XenonDevice',
    'udp_helper', 'Device', 'command_types', 'header', 'core',
}
# AGENTS.md's Contrib checklist (README section, example, testcontrib) binds new modules
CONTRIB_PREDATES_CHECKLIST = {
    'AtorchTemperatureControllerDevice', 'BlanketDevice', 'ClimateDevice', 'ColorfulX7Device', 'DoorbellDevice',
    'FloorFanDevice', 'IRRemoteControlDevice', 'InverterHeatPumpDevice', 'PresenceDetectorDevice',
    'RFRemoteControlDevice', 'SocketDevice', 'SoriaInverterDevice', 'ThermostatDevice',
    'TowelRailHeaterDevice', 'WiFiDualMeterDevice',
}


def _print_sites(path, tree):
    """Counter of 'path:function' for print() calls (innermost def, or <module>)."""
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    sites = collections.Counter()
    for node in ast.walk(tree):
        func = getattr(node, 'func', None)
        if not (isinstance(node, ast.Call) and getattr(func, 'id', getattr(func, 'attr', None)) == 'print'):
            continue
        while node in parents and not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            node = parents[node]
        sites['%s:%s' % (path, getattr(node, 'name', '<module>'))] += 1
    return sites


def _log_receiver(func):
    """'log' or 'self._log' when `func` calls one of those, else None."""
    if isinstance(func.value, ast.Name) and func.value.id == 'log':
        return 'log'
    if (isinstance(func.value, ast.Attribute) and func.value.attr == '_log'
            and isinstance(func.value.value, ast.Name) and func.value.value.id == 'self'):
        return 'self._log'
    return None

def _unguarded_hexlify(path, tree):
    """'path:function' of log calls (module `log` or the device adapter `self._log`) that hexlify outside an isEnabledFor() check."""
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    for node in ast.walk(tree):
        func = getattr(node, 'func', None)
        if not (isinstance(node, ast.Call) and isinstance(func, ast.Attribute)):
            continue
        receiver = _log_receiver(func)
        if not receiver:
            continue
        if not any(getattr(getattr(n, 'func', None), 'attr', None) == 'hexlify' for arg in node.args for n in ast.walk(arg)):
            continue
        p, guarded = node, False
        while p in parents and not isinstance(p, ast.FunctionDef):
            child, p = p, parents[p]
            # only the body of `if log.isEnabledFor(logging.DEBUG):` counts, not its else or another level
            guarded = guarded or (isinstance(p, ast.If) and child in p.body
                                  and ast.unparse(p.test) == receiver + '.isEnabledFor(logging.DEBUG)')
        if not guarded:
            yield '%s:%s' % (path, getattr(p, 'name', '<module>'))


def _import_guarded(parents, node):
    """True when `node` sits in the body of a try whose handlers catch ImportError."""
    catches = {'ImportError', 'ModuleNotFoundError', 'Exception', 'BaseException'}
    while node in parents:
        child, node = node, parents[node]
        if isinstance(node, ast.Try) and child in node.body and any(
                h.type is None or {getattr(n, 'id', None) for n in ast.walk(h.type)} & catches for h in node.handlers):
            return True
    return False


class TestAgentsRules(unittest.TestCase):
    """Mechanically checkable AGENTS.md rules (AST/inspect, not text matching)."""

    @classmethod
    def setUpClass(cls):
        cls.sources = _library_sources()
        cls.unguarded_hexlify = collections.Counter(site for path, tree in cls.sources.items() for site in _unguarded_hexlify(path, tree))
        cls.print_sites = sum((_print_sites(path, tree) for path, tree in cls.sources.items() if path not in PRINT_ALLOWED),
                              collections.Counter())

    def _assert_only_known_sites(self, found, deviations):
        """Every site in `found` is a known deviation with exactly its recorded count (0 = fixed)."""
        known = collections.Counter({site: count for site, (count, _) in deviations.items()})
        self.assertEqual(found - known, collections.Counter())
        partly_fixed = {site for site in known if 0 < found[site] < known[site]}
        self.assertEqual(partly_fixed, set(), 'lower the deviation count')

    def test_no_print_in_library_modules(self):
        self._assert_only_known_sites(self.print_sites, PRINT_DEVIATIONS)

    def test_logging_configured_only_by_set_debug(self):
        config = {'basicConfig', 'addHandler', 'removeHandler', 'setFormatter', 'dictConfig', 'fileConfig',
                  'StreamHandler', 'FileHandler', 'NullHandler', 'Formatter'}
        for path, tree in self.sources.items():
            set_debug = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'set_debug']
            allowed = {line for f in set_debug for line in range(f.lineno, f.end_lineno + 1)}
            with self.subTest(path=path):
                self.assertEqual([c for c in _calls(tree, config) if c[0] not in allowed], [])

    def test_loggers_named_by_module(self):
        for path, tree in self.sources.items():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and getattr(node.func, 'attr', None) == 'getLogger':
                    with self.subTest(path=path, line=node.lineno):
                        self.assertEqual(ast.unparse(node.args[0]) if node.args else None, '__name__')

    def test_hexlify_logging_is_guarded(self):
        self._assert_only_known_sites(self.unguarded_hexlify, HEXLIFY_DEVIATIONS)

    def test_crypto_imported_only_in_crypto_helper(self):
        crypto = {'cryptography', 'Crypto', 'Cryptodome', 'pyaes'}
        for path, tree in self.sources.items():
            if path == 'tinytuya/core/crypto_helper.py':
                continue
            for node in ast.walk(tree):
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                        [node.module or ''] if isinstance(node, ast.ImportFrom) and not node.level else []
                for name in names:
                    with self.subTest(path=path, line=node.lineno):
                        self.assertNotIn(name.split('.')[0], crypto)

    def test_no_type_annotations(self):
        for path, tree in self.sources.items():
            annotated = [n.lineno for n in ast.walk(tree)
                         if (isinstance(n, ast.arg) and n.annotation is not None) or isinstance(n, ast.AnnAssign)
                         or (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.returns is not None)]
            with self.subTest(path=path):
                self.assertEqual(annotated, [])

    def test_new_wildcard_modules_define_all(self):
        for init in ('tinytuya/__init__.py', 'tinytuya/core/__init__.py'):
            package = os.path.dirname(init)
            for node in self.sources[init].body:
                if isinstance(node, ast.ImportFrom) and node.level and any(a.name == '*' for a in node.names):
                    path = '%s/%s.py' % (package, node.module.replace('.', '/'))
                    if path not in self.sources:
                        path = '%s/%s/__init__.py' % (package, node.module.replace('.', '/'))
                    defines_all = any(isinstance(n, ast.Assign) and any(getattr(t, 'id', None) == '__all__' for t in n.targets)
                                      for n in self.sources[path].body)
                    with self.subTest(module=path):
                        self.assertTrue(defines_all or node.module in WILDCARD_WITHOUT_ALL or path == 'tinytuya/core/__init__.py')

    def test_error_codes_listed_in_readme(self):
        readme = dict((int(c), (n, m)) for c, n, m in re.findall(r'^\* (\d{3}) \((ERR_\w+)\) - (.+)$', _read('README.md'), re.M))
        codes = {k: v for k, v in tinytuya.error_codes.items() if k is not None}
        self.assertEqual(set(readme), set(codes))
        for code, (name, message) in readme.items():
            self.assertEqual(getattr(tinytuya, name), code)
            self.assertEqual(message, codes[code])

    def test_supported_python_versions_in_sync(self):
        setup = ast.parse(_read('setup.py'))
        kw = {k.arg: k.value for n in ast.walk(setup) if isinstance(n, ast.Call) and getattr(n.func, 'attr', None) == 'setup' for k in n.keywords}
        classifiers = {c.split(':: ')[-1] for c in ast.literal_eval(kw['classifiers']) if re.search(r':: 3\.\d+$', c)}
        ci = re.search(r'python-version: \[([^\]]+)\]', _read('.github', 'workflows', 'ci.yml')).group(1)
        matrix = set(re.findall(r'"(3\.\d+)"', ci))
        low, high = re.search(r'Python (3\.\d+)–(3\.\d+)', _read('AGENTS.md')).groups()
        self.assertEqual(classifiers, matrix)
        self.assertEqual(ast.literal_eval(kw['python_requires']), '>=' + low)
        key = lambda v: int(v.split('.')[1])
        self.assertEqual((min(matrix, key=key), max(matrix, key=key)), (low, high))
        self.assertEqual(len(matrix), key(high) - key(low) + 1, 'no gaps in the test matrix')

    def test_no_new_hard_dependencies(self):
        setup = ast.parse(_read('setup.py'))
        install = next(ast.literal_eval(n.value) for n in setup.body if isinstance(n, ast.Assign) and getattr(n.targets[0], 'id', None) == 'INSTALL_REQUIRES')
        self.assertEqual(install, ['requests', 'colorama'])  # plus one auto-chosen AES backend
        reqs = {re.split(r'[<>=\s#]', l.strip())[0] for l in _read('requirements.txt').splitlines() if l.strip() and not l.startswith('#')}
        self.assertEqual(reqs, {'cryptography', 'requests', 'colorama'})
        for name in ('pyproject.toml', 'setup.cfg'):
            self.assertNotRegex(_read(name), r'(?m)^\s*(dependencies|install_requires)\s*=', name)

    def test_third_party_imports_are_optional(self):
        # every non-stdlib import sits in try/except ImportError today; an unguarded one is a new hard dependency
        for path, tree in self.sources.items():
            parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    roots = {a.name.split('.')[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom) and not node.level:
                    roots = {node.module.split('.')[0]}
                else:
                    continue
                third_party = roots - set(sys.stdlib_module_names) - {'tinytuya'}
                if third_party:
                    with self.subTest(path=path, line=node.lineno, modules=sorted(third_party)):
                        self.assertTrue(_import_guarded(parents, node))

    def test_version_from_version_tuple(self):
        from tinytuya.core import core
        self.assertEqual(tinytuya.__version__, '%d.%d.%d' % core.version_tuple)

    def test_is_py2_alias_kept(self):
        self.assertIs(tinytuya.IS_PY2, False)

    def test_new_contrib_modules_follow_checklist(self):
        readme = _read('tinytuya', 'Contrib', 'README.md')
        examples = ''.join(_read(p) for p in glob.glob(os.path.join(REPO, 'examples', 'Contrib', '*.py')))
        testcontrib = _read('testcontrib.py')
        self.assertEqual(CONTRIB_PREDATES_CHECKLIST - set(_contrib_modules()), set(), 'stale entry')
        for module in sorted(set(_contrib_modules()) - CONTRIB_PREDATES_CHECKLIST):
            with self.subTest(module=module):
                self.assertRegex(readme, r'(?m)^### %s$' % module)
                self.assertIn(module, examples)
                self.assertIn(module, testcontrib)


_add_deviation_tests(TestAgentsRules, {site: note for site, (_, note) in PRINT_DEVIATIONS.items()},
                     lambda self, site: self.assertEqual(self.print_sites[site], 0))
_add_deviation_tests(TestAgentsRules, {site: note for site, (_, note) in HEXLIFY_DEVIATIONS.items()},
                     lambda self, site: self.assertEqual(self.unguarded_hexlify[site], 0))


if __name__ == '__main__':
    unittest.main()
