import base64
import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zlib
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "proxy"))
import netcfg_collect as nc  # noqa: E402

IOS = """Building configuration...

Current configuration : 1234 bytes
!
! Last configuration change at 10:00:00 BRT Mon Jan 1 2024
hostname SW1
enable secret 9 $9$abcdefSECRET1
username admin privilege 15 password 7 0822SECRET2
snmp-server community SECRET3 RO
snmp-server host 10.0.0.1 version 2c SECRET4
tacacs server ISE
 key 7 SECRET5
key chain EIGRP
 key 1
  key-string SECRET6
crypto isakmp key SECRET7 address 1.2.3.4
 neighbor 10.0.0.2 password 7 SECRET8
 standby 1 authentication md5 key-string SECRET9
 ip ospf message-digest-key 1 md5 7 SECRET10
line vty 0 4
 password SECRET11
ntp clock-period 17180
end
"""


class NormalizeTest(unittest.TestCase):
    def test_ios_masks_every_secret_and_drops_volatile_lines(self):
        result = nc.normalize("cisco_ios", IOS, "key")
        self.assertNotIn("SECRET", result)
        for volatile in ("Building", "Current configuration", "Last configuration", "clock-period"):
            self.assertNotIn(volatile, result)
        self.assertIn(" key 1\n", result)
        self.assertIn("key chain EIGRP", result)

    def test_secret_change_is_visible_without_the_value(self):
        before = nc.normalize("cisco_ios", "snmp-server community alpha RO", "key")
        after = nc.normalize("cisco_ios", "snmp-server community beta RO", "key")
        self.assertNotEqual(before, after)
        self.assertNotIn("beta", after)

    def test_ios_drops_volatile_certificate_and_ntp_lines(self):
        volatile = """Using 12345 out of 65536 bytes
Uncompressed configuration from 65536 bytes to 12345 bytes
Time source is NTP
ntp clock-period 17180
event manager detector routing bootup-delay 30
digest secret 7abcdef
certificate self-signed
 certificate ca 0
!
#
quit
 1234ABCD 5678EF01
ABCDEF12
"""
        result = nc.normalize("cisco_ios", volatile, "key")
        self.assertEqual(result, "")

    def test_ios_ignores_certificate_serial_and_nvram_reference(self):
        running = ("hostname SW1\n"
                   " certificate 3CD9CEF1000000116859 nvram:CiscoManufac#6859.cer\n"
                   "certificate map MYMAP 10\nend")
        startup = ("hostname SW1\n"
                   "certificate 3CD9CEF1000000116859\n"
                   "certificate map MYMAP 10\nend")
        normalized_running = nc.normalize("cisco_ios", running, "key")
        normalized_startup = nc.normalize("cisco_ios", startup, "key")

        self.assertEqual(normalized_running, normalized_startup)
        self.assertIn("certificate map MYMAP 10", normalized_running)
        self.assertIn("certificate 3CD9", nc.normalize("dell_force10", startup, "key"))
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "archive.json")
            same = nc.build_payload({"running": normalized_running, "startup": normalized_startup},
                                    path, 1)
            changed = nc.build_payload(
                {"running": normalized_running, "startup": normalized_startup.replace("SW1", "SW2")},
                path, 2)
        self.assertEqual(same["unsaved"], 0)
        self.assertEqual(changed["unsaved"], 1)

    def test_fortios_reencrypted_values_do_not_create_changes(self):
        template = """config system admin
    edit "admin"
        set password ENC %s
    next
end
config system snmp community
    edit 1
        set name "SECRETCOMMUNITY"
    next
end
config vpn certificate local
    edit "x"
        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
%s
-----END ENCRYPTED PRIVATE KEY-----"
    next
end"""
        first = nc.normalize("fortios", template % ("AAAA", "MIIB1"), "key")
        second = nc.normalize("fortios", template % ("BBBB", "MIIB2"), "key")
        self.assertEqual(first, second)
        self.assertNotIn("SECRETCOMMUNITY", first)
        self.assertNotIn("MIIB", first)

    def test_wlc_and_ruckus_secrets(self):
        wlc = nc.normalize("cisco_wlc", "config snmp community create SECRET1\n"
                           "config wlan security wpa akm psk set-key ascii SECRET2 1\n"
                           "config snmp v3user create u ro hmacsha aescfb128 SECRET3 SECRET4", "k")
        ruckus = nc.normalize("ruckus_zd", "  Passphrase= SECRET5\n  Shared Secret: SECRET6", "k")
        self.assertNotIn("SECRET", wlc + ruckus)

    def test_dell_os10_uses_os10_commands_and_masks_secrets(self):
        calls = []
        paging_disabled = []

        class FakeDevice:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def disable_paging(self):
                paging_disabled.append(True)

            def send_command(self, command, read_timeout):
                calls.append((command, read_timeout))
                return ("hostname RLG-INET-S5224F-02\n"
                        "snmp-server community SECRET RO\n"
                        "end")

        def connect_handler(**params):
            self.assertEqual(params["device_type"], "dell_os10")
            return FakeDevice()

        fake_netmiko = mock.Mock(ConnectHandler=connect_handler)
        with mock.patch.dict(sys.modules, {"netmiko": fake_netmiko}):
            configs = nc.collect("dell_os10", "10.0.0.1", 22,
                                 {"username": "u", "password": "p"}, "key")

        self.assertEqual(paging_disabled, [True])
        self.assertEqual([command for command, _ in calls],
                         ["show running-configuration", "show startup-configuration"])
        self.assertEqual(set(configs), {"running", "startup"})
        self.assertNotIn("SECRET", "\n".join(configs.values()))

    def test_panos_ignores_candidate_metadata_and_masks(self):
        xml = ('<response status="success"><result><config%s><mgt-config>'
               '<phash%s>SECRET</phash></mgt-config></config></result></response>')
        running = nc.normalize_panos(xml % ("", ""), "key")
        candidate = nc.normalize_panos(xml % (' dirtyId="3"', ' admin="x" time="now"'), "key")
        self.assertEqual(running, candidate)
        self.assertNotIn("SECRET", running)


class VersionTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = nc.state_path(folder.name, "../SW 1")
        self.assertEqual(os.path.dirname(self.path), folder.name)

    def test_keeps_ten_distinct_versions_newest_first(self):
        for number in range(12):
            for repeat in range(2):
                payload = nc.build_payload({"running": "v%d" % number}, self.path, number * 100 + repeat)
        versions = payload["archive"]["running"]
        self.assertEqual(len(versions), 10)
        self.assertEqual(versions[0]["clock"], 1100)
        self.assertEqual(zlib.decompress(base64.b64decode(versions[-1]["z"])), b"v2")
        self.assertEqual(payload["age"], 1)

    def test_unsaved_ignores_blank_and_separator_lines(self):
        same = nc.build_payload({"running": "a\n!\nb", "startup": "a\nb"}, self.path, 1)
        different = nc.build_payload({"running": "a\nc", "startup": "a\nb"}, self.path, 2)
        self.assertEqual((same["unsaved"], different["unsaved"]), (0, 1))

    def test_failure_still_reports_stored_versions_and_hides_details(self):
        folder = os.path.dirname(self.path)
        ini = os.path.join(folder, "netcfg.ini")
        with open(ini, "w") as handle:
            handle.write("[general]\nstate_dir=%s\n[default]\nusername=u\npassword=p\n" % folder)
        nc.build_payload({"running": "v1"}, nc.state_path(folder, "SW1"), 1)
        output = io.StringIO()
        with mock.patch.object(nc, "load_credentials", lambda p, path=ini: ({}, {
                "hmac_key": "", "state_dir": folder})), \
                mock.patch.object(nc, "collect", side_effect=OSError("SECRET")), \
                contextlib.redirect_stdout(output):
            nc.main(["x", "cisco_ios", "10.0.0.1", "default", "", "SW1"])
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["ok"], 0)
        self.assertEqual(payload["archive"]["running"][0]["h"], hashlib.sha256(b"v1").hexdigest())
        self.assertNotIn("SECRET", output.getvalue())

    def test_reads_ini_from_the_script_folder(self):
        folder = os.path.dirname(self.path)
        script = shutil.copy(nc.__file__, folder)
        with open(os.path.join(folder, "netcfg.ini"), "w") as handle:
            handle.write("[default]\n")
        environment = {k: v for k, v in os.environ.items() if k != "NETCFG_CONFIG"}
        output = subprocess.check_output([sys.executable, "-B", script, "other", "h"],
                                         env=environment, cwd=tempfile.gettempdir())
        self.assertEqual(json.loads(output)["error"], "plataforma desconhecida: other")

    def test_library_messages_do_not_reach_stderr(self):
        folder = os.path.dirname(self.path)
        script = shutil.copy(nc.__file__, folder)
        with open(os.path.join(folder, "netcfg.ini"), "w") as handle:
            handle.write("[default]\nusername=u\npassword=p\n")
        with open(os.path.join(folder, "netmiko.py"), "w") as handle:
            handle.write("import logging, warnings\nwarnings.warn('old')\n"
                         "def ConnectHandler(**_):\n"
                         "    logging.getLogger('paramiko').error('no kex')\n"
                         "    raise OSError\n")
        environment = {k: v for k, v in os.environ.items() if not k.startswith("NETCFG_")}
        result = subprocess.run([sys.executable, "-B", script, "cisco_ios", "h"], env=environment,
                                capture_output=True, check=True)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout)["ok"], 0)

    def test_partial_output_is_rejected(self):
        with mock.patch.object(nc, "collect_netmiko", return_value={"running": "% Invalid input"}):
            with self.assertRaises(nc.CollectError):
                nc.collect("cisco_ios", "h", 22, {}, "")

    def test_dell_os10_accepts_complete_output_without_end(self):
        raw = {
            "running": "hostname SW1\ninterface ethernet 1/1/1\n no shutdown\n",
            "startup": "hostname SW1\ninterface ethernet 1/1/1\n no shutdown\n",
        }
        with mock.patch.object(nc, "collect_netmiko", return_value=raw):
            configs = nc.collect("dell_os10", "h", 22, {}, "")

        self.assertIn("hostname SW1", configs["running"])
        self.assertIn("hostname SW1", configs["startup"])

    def test_dell_os10_rejects_cli_error_output(self):
        with mock.patch.object(
            nc, "collect_netmiko", return_value={"running": "% Error: insufficient privilege"}
        ):
            with self.assertRaises(nc.CollectError):
                nc.collect("dell_os10", "h", 22, {}, "")


class SaveConfigTest(unittest.TestCase):
    def test_equal_configs_are_not_written(self):
        config = "hostname SW1\nend"
        device = self.make_device(config, config)
        with mock.patch.dict(sys.modules, {"netmiko": mock.Mock(ConnectHandler=lambda **_: device)}):
            result = nc.save_startup("cisco_ios", "10.0.0.1", 22,
                                     {"username": "u", "password": "p"}, "key")

        self.assertEqual(result["saved"], 0)
        self.assertEqual(device.save_calls, 0)

    def test_changed_config_is_written_and_verified(self):
        device = self.make_device("hostname SW1\nend", "hostname OLD\nend")
        with mock.patch.dict(sys.modules, {"netmiko": mock.Mock(ConnectHandler=lambda **_: device)}):
            result = nc.save_startup("dell_force10", "10.0.0.1", 22,
                                     {"username": "u", "password": "p"}, "key")

        self.assertEqual(result["saved"], 1)
        self.assertEqual(device.save_calls, 1)
        self.assertEqual(device.reads, [
            "show running-config", "show startup-config",
            "show running-config", "show startup-config",
        ])

    def test_mismatch_after_write_is_reported(self):
        device = self.make_device("hostname SW1\nend", "hostname OLD\nend", update=False)
        with mock.patch.dict(sys.modules, {"netmiko": mock.Mock(ConnectHandler=lambda **_: device)}):
            with self.assertRaisesRegex(nc.CollectError, "continua apos a gravacao"):
                nc.save_startup("cisco_ios", "10.0.0.1", 22,
                                {"username": "u", "password": "p"}, "key")

        self.assertEqual(device.save_calls, 1)

    def test_platform_without_startup_save_is_rejected(self):
        with self.assertRaisesRegex(nc.CollectError, "nao e suportado"):
            nc.save_startup("panos", "10.0.0.1", 443,
                            {"api_key": "unused"}, "key")

    def test_save_command_dispatches_profile_and_host_arguments(self):
        output = io.StringIO()
        payload = {"ok": 1, "saved": 1, "message": "saved"}
        with mock.patch.object(
            nc, "load_credentials", return_value=({"username": "u"}, {"hmac_key": "k"})
        ), mock.patch.object(nc, "save_startup", return_value=payload) as save, \
                contextlib.redirect_stdout(output):
            nc.main(["script", "save", "cisco_ios", "10.0.0.1", "dell_os10", "", "SW1"])

        self.assertEqual(json.loads(output.getvalue()), payload)
        save.assert_called_once_with("cisco_ios", "10.0.0.1", 22, {"username": "u"}, "k")

    def test_save_command_requires_address_and_write_profile(self):
        for argv, error in (
            (["script", "save", "cisco_ios"], "uso:"),
            (["script", "save", "cisco_ios", "10.0.0.1"], "perfil de gravacao"),
        ):
            output = io.StringIO()
            with mock.patch.object(nc, "load_credentials") as load, \
                    contextlib.redirect_stdout(output):
                nc.main(argv)

            self.assertIn(error, json.loads(output.getvalue())["error"])
            load.assert_not_called()

    @staticmethod
    def make_device(running, startup, update=True):
        class FakeDevice:
            def __init__(self):
                self.saved = False
                self.save_calls = 0
                self.reads = []

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def send_command(self, command, read_timeout):
                self.reads.append(command)
                if command == "show running-config":
                    return running
                return running if self.saved and update else startup

            def save_config(self):
                self.save_calls += 1
                self.saved = True

        return FakeDevice()


class FakeChannel:
    closed = False

    def __init__(self, replies):
        self.replies, self.pending = replies, []

    def send(self, data):
        self.pending = list(self.replies.get(data, []))

    def recv_ready(self):
        return bool(self.pending)

    def recv(self, _size):
        chunk = self.pending.pop(0)
        if chunk.endswith(b"--More--"):
            self.pending = []
        return chunk


class ShellTest(unittest.TestCase):
    def test_answers_pager_and_strips_echo_and_prompt(self):
        channel = FakeChannel({
            "show\n": [b"show\r\nconfig system global\r\n--More--"],
            " ": [b"\r          \r    set hostname x\r\nend\r\n\r\nFW-1 # "],
        })
        text = nc.command_output(channel, "show")
        self.assertIn("config system global", text)
        self.assertIn("    set hostname x", text)
        self.assertNotIn("More", text)
        self.assertNotIn("FW-1", text)


if __name__ == "__main__":
    unittest.main()
