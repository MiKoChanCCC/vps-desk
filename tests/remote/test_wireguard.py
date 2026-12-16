import ipaddress
import itertools
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src-tauri" / "remote"))

import agent  # noqa: E402


class WireGuardTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.conf = self.root / "vpsdesk.conf"
        self.state = self.root / "wireguard.json"
        self.forward = self.root / "forward.conf"
        self.keys = itertools.count()
        self.device = "a" * 32
        self.running = False
        self.commands = []
        self.fail = None
        self.ufw = False
        self.enabled = False
        patches = mock.patch.multiple(
            agent, STATE=self.root, WG_CONF_PATH=self.root / "wg0.conf", WG_FORWARD_PATH=self.forward,
            run=self.run_command, apt=mock.Mock(), log=mock.Mock(),
            is_ufw_active=lambda strict=False: self.ufw, wireguard_interface_running=lambda name: self.running,
        )
        patches.start()
        self.addCleanup(patches.stop)

    def run_command(self, args, **kwargs):
        self.commands.append(args)
        if self.fail and args[:len(self.fail)] == self.fail:
            self.fail = None
            raise RuntimeError("injected failure")
        output = ""
        code = 0
        if args[:2] == ["systemctl", "is-active"]:
            code = int(not self.running)
        elif args[:2] == ["systemctl", "is-enabled"]:
            code = int(not self.enabled)
        elif args[0] == "systemctl":
            if args[1] in ("start", "stop"):
                self.running = args[1] == "start"
            if args[1] in ("enable", "disable"):
                self.enabled = args[1] == "enable"
        elif args[:2] == ["ip", "-j"]:
            output = '[]'
        elif args[:4] == ["ip", "-4", "route", "get"]:
            output = "1.1.1.1 via 192.0.2.1 dev ens18"
        elif args[:2] == ["sysctl", "-n"]:
            output = "1"
        elif args[:2] == ["wg", "show"] and len(args) == 4:
            values = [line.split(" = ")[1] for line in self.conf.read_text().splitlines()
                      if line.startswith("PublicKey = ")]
            output = {"peers": "\n".join(values), "public-key": "public-private0",
                      "listen-port": "51820"}[args[3]]
        elif args == ["wg", "genkey"]:
            output = f"private{next(self.keys)}"
        elif args == ["wg", "pubkey"]:
            output = "public-" + kwargs["stdin"].strip()
        elif args == ["wg", "genpsk"]:
            output = f"psk{next(self.keys)}"
        return subprocess.CompletedProcess(args, code, output, "")

    def deploy(self, port=51820):
        agent.setup_wireguard({"deviceId": self.device, "listenPort": port, "publicHost": "192.0.2.1"})

    def test_existing_unrelated_interfaces_and_networks_are_preserved(self):
        old = self.root / "wg0.conf"
        old.write_text("other")
        self.conf.write_text("other")
        self.assertEqual(agent.select_wg_interface(), "vpsdesk1")
        self.assertEqual(old.read_text(), "other")
        used = ipaddress.ip_network("10.66.0.0/16")
        chosen = agent.choose_wg_network([{"dst": str(used)}, {"dst": "default"}])
        self.assertFalse(ipaddress.ip_network(chosen).overlaps(used))

    def test_distinct_clients_idempotent_and_no_mutation_on_details(self):
        self.deploy()
        first = agent.read_wireguard_info("", self.device, True)
        other = "b" * 32
        self.assertEqual(agent.read_wireguard_info("", other)["clientConfig"], "")
        second = agent.read_wireguard_info("", other, True)
        self.assertNotEqual(first["clientAddress"], second["clientAddress"])
        self.assertNotEqual(first["clientConfig"], second["clientConfig"])
        self.assertEqual(agent.read_wireguard_info("", other, True), second)
        self.assertEqual(self.conf.read_text().count("[Peer]"), 2)
        self.assertEqual(sum(args[:2] == ["wg", "set"] for args in self.commands), 1)
        self.assertIn(["ip", "-4", "route", "get", "1.1.1.1", "from", "10.66.66.2", "iif", "vpsdesk"], self.commands)

    def test_reject_changed_config_before_restart(self):
        self.deploy()
        self.conf.write_text("manual changes")
        with self.assertRaisesRegex(RuntimeError, "修改"):
            self.deploy()
        self.assertEqual(self.conf.read_text(), "manual changes")
        self.assertTrue(self.running)

    def test_legacy_peer_preserved_during_enrollment(self):
        self.conf = self.root / "wg0.conf"
        self.conf.write_text(agent.render_wg_server_conf("private0", "pub", "psk", 51820, "ens18"))
        old = self.conf.read_text()
        self.state.write_text(json.dumps(dict(
            publicHost="192.0.2.10", listenPort=51820, outboundInterface="ens18",
            serverPublicKey="public-private0", serverPrivateKey="private0",
            clientPrivateKey="priv", clientPublicKey="pub", presharedKey="psk",
        )))
        self.running = True
        new = agent.read_wireguard_info("", self.device, True)
        self.assertEqual(new["clientAddress"], "10.66.66.3/32")
        self.assertTrue(self.conf.read_text().startswith(old))
        self.assertEqual(agent.read_wireguard_info()["clientAddress"], "10.66.66.2/32")

    def test_ufw_failure_rolls_back_new_deployment(self):
        self.ufw = True
        self.fail = ["ufw", "allow"]
        with self.assertRaisesRegex(RuntimeError, "injected"):
            self.deploy()
        self.assertFalse(self.running or self.enabled)
        self.assertFalse(self.conf.exists() or self.forward.exists() or self.state.exists())

    def test_service_start_failure_restores_active_configuration(self):
        self.deploy()
        old = (self.state.read_bytes(), self.conf.read_bytes())
        self.fail = ["systemctl", "start"]
        with self.assertRaisesRegex(RuntimeError, "injected"):
            self.deploy(51999)
        self.assertTrue(self.running and self.enabled)
        self.assertEqual(old, (self.state.read_bytes(), self.conf.read_bytes()))
        deleted = [cmd for cmd in self.commands if cmd[0] == "iptables" and "-D" in cmd]
        self.assertEqual(len(deleted), 4)
        self.assertTrue(all("vps-desk-vpsdesk" in cmd for cmd in deleted))

    def test_failed_peer_registration_restores_file(self):
        self.deploy()
        old = self.conf.read_bytes()
        self.fail = ["wg", "set"]
        with self.assertRaisesRegex(RuntimeError, "injected"):
            agent.read_wireguard_info("", "b" * 32, True)
        self.assertEqual(old, self.conf.read_bytes())
        self.assertEqual(len(agent.read_wireguard_config()["clients"]), 1)

    def test_egress_probe_uses_second_provider(self):
        with mock.patch.object(agent.shutil, "which", return_value="curl"), mock.patch.object(
                agent, "run", side_effect=[RuntimeError("timeout"), mock.Mock(stdout="203.0.113.5\n")]):
            self.assertEqual(agent.egress_probe(), "203.0.113.5")
