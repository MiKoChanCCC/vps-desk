import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src-tauri" / "remote"))

import agent  # noqa: E402


class AgentUnitTests(unittest.TestCase):
    def test_validate_account_rejects_root_and_invalid_chars(self):
        with self.assertRaises(RuntimeError):
            agent.validate_account("root", "dev-1234", "")
        with self.assertRaises(RuntimeError):
            agent.validate_account("BadUser", "dev-1234", "")
        with self.assertRaises(RuntimeError):
            agent.validate_account("work", "bad host!", "")
        with self.assertRaises(RuntimeError):
            agent.validate_account("work", "dev-1234", "short")
        agent.validate_account("work", "dev-a1b2c3d4", "")
        agent.validate_account("work", "dev-a1b2c3d4", "StrongPass12345!")

    def test_desktop_font_packages_select_regional_non_cjk_fonts(self):
        self.assertEqual(
            agent.desktop_font_packages("en_US.UTF-8"),
            ["fonts-liberation"],
        )
        self.assertEqual(
            agent.desktop_font_packages("ja_JP.UTF-8"),
            ["fonts-liberation", "fonts-ipafont-gothic"],
        )
        self.assertEqual(
            agent.desktop_font_packages("ko_KR.UTF-8"),
            ["fonts-liberation", "fonts-nanum"],
        )

    def test_rewrite_xrdp_ini_forces_loopback_only(self):
        sample = (
            "[Globals]\nini_version=1\nport=3389\nallow_channels=false\nsecurity_layer=negotiate\n"
            "[Channels]\ncliprdr=false\n"
        )
        updated = agent.rewrite_xrdp_ini(sample)
        self.assertIn("port=tcp://127.0.0.1:3389\n", updated)
        self.assertNotIn("port=3389\n", updated)
        self.assertIn("allow_channels=true\n", updated)
        self.assertIn("cliprdr=true\n", updated)
        self.assertIn("rdpdr=true\n", updated)
        self.assertIn("drdynvc=true\n", updated)
        # Idempotent when already loopback + clipboard enabled
        self.assertEqual(agent.rewrite_xrdp_ini(updated), updated)
        # Refuses non-standard custom port
        with self.assertRaises(RuntimeError):
            agent.rewrite_xrdp_ini("[Globals]\nport=3399\n")

    def test_is_xrdp_loopback_only_accepts_loopback_and_rejects_empty_or_public(self):
        self.assertFalse(agent.is_xrdp_loopback_only(""))
        self.assertTrue(
            agent.is_xrdp_loopback_only(
                'LISTEN 0 2 127.0.0.1:3389 0.0.0.0:* users:(("xrdp",pid=123,fd=7))'
            )
        )
        self.assertTrue(
            agent.is_xrdp_loopback_only(
                'LISTEN 0 2 [::ffff:127.0.0.1]:3389 [::]:* users:(("xrdp",pid=123,fd=7))'
            )
        )
        self.assertFalse(
            agent.is_xrdp_loopback_only(
                'LISTEN 0 2 0.0.0.0:3389 0.0.0.0:* users:(("xrdp",pid=123,fd=7))'
            )
        )
        self.assertFalse(
            agent.is_xrdp_loopback_only(
                'LISTEN 0 2 *:3389 *:* users:(("xrdp",pid=123,fd=7))'
            )
        )

    def test_rewrite_sesman_ini_enforces_no_root_and_persistence(self):
        sample = (
            "[Security]\nAllowRootLogin=true\n;RestrictOutboundClipboard=all\n"
            "[Sessions]\nMaxSessions=50\nKillDisconnected=true\n"
            "DisconnectedTimeLimit=60\nIdleTimeLimit=120\n"
        )
        updated = agent.rewrite_sesman_ini(sample)
        self.assertIn("AllowRootLogin=false", updated)
        self.assertIn("RestrictOutboundClipboard=none", updated)
        self.assertIn("RestrictInboundClipboard=none", updated)
        self.assertIn("MaxSessions=1", updated)
        self.assertIn("KillDisconnected=false", updated)
        self.assertIn("DisconnectedTimeLimit=0", updated)
        self.assertIn("IdleTimeLimit=0", updated)
        # Idempotent
        self.assertEqual(agent.rewrite_sesman_ini(updated), updated)

    def test_update_hosts_line_replaces_or_appends_127_0_1_1(self):
        replaced = agent.update_hosts_content("127.0.0.1 localhost\n127.0.1.1 oldhost\n", "dev-1234")
        self.assertIn("127.0.1.1 dev-1234\n", replaced)
        self.assertNotIn("oldhost", replaced)

        appended = agent.update_hosts_content("127.0.0.1 localhost\n", "dev-5678")
        self.assertIn("127.0.1.1 dev-5678\n", appended)

    def test_locale_packages_maps_language_codes(self):
        self.assertEqual(agent.locale_packages("en_US.UTF-8"), ["language-pack-en", "language-pack-gnome-en"])
        self.assertEqual(agent.locale_packages("ja_JP.UTF-8"), ["language-pack-ja", "language-pack-gnome-ja"])
        self.assertEqual(agent.locale_packages("de_DE.UTF-8"), ["language-pack-de", "language-pack-gnome-de"])

    def test_parse_claude_manifest_checksum_extracts_sha256(self):
        sha = "a" * 64
        manifest = {
            "platforms": {
                "linux-x64": {"checksum": sha},
                "linux-arm64": {"checksum": "b" * 64},
            }
        }
        self.assertEqual(
            agent.parse_claude_manifest_checksum(manifest, "x86_64"),
            ("linux-x64", sha),
        )
        self.assertEqual(
            agent.parse_claude_manifest_checksum(manifest, "aarch64"),
            ("linux-arm64", "b" * 64),
        )
        with self.assertRaises(RuntimeError):
            agent.parse_claude_manifest_checksum({"platforms": {}}, "x86_64")

    def test_egress_probe_falls_back_to_stdlib_ipv4_without_mutating_apt_when_curl_missing(self):
        with mock.patch.object(agent.shutil, "which", return_value=None), \
             mock.patch.object(agent, "apt") as mock_apt, \
             mock.patch.object(agent, "stdlib_egress_probe", return_value="8.8.8.8") as mock_stdlib:
            ip = agent.egress_probe()
            self.assertEqual(ip, "8.8.8.8")
            mock_stdlib.assert_called_once()
            mock_apt.assert_not_called()

    def test_validate_timezone_syntax_checks_pattern_before_zoneinfo_lookup(self):
        agent.validate_timezone_syntax("America/Los_Angeles")
        with self.assertRaises(RuntimeError):
            agent.validate_timezone_syntax("../etc/passwd")
        with self.assertRaises(RuntimeError):
            agent.validate_timezone_syntax("")

    def test_format_host_port_handles_ipv4_hostname_and_ipv6(self):
        self.assertEqual(agent.format_host_port("203.0.113.10", 3425), "203.0.113.10:3425")
        self.assertEqual(agent.format_host_port("vps.example.com", 3425), "vps.example.com:3425")
        self.assertEqual(agent.format_host_port("2001:db8::1", 3425), "[2001:db8::1]:3425")
        self.assertEqual(agent.format_host_port("[2001:db8::1]", 3425), "[2001:db8::1]:3425")

    def test_normalize_allow_ips_validates_and_deduplicates(self):
        self.assertEqual(
            agent.normalize_allow_ips(["203.0.113.5", " 203.0.113.5 ", "198.51.100.0/24", "2001:db8::1"]),
            ["203.0.113.5", "198.51.100.0/24", "2001:db8::1"],
        )
        with self.assertRaises(RuntimeError):
            agent.normalize_allow_ips(["not-an-ip"])
        with self.assertRaises(RuntimeError):
            agent.normalize_allow_ips(["203.0.113.5/99"])

    def test_build_magpie_docker_run_args_supports_all_three_modes(self):
        # 1. tailscale mode
        ts_args = agent.build_magpie_docker_run_args(
            "abc1234567890def",
            "203.0.113.10",
            mode="tailscale",
            tailscale_ip="100.64.1.23",
        )
        self.assertIn("ghcr.io/yetone/magpie:latest", ts_args)
        self.assertIn("3425:3425", ts_args)
        self.assertIn("127.0.0.1:3430:3430", ts_args)
        self.assertIn("MAGPIE_WEB_KEY=abc1234567890def", ts_args)
        self.assertIn("MAGPIE_PUBLIC_URL=http://100.64.1.23:3425", ts_args)
        allow_env = next(a for a in ts_args if a.startswith("MAGPIE_ALLOW_IPS="))
        self.assertIn("100.64.0.0/10", allow_env)
        self.assertIn("172.16.0.0/12", allow_env)
        self.assertEqual(ts_args[-4:], ["web", "--addr", "0.0.0.0:3430", "--no-open"])

        # 2. direct_ip mode with whitelist + IPv6 host
        direct_args = agent.build_magpie_docker_run_args(
            "abc1234567890def",
            "2001:db8::1",
            mode="direct_ip",
            allowed_ips=["198.51.100.7", "203.0.113.0/24"],
        )
        self.assertIn("3425:3425", direct_args)
        self.assertIn("MAGPIE_PUBLIC_URL=http://[2001:db8::1]:3425", direct_args)
        direct_allow = next(a for a in direct_args if a.startswith("MAGPIE_ALLOW_IPS="))
        self.assertIn("198.51.100.7", direct_allow)
        self.assertIn("203.0.113.0/24", direct_allow)
        self.assertIn("127.0.0.1", direct_allow)

        # 2b. direct_ip mode without whitelist omits MAGPIE_ALLOW_IPS
        open_args = agent.build_magpie_docker_run_args(
            "abc1234567890def",
            "203.0.113.10",
            mode="direct_ip",
            allowed_ips=[],
        )
        self.assertFalse(any(a.startswith("MAGPIE_ALLOW_IPS=") for a in open_args))

        # 3. ssh_tunnel mode binds gateway strictly to loopback
        ssh_args = agent.build_magpie_docker_run_args(
            "abc1234567890def",
            "203.0.113.10",
            mode="ssh_tunnel",
        )
        self.assertIn("127.0.0.1:3425:3425", ssh_args)
        self.assertNotIn("3425:3425", ssh_args)
        self.assertIn("MAGPIE_PUBLIC_URL=http://127.0.0.1:13425", ssh_args)
        ssh_allow = next(a for a in ssh_args if a.startswith("MAGPIE_ALLOW_IPS="))
        self.assertNotIn("100.64.0.0/10", ssh_allow)
        self.assertIn("127.0.0.1", ssh_allow)

    def test_extract_magpie_gateway_key_parses_sk_magpie_token(self):
        out = "created gateway key vps-desk-client\nsk-magpie-key-abcDEF123_456\n"
        self.assertEqual(agent.extract_magpie_gateway_key(out), "sk-magpie-key-abcDEF123_456")
        self.assertEqual(agent.extract_magpie_gateway_key("no key here"), "")

    def test_install_magpie_claude_code_answers_yes_prompt_via_stdin_when_flag_unsupported(self):
        fake_fail = mock.Mock(returncode=2, stdout="", stderr="unknown flag: --yes")
        fake_ok = mock.Mock(returncode=0, stdout="Download it? [y/N] installed to /config/cache/magpie/claude-code\n", stderr="")
        with mock.patch.object(agent, "run", side_effect=[fake_fail, fake_ok]) as mock_run:
            agent.install_magpie_claude_code()
            self.assertEqual(mock_run.call_count, 2)
            second_args, second_kwargs = mock_run.call_args_list[1]
            self.assertIn("-i", second_args[0])
            self.assertEqual(second_kwargs.get("stdin"), "y\n")

    def test_wireguard_helpers_render_nat_server_and_ics_compatible_client_conf(self):
        self.assertEqual(
            agent.detect_default_ipv4_interface("default via 203.0.113.1 dev ens3 proto dhcp metric 100\n"),
            "ens3",
        )
        with self.assertRaises(RuntimeError):
            agent.detect_default_ipv4_interface("no default route")

        server_conf = agent.render_wg_server_conf("SRV_PRIV", "CLI_PUB", "PSK", 51820, "ens3")
        self.assertIn("Address = 10.66.66.1/24", server_conf)
        self.assertIn("ListenPort = 51820", server_conf)
        self.assertIn("MASQUERADE", server_conf)
        self.assertIn("-o ens3", server_conf)
        self.assertIn("--clamp-mss-to-pmtu", server_conf)
        self.assertIn("AllowedIPs = 10.66.66.2/32", server_conf)

        client_conf = agent.render_wg_client_conf("CLI_PRIV", "SRV_PUB", "PSK", "203.0.113.10", 51820)
        self.assertIn("Endpoint = 203.0.113.10:51820", client_conf)
        self.assertIn("AllowedIPs = 0.0.0.0/1, 128.0.0.0/1", client_conf)
        self.assertIn("DNS = 1.1.1.1, 8.8.8.8", client_conf)
        self.assertIn("PersistentKeepalive = 25", client_conf)

        with self.assertRaises(RuntimeError):
            agent.validate_wg_port(0)
        with self.assertRaises(RuntimeError):
            agent.validate_wg_port(70000)

    def test_is_ufw_active_forces_c_locale_for_non_english_vps(self):
        captured = {}

        def fake_run(cmd, check=True, timeout=60, env=None, stdin=None):
            captured["cmd"] = cmd
            captured["env"] = env
            return agent.subprocess.CompletedProcess(cmd, 0, stdout="Status: active\n", stderr="")

        with mock.patch.object(agent.shutil, "which", return_value="/usr/sbin/ufw"), mock.patch.object(
            agent, "run", side_effect=fake_run
        ):
            self.assertTrue(agent.is_ufw_active())
            self.assertEqual(captured["cmd"], ["ufw", "status"])
            self.assertEqual(captured["env"].get("LC_ALL"), "C")
            self.assertEqual(captured["env"].get("LANG"), "C")


if __name__ == "__main__":
    unittest.main()
