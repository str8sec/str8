"""Unit and integration tests for the self-host installer and compose stack."""

from __future__ import annotations

import json
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

DEPLOY_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEPLOY_DIR.parent
INSTALL_SH = DEPLOY_DIR / "selfhost" / "install.sh"
COMPOSE_SELFHOST = REPO_ROOT / "docker-compose.selfhost.yml"
SOAR_FLOW_SETUP = DEPLOY_DIR / "soar-flow-setup.py"
README_PATH = REPO_ROOT / "README.md"

INTERNAL_SECRET_KEYS = (
    "FLEET_COMMAND_TOKEN",
    "DASHBOARD_LOGIN_TOKEN",
    "ALERT_LOG_TOKEN",
    "SOAR_WEBHOOK_SECRET",
    "SOAR_SETTINGS_ENCRYPTION_KEY",
    "SOAR_INDEXER_PASS",
    "SOAR_FLOW_JWT_SECRET",
    "SOAR_FLOW_ADMIN_PASSWORD",
    "MISP_API_TOKEN",
)


def _parse_env(env_path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in env_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _docker_compose_available() -> bool:
    if not shutil.which("docker"):
        return False
    res = subprocess.run(
        ["docker", "compose", "version"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.returncode == 0


class SelfHostInstallerTests(unittest.TestCase):
    def test_bash_syntax_valid(self) -> None:
        res = subprocess.run(
            ["bash", "-n", str(INSTALL_SH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_no_start_generates_valid_env_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "str8"
            res1 = subprocess.run(
                ["bash", str(INSTALL_SH), "--dir", str(target), "--no-start"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res1.returncode, 0, msg=res1.stdout + res1.stderr)

            compose_dst = target / "docker-compose.yml"
            env_dst = target / ".env"
            self.assertTrue(compose_dst.is_file())
            self.assertTrue(env_dst.is_file())
            self.assertEqual(stat.S_IMODE(env_dst.stat().st_mode), 0o600)

            env1 = _parse_env(env_dst)
            self.assertEqual(env1["PUBLIC_SOAR_URL"], "http://localhost:3000")
            self.assertIn("http://localhost:3000", env1["DASHBOARD_ALLOWED_ORIGINS"])
            self.assertEqual(env1["TRUST_PROXY_IP_HEADERS"], "false")
            self.assertEqual(env1["COMPOSE_PROFILES"], "")
            self.assertGreaterEqual(len(env1["STR8_ADMIN_PASSWORD"]), 20)

            seen_secrets = set()
            for key in INTERNAL_SECRET_KEYS:
                val = env1.get(key, "")
                self.assertGreaterEqual(len(val), 32, msg=f"{key} too short")
                self.assertNotIn(val, seen_secrets, msg=f"duplicate secret for {key}")
                seen_secrets.add(val)

            poll_tokens = json.loads(env1["FLEET_AGENT_POLL_TOKENS_JSON"])
            self.assertIsInstance(poll_tokens, dict)
            self.assertGreaterEqual(len(poll_tokens), 1)
            for aid, tok in poll_tokens.items():
                self.assertTrue(aid)
                self.assertGreaterEqual(len(tok), 32)
                self.assertNotEqual(tok, env1["FLEET_COMMAND_TOKEN"])

            # Re-run must preserve all generated secrets and admin password
            res2 = subprocess.run(
                ["bash", str(INSTALL_SH), "--dir", str(target), "--no-start"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res2.returncode, 0, msg=res2.stdout + res2.stderr)
            env2 = _parse_env(env_dst)
            for key in INTERNAL_SECRET_KEYS + ("STR8_ADMIN_PASSWORD", "FLEET_AGENT_POLL_TOKENS_JSON"):
                self.assertEqual(env1[key], env2[key], msg=f"{key} changed on re-run")

            # soar-flow-setup.py --dry-run must succeed with the generated .env
            dry = subprocess.run(
                [
                    sys.executable,
                    str(SOAR_FLOW_SETUP),
                    "--env-file",
                    str(env_dst),
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dry.returncode, 0, msg=dry.stdout + dry.stderr)
            plan = json.loads(dry.stdout)
            self.assertTrue(plan["dry_run"])
            self.assertEqual(len(plan["workflows"]), 5)

    def test_domain_and_telegram_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "prod"
            res = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--dir",
                    str(target),
                    "--domain",
                    "str8.company.com",
                    "--email",
                    "soc@company.com",
                    "--with-telegram",
                    "--no-start",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            self.assertTrue((target / "Caddyfile").is_file())
            self.assertTrue((target / "docker-compose.yml").is_file())

            env = _parse_env(target / ".env")
            self.assertEqual(env["STR8_DOMAIN"], "str8.company.com")
            self.assertEqual(env["PUBLIC_SOAR_URL"], "https://str8.company.com")
            self.assertEqual(env["PUBLIC_ENROLL_URL"], "https://str8.company.com")
            self.assertEqual(env["DASHBOARD_ALLOWED_ORIGINS"], "https://str8.company.com")
            self.assertEqual(env["TRUST_PROXY_IP_HEADERS"], "true")
            self.assertEqual(env["SOAR_FLOW_COOKIE_SECURE"], "true")
            self.assertEqual(env["COMPOSE_PROFILES"], "caddy,telegram")
            self.assertEqual(env["STR8_ADMIN_EMAIL"], "soc@company.com")

            if _docker_compose_available():
                cfg = subprocess.run(
                    [
                        "docker",
                        "compose",
                        "-f",
                        str(target / "docker-compose.yml"),
                        "--env-file",
                        str(target / ".env"),
                        "config",
                        "-q",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cfg.returncode, 0, msg=cfg.stderr)

    def test_invalid_domain_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for bad in ("bad domain.com", "str8.com;rm -rf /", "a..b.com", "-bad.com"):
                res = subprocess.run(
                    [
                        "bash",
                        str(INSTALL_SH),
                        "--dir",
                        str(Path(tmp) / "bad"),
                        "--domain",
                        bad,
                        "--no-start",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0, msg=f"Accepted invalid domain: {bad}")

    def test_bind_ip_and_public_url_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t1 = Path(tmp) / "bind"
            res1 = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--dir",
                    str(t1),
                    "--bind",
                    "100.84.160.121",
                    "--port",
                    "3000",
                    "--no-start",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res1.returncode, 0, msg=res1.stdout + res1.stderr)
            env1 = _parse_env(t1 / ".env")
            self.assertEqual(env1["PUBLIC_SOAR_URL"], "http://100.84.160.121:3000")
            self.assertEqual(env1["PUBLIC_ENROLL_URL"], "http://100.84.160.121:3000")
            self.assertIn("http://100.84.160.121:3000", env1["DASHBOARD_ALLOWED_ORIGINS"])

            t2 = Path(tmp) / "puburl"
            res2 = subprocess.run(
                [
                    "bash",
                    str(INSTALL_SH),
                    "--dir",
                    str(t2),
                    "--public-url",
                    "http://20.11.58.25:3000/",
                    "--no-start",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res2.returncode, 0, msg=res2.stdout + res2.stderr)
            env2 = _parse_env(t2 / ".env")
            self.assertEqual(env2["PUBLIC_SOAR_URL"], "http://20.11.58.25:3000")
            self.assertEqual(env2["PUBLIC_ENROLL_URL"], "http://20.11.58.25:3000")
            self.assertIn("http://20.11.58.25:3000", env2["DASHBOARD_ALLOWED_ORIGINS"])

    def test_web_setup_leaves_admin_password_empty_and_enables_first_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "str8-web-setup"
            res = subprocess.run(
                ["bash", str(INSTALL_SH), "--dir", str(target), "--web-setup", "--no-start"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            env = _parse_env(target / ".env")
            self.assertEqual(env["STR8_ADMIN_PASSWORD"], "")
            self.assertEqual(env["FLEET_WEB_FIRST_RUN_SETUP"], "true")

    def test_rerun_preserves_v16_v21_and_custom_env_vars_and_caddyfile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "str8-preserve"
            res1 = subprocess.run(
                ["bash", str(INSTALL_SH), "--dir", str(target), "--no-start"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res1.returncode, 0, msg=res1.stdout + res1.stderr)
            self.assertTrue((target / "Caddyfile").is_file())

            env_path = target / ".env"
            extra = (
                "\nSLACK_WEBHOOK_URL=https://hooks.slack.com/services/T1/B2/C3\n"
                "SOAR_ALLOW_PRIVATE_IP_BLOCK=true\n"
                "FLEET_METRICS_PUBLIC=true\n"
                "TRUST_CF_HEADERS=true\n"
                "CUSTOM_SITE_TAG=lab-east-01\n"
            )
            env_path.write_text(env_path.read_text(encoding="utf-8") + extra, encoding="utf-8")

            res2 = subprocess.run(
                ["bash", str(INSTALL_SH), "--dir", str(target), "--no-start"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res2.returncode, 0, msg=res2.stdout + res2.stderr)
            env2 = _parse_env(env_path)
            self.assertEqual(env2["SLACK_WEBHOOK_URL"], "https://hooks.slack.com/services/T1/B2/C3")
            self.assertEqual(env2["SOAR_ALLOW_PRIVATE_IP_BLOCK"], "true")
            self.assertEqual(env2["FLEET_METRICS_PUBLIC"], "true")
            self.assertEqual(env2["TRUST_CF_HEADERS"], "true")
            self.assertEqual(env2["CUSTOM_SITE_TAG"], "lab-east-01")

    def test_readme_has_no_personal_domain(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        self.assertNotIn("raviarnan.dev", readme)
        self.assertTrue(COMPOSE_SELFHOST.is_file())


if __name__ == "__main__":
    unittest.main()
