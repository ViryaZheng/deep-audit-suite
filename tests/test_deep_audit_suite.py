#!/usr/bin/env python3
"""深度安全审计套件端到端单元测试（覆盖 glm-env-setup / whitebox-deep-audit / blackbox-deep-audit）。"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SUITE_ROOT = Path(__file__).resolve().parents[1]
SETUP_SCRIPT = SUITE_ROOT / "skills" / "glm-env-setup" / "scripts" / "setup_env.py"
WHITEBOX_SCRIPT = SUITE_ROOT / "skills" / "whitebox-deep-audit" / "scripts" / "run_whitebox_audit.py"
BLACKBOX_SCRIPT = SUITE_ROOT / "skills" / "blackbox-deep-audit" / "scripts" / "run_blackbox_audit.py"


class DeepAuditSuiteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.env_file = self.root / "sec-audit.env"
        self.sample_repo = self.root / "sample-repo"
        self.sample_repo.mkdir()
        (self.sample_repo / "app.py").write_text("def ok(): return True\n", encoding="utf-8")

        self.scope_file = self.root / "authorized_scope.json"
        self.scope_file.write_text(
            json.dumps(
                {
                    "authorization_id": "AUTH-TEST-001",
                    "authorization_owner": "SecOps",
                    "environment": "staging",
                    "non_destructive_only": True,
                    "allowed_hosts": ["localhost", "staging.corp.internal"],
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run(self, script: Path, args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        for k in list(env.keys()):
            if k.startswith("AUDIT_") or k == "SEC_AUDIT_ENV_FILE":
                env.pop(k, None)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(script), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
        )

    def test_01_glm_env_setup_public_and_onprem_permissions_and_masking(self) -> None:
        # 1) 缺 Key 必须报错
        res_fail = self._run(
            SETUP_SCRIPT,
            ["--env-file", str(self.env_file), "--profile", "public-zdr"],
            extra_env={"INPUT_GLM_KEY": ""},
        )
        self.assertEqual(res_fail.returncode, 2)

        # 2) 国企纯内网私有化配置写入 + 权限 0600 + 离线指南输出 + 不回显明文 Key
        secret = "sk-test-secret-9988776655"
        res_ok = self._run(
            SETUP_SCRIPT,
            [
                "--env-file",
                str(self.env_file),
                "--profile",
                "onprem-airgap",
                "--api-base",
                "https://glm.intranet.corp/v1",
                "--model",
                "glm-5.3",
                "--sandbox-image",
                "registry.intranet.corp/sec/sandbox:1.0",
                "--api-key-env",
                "INPUT_GLM_KEY",
            ],
            extra_env={"INPUT_GLM_KEY": secret},
        )
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        self.assertNotIn(secret, res_ok.stdout)
        self.assertIn("docker save", res_ok.stdout)
        self.assertIn("docker load", res_ok.stdout)
        mode = stat.S_IMODE(self.env_file.stat().st_mode)
        self.assertEqual(mode, 0o600)

        # 3) --status 输出脱敏 JSON
        res_status = self._run(SETUP_SCRIPT, ["--env-file", str(self.env_file), "--status"])
        self.assertEqual(res_status.returncode, 0)
        data = json.loads(res_status.stdout)
        self.assertTrue(data["configured"])
        self.assertEqual(data["profile"], "onprem-airgap")
        self.assertNotIn(secret, res_status.stdout)
        self.assertEqual(data["api_key_masked"], "sk-t...6655")

    def test_02_whitebox_requires_env_and_disables_telemetry(self) -> None:
        # 未配置环境时引导去 glm-env-setup
        res_no_env = self._run(
            WHITEBOX_SCRIPT,
            ["--target", str(self.sample_repo), "--env-file", str(self.env_file), "--dry-run"],
        )
        self.assertEqual(res_no_env.returncode, 2)
        self.assertIn("glm-env-setup", res_no_env.stderr)

        # 配好环境后 dry-run 必须强制关闭遥测
        self._run(
            SETUP_SCRIPT,
            [
                "--env-file",
                str(self.env_file),
                "--profile",
                "public-zdr",
                "--provider",
                "coding-plan",
                "--model",
                "glm-5.3",
            ],
            extra_env={"INPUT_GLM_KEY": "sk-dummy-key-1234567890"},
        )
        res_dry = self._run(
            WHITEBOX_SCRIPT,
            [
                "--target",
                str(self.sample_repo),
                "--env-file",
                str(self.env_file),
                "--scan-mode",
                "quick",
                "--max-budget",
                "3",
                "--dry-run",
            ],
        )
        self.assertEqual(res_dry.returncode, 0, res_dry.stderr)
        plan = json.loads(res_dry.stdout)
        self.assertEqual(plan["status"], "dry-run-ok")
        self.assertTrue(plan["telemetry_disabled"])
        self.assertEqual(plan["model"], "openai/glm-5.3")
        self.assertEqual(plan["max_budget_usd"], 3.0)

    def test_03_whitebox_end_to_end_sandbox_filter_and_cwe_collapse(self) -> None:
        # 构造模拟隔离引擎产出：2 条共享同一控制点的实证 CWE-862 + 1 条未验证噪声
        raw_dir = self.root / "raw_wb_run"
        raw_dir.mkdir()
        (raw_dir / "run.json").write_text(
            json.dumps({"status": "completed", "llm_usage": {"cost": 0.42}}),
            encoding="utf-8",
        )
        (raw_dir / "vulnerabilities.json").write_text(
            json.dumps(
                [
                    {
                        "title": "订单详情接口缺少归属校验",
                        "cwe": "CWE-862",
                        "severity": "high",
                        "verified": True,
                        "control_point": "src/auth/ownership.py::assert_owner",
                        "root_cause": "共享所有权校验函数 assert_owner 仅校验登录态，未比对资源 tenant_id/owner_id。",
                        "poc_description": "沙盒内以用户 B 会话请求用户 A 的订单 ID，返回 200 及完整订单内容。",
                        "remediation_steps": "在 src/auth/ownership.py::assert_owner 统一比对 resource.owner_id == current_user.id。",
                        "code_locations": [
                            {
                                "file": "src/auth/ownership.py",
                                "start_line": 42,
                                "symbol": "assert_owner",
                                "fix_before": "if not current_user: raise PermissionError()",
                                "fix_after": "if not current_user or resource.owner_id != current_user.id: raise PermissionError()",
                            }
                        ],
                    },
                    {
                        "title": "订单导出接口同样绕过归属校验",
                        "cwe": "862",
                        "severity": "high",
                        "verified": True,
                        "control_point": "src/auth/ownership.py::assert_owner",
                        "poc_description": "沙盒内以用户 B 导出用户 A 的订单 CSV，成功下载非本人数据。",
                        "code_locations": [{"file": "src/api/export.py", "start_line": 88}],
                    },
                    {
                        "title": "疑似过时加密算法（未验证猜测）",
                        "cwe": "CWE-327",
                        "severity": "medium",
                        "verified": False,
                        "description": "静态关键字匹配到 md5，未验证是否仅用于非安全缓存键。",
                    },
                ],
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

        out_root = self.root / "audit_runs"
        res = self._run(
            WHITEBOX_SCRIPT,
            [
                "--target",
                str(self.sample_repo),
                "--ingest-raw-dir",
                str(raw_dir),
                "--output-root",
                str(out_root),
            ],
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        summary = json.loads(res.stdout)
        # 2 条同根因表象折叠为 1 个 CWE-862 根因，1 条未验证噪声被丢弃
        self.assertEqual(summary["verified_root_causes"], 1)
        self.assertEqual(summary["dropped_unverified"], 1)

        report_text = Path(summary["report_path"]).read_text(encoding="utf-8")
        self.assertIn("CWE-862", report_text)
        self.assertIn("归并 2 处关联表象", report_text)
        self.assertIn("已拦截的未验证噪声**：1 条", report_text)
        self.assertIn("assert_owner", report_text)
        # 报告面向客户，不得泄露第三方引擎名称
        self.assertNotIn("strix", report_text.lower())

    def test_04_blackbox_authorization_and_budget_hard_gates(self) -> None:
        self._run(
            SETUP_SCRIPT,
            [
                "--env-file",
                str(self.env_file),
                "--profile",
                "public-zdr",
                "--provider",
                "coding-plan",
                "--model",
                "glm-5.3",
            ],
            extra_env={"INPUT_GLM_KEY": "sk-dummy-key-1234567890"},
        )

        # 1) 缺少 --authorized 硬拦截
        r1 = self._run(
            BLACKBOX_SCRIPT,
            [
                "--target",
                "https://staging.corp.internal",
                "--scope-file",
                str(self.scope_file),
                "--env-file",
                str(self.env_file),
                "--dry-run",
            ],
        )
        self.assertEqual(r1.returncode, 2)
        self.assertIn("授权护栏拦截", r1.stderr)

        # 2) 未在白名单的外部域名硬拦截
        r2 = self._run(
            BLACKBOX_SCRIPT,
            [
                "--target",
                "https://unauthorized.external.com",
                "--scope-file",
                str(self.scope_file),
                "--authorized",
                "--env-file",
                str(self.env_file),
                "--dry-run",
            ],
        )
        self.assertEqual(r2.returncode, 2)
        self.assertIn("不在授权白名单", r2.stderr)

        # 3) 超预算硬拦截
        r3 = self._run(
            BLACKBOX_SCRIPT,
            [
                "--target",
                "https://staging.corp.internal",
                "--scope-file",
                str(self.scope_file),
                "--authorized",
                "--max-budget",
                "500",
                "--env-file",
                str(self.env_file),
                "--dry-run",
            ],
        )
        self.assertEqual(r3.returncode, 2)
        self.assertIn("预算护栏拦截", r3.stderr)

        # 4) 白名单内 + 显式授权 + 合法预算 dry-run 通过且强制禁用遥测
        r4 = self._run(
            BLACKBOX_SCRIPT,
            [
                "--target",
                "https://staging.corp.internal/api",
                "--scope-file",
                str(self.scope_file),
                "--authorized",
                "--max-budget",
                "5",
                "--env-file",
                str(self.env_file),
                "--dry-run",
            ],
        )
        self.assertEqual(r4.returncode, 0, r4.stderr)
        plan = json.loads(r4.stdout)
        self.assertEqual(plan["status"], "dry-run-ok")
        self.assertTrue(plan["telemetry_disabled"])
        self.assertEqual(plan["authorization_id"], "AUTH-TEST-001")

    def test_05_blackbox_end_to_end_ingest_and_report(self) -> None:
        raw_dir = self.root / "raw_bb_run"
        raw_dir.mkdir()
        (raw_dir / "run.json").write_text(
            json.dumps({"status": "completed", "llm_usage": {"cost": 0.65}}),
            encoding="utf-8",
        )
        (raw_dir / "vulnerabilities.json").write_text(
            json.dumps(
                [
                    {
                        "title": "预发网关 /internal/metrics 未鉴权暴露",
                        "cwe": "CWE-306",
                        "severity": "high",
                        "verified": True,
                        "control_point": "gateway/nginx.conf::location_/internal",
                        "endpoint": "https://staging.corp.internal/internal/metrics",
                        "poc_description": "沙盒内未携带 Token 访问 /internal/metrics，直接返回 200 及内部运行指标。",
                        "remediation_steps": "在网关统一对 /internal/* 路径增加内网源 IP 白名单与强制鉴权。",
                    },
                    {
                        "title": "疑似版本头信息泄露（未实证）",
                        "cwe": "CWE-200",
                        "severity": "low",
                        "verified": False,
                    },
                ],
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        out_root = self.root / "audit_runs_bb"
        res = self._run(
            BLACKBOX_SCRIPT,
            [
                "--target",
                "https://staging.corp.internal",
                "--scope-file",
                str(self.scope_file),
                "--authorized",
                "--max-budget",
                "5",
                "--ingest-raw-dir",
                str(raw_dir),
                "--output-root",
                str(out_root),
            ],
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        summary = json.loads(res.stdout)
        self.assertEqual(summary["verified_root_causes"], 1)
        self.assertEqual(summary["dropped_unverified"], 1)
        report_text = Path(summary["report_path"]).read_text(encoding="utf-8")
        self.assertIn("CWE-306", report_text)
        self.assertNotIn("strix", report_text.lower())

    def test_06_budget_exhausted_never_shows_green_pass(self) -> None:
        raw_dir = self.root / "raw_budget_hit"
        raw_dir.mkdir()
        (raw_dir / "run.json").write_text(
            json.dumps(
                {
                    "status": "completed",
                    "llm_usage": {
                        "requests": 87,
                        "input_tokens": 7859562,
                        "input_tokens_details": [{"cached_tokens": 7500000}],
                        "output_tokens": 43599,
                        "cost": 1.97,
                    },
                }
            ),
            encoding="utf-8",
        )
        (raw_dir / "vulnerabilities.json").write_text("[]", encoding="utf-8")
        out_root = self.root / "audit_runs_budget"
        res = self._run(
            WHITEBOX_SCRIPT,
            [
                "--target",
                str(self.sample_repo),
                "--max-budget",
                "2.0",
                "--ingest-raw-dir",
                str(raw_dir),
                "--output-root",
                str(out_root),
            ],
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        summary = json.loads(res.stdout)
        report_text = Path(summary["report_path"]).read_text(encoding="utf-8")
        self.assertIn("因触达预算上限提前中止", report_text)
        self.assertNotIn("未发现通过沙盒实证的高置信度漏洞 ✅", report_text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
