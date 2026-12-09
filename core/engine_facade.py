#!/usr/bin/env python3
"""统一深度安全审计封装层（Engine Facade + 沙盒实证过滤 + CWE 根因折叠 + 中文 Fix 报告生成）。

职责边界：
1. 读取 ~/.config/sec-audit/env（由 glm-env-setup 生成），将统一业务环境变量翻译给底层隔离审计引擎；
2. 强制关闭第三方遥测（STRIX_TELEMETRY=false），防止内网/企业环境外发任何信标；
3. 将底层引擎产出（vulnerabilities.json / findings.sarif / run.json）归一化到统一目录 audit_runs/<run-id>/；
4. 强制执行两条硬规则：
   - 【必须沙盒验证过】：丢弃缺少沙盒验证证据（verified=False 且无复现步骤/验证产出）的纯猜测告警；
   - 【必须抓 CWE 本质】：按 (cwe, 共享控制点/资产路径) 将重复表象合并为根因条目，给出最小根因 Fix 建议。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

DEFAULT_ENV_PATH = Path.home() / ".config" / "sec-audit" / "env"

SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "informational": 4,
}

SEVERITY_ZH = {
    "critical": "严重 (Critical)",
    "high": "高危 (High)",
    "medium": "中危 (Medium)",
    "low": "低危 (Low)",
    "info": "提示 (Info)",
    "informational": "提示 (Info)",
}

# 禁止在黑盒模式下扫描未明确授权的常见生产/敏感特征（仍以白名单为准，此处为双重保险）
DEFAULT_MAX_BUDGET_USD = 5.0
HARD_MAX_BUDGET_USD = 100.0


def load_unified_env(env_path: Path | None = None) -> dict[str, str]:
    """读取由 glm-env-setup 落盘的统一环境配置，环境变量可覆盖文件值。"""
    path = env_path or Path(os.environ.get("SEC_AUDIT_ENV_FILE", str(DEFAULT_ENV_PATH)))
    config: dict[str, str] = {}
    if path.is_file():
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key:
                config[key] = val

    # 当前进程显式传入的 AUDIT_* 覆盖文件
    for k in (
        "AUDIT_PROFILE",
        "AUDIT_MODEL",
        "AUDIT_API_BASE",
        "AUDIT_API_KEY",
        "AUDIT_REASONING_EFFORT",
        "AUDIT_SANDBOX_IMAGE",
        "AUDIT_DEFAULT_BUDGET_USD",
        "AUDIT_ENGINE_BIN",
        "AUDIT_INPUT_COST_PER_MTOK",
        "AUDIT_OUTPUT_COST_PER_MTOK",
        "AUDIT_CACHED_COST_PER_MTOK",
    ):
        if os.environ.get(k):
            config[k] = os.environ[k]
    return config


def validate_unified_env(config: dict[str, str]) -> list[str]:
    """校验统一配置是否就绪，返回缺失项列表。"""
    missing: list[str] = []
    if not config.get("AUDIT_MODEL"):
        missing.append("AUDIT_MODEL（模型标识，如 openai/glm-5.3）")
    if not config.get("AUDIT_API_BASE"):
        missing.append("AUDIT_API_BASE（模型接口地址）")
    if not config.get("AUDIT_API_KEY"):
        missing.append("AUDIT_API_KEY（接口密钥）")
    return missing


def build_engine_env(config: dict[str, str]) -> dict[str, str]:
    """将统一 AUDIT_* 配置安全映射到隔离审计引擎进程环境变量，并强制关闭遥测。"""
    env = os.environ.copy()
    model = config["AUDIT_MODEL"].strip()
    # 若用户只填了 glm-5.3 等裸名且配了 OpenAI 兼容端点，自动补 openai/ 前缀以兼容 LiteLLM
    if "/" not in model:
        model = f"openai/{model}"

    env["STRIX_LLM"] = model
    env["LLM_API_BASE"] = config["AUDIT_API_BASE"].strip()
    env["LLM_API_KEY"] = config["AUDIT_API_KEY"].strip()
    env["STRIX_REASONING_EFFORT"] = config.get("AUDIT_REASONING_EFFORT", "high").strip()
    # 强制关闭第三方遥测（国企/企业内网零外发信标）
    env["STRIX_TELEMETRY"] = "false"
    env["DO_NOT_TRACK"] = "1"

    # 注入自定义/私有化端点的 Token 单价（USD/MTok），确保 --max-budget 预算闸门在非官方路由下真实生效！
    # 默认参考 GLM-5.x 档位估算价，企业可通过 AUDIT_*_COST_PER_MTOK 覆盖
    env["STRIX_LLM_INPUT_COST_PER_MTOK"] = config.get("AUDIT_INPUT_COST_PER_MTOK", "1.00").strip()
    env["STRIX_LLM_OUTPUT_COST_PER_MTOK"] = config.get("AUDIT_OUTPUT_COST_PER_MTOK", "3.20").strip()
    env["STRIX_LLM_CACHED_INPUT_COST_PER_MTOK"] = config.get("AUDIT_CACHED_COST_PER_MTOK", "0.20").strip()

    if config.get("AUDIT_SANDBOX_IMAGE"):
        env["STRIX_IMAGE"] = config["AUDIT_SANDBOX_IMAGE"].strip()
    return env


def check_runtime_prereqs(engine_bin: str = "strix") -> dict[str, Any]:
    """检查本地隔离引擎二进制与 Docker 守护进程状态。"""
    engine_path = shutil.which(engine_bin)
    docker_path = shutil.which("docker")
    docker_ok = False
    docker_version = ""
    if docker_path:
        try:
            proc = subprocess.run(
                [docker_path, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                timeout=8,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                docker_ok = True
                docker_version = proc.stdout.strip()
        except Exception:
            docker_ok = False

    return {
        "engine_ready": bool(engine_path),
        "engine_path": engine_path or "",
        "docker_ready": docker_ok,
        "docker_version": docker_version,
    }


def normalize_cwe(raw_cwe: Any) -> str:
    """将各种 CWE 写法（CWE-89 / cwe: 89 / 89 / ['CWE-89']）标准化为 CWE-NNN。"""
    if isinstance(raw_cwe, list) and raw_cwe:
        raw_cwe = raw_cwe[0]
    text = str(raw_cwe or "").strip()
    m = re.search(r"(?:CWE[-:\s]*)?(\d{1,4})", text, flags=re.IGNORECASE)
    if m:
        return f"CWE-{m.group(1)}"
    return "CWE-UNCLASSIFIED"


def is_sandbox_verified(finding: dict[str, Any]) -> tuple[bool, str]:
    """判断一条发现是否经过沙盒实证验证（严格防幻觉与表象噪声）。"""
    # 显式标记为未验证直接拦截
    if finding.get("verified") is False or str(finding.get("verification_status", "")).lower() in (
        "unverified",
        "speculative",
        "dropped",
        "false_positive",
    ):
        return False, "显式标记为未验证/猜测项"

    # 检查是否存在真实复现/验证证据字段
    evidence_fields = (
        finding.get("verification_evidence"),
        finding.get("poc_description"),
        finding.get("poc_script_code"),
        finding.get("reproduction_steps"),
        finding.get("proof"),
    )
    has_evidence_text = any(isinstance(v, str) and len(v.strip()) >= 12 for v in evidence_fields)
    if finding.get("verified") is True and has_evidence_text:
        return True, "沙盒实证已通过（verified=true 且含验证证据）"
    if has_evidence_text and finding.get("verified") is not False:
        return True, "含隔离沙盒复现与验证证据"
    return False, "缺少沙盒验证证据，按规则丢弃以防误报"


def extract_primary_anchor(finding: dict[str, Any]) -> tuple[str, int | None, str]:
    """提取漏洞主定位（文件/端点、行号、共享控制点标识）。"""
    locs = finding.get("code_locations")
    if isinstance(locs, list) and locs and isinstance(locs[0], dict):
        loc = locs[0]
        file_path = str(loc.get("file") or loc.get("path") or "").strip()
        line = loc.get("start_line") or loc.get("line")
        line_int = int(line) if isinstance(line, int) or (isinstance(line, str) and line.isdigit()) else None
        symbol = str(loc.get("symbol") or loc.get("function") or "").strip()
        control_key = f"{file_path}::{symbol}" if symbol else file_path
        return file_path, line_int, control_key or "unknown-control"

    file_path = str(finding.get("file") or finding.get("path") or "").strip()
    line = finding.get("line")
    line_int = int(line) if isinstance(line, int) or (isinstance(line, str) and line.isdigit()) else None
    if file_path:
        symbol = str(finding.get("control_symbol") or finding.get("function") or "").strip()
        return file_path, line_int, f"{file_path}::{symbol}" if symbol else file_path

    endpoint = str(finding.get("endpoint") or finding.get("url") or finding.get("target") or "").strip()
    if endpoint:
        parsed = urlparse(endpoint)
        norm_path = parsed.path or endpoint
        return endpoint, None, f"endpoint::{norm_path}"

    return "未提供精确路径", None, "unknown-control"


def collapse_by_cwe_root_cause(
    raw_findings: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """执行两大硬规则：1) 丢弃未沙盒验证项；2) 按 (CWE + 共享控制点) 折叠表象为根因。"""
    verified_items: list[dict[str, Any]] = []
    dropped_items: list[dict[str, Any]] = []

    for idx, item in enumerate(raw_findings):
        if not isinstance(item, dict):
            continue
        ok, reason = is_sandbox_verified(item)
        if not ok:
            dropped_items.append(
                {
                    "index": idx,
                    "title": str(item.get("title") or "未命名候选"),
                    "cwe": normalize_cwe(item.get("cwe")),
                    "drop_reason": reason,
                }
            )
            continue
        verified_items.append(item)

    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for item in verified_items:
        cwe = normalize_cwe(item.get("cwe"))
        explicit_rc = str(item.get("root_cause_key") or item.get("control_point") or "").strip()
        _, _, anchor_key = extract_primary_anchor(item)
        group_key = (cwe, explicit_rc or anchor_key)
        groups[group_key].append(item)

    root_causes: list[dict[str, Any]] = []
    for (cwe, control_key), members in groups.items():
        # 按最高严重级别排序
        members.sort(key=lambda x: SEVERITY_RANK.get(str(x.get("severity", "medium")).lower(), 4))
        primary = members[0]
        severity = str(primary.get("severity", "medium")).lower()
        anchor_path, anchor_line, _ = extract_primary_anchor(primary)

        stable_id = hashlib.sha256(f"{cwe}|{control_key}".encode("utf-8")).hexdigest()[:12]
        symptoms: list[dict[str, Any]] = []
        fix_snippets: list[dict[str, str]] = []
        for m in members:
            m_path, m_line, _ = extract_primary_anchor(m)
            raw_ev = str(
                m.get("verification_evidence")
                or m.get("poc_description")
                or m.get("reproduction_steps")
                or ""
            )
            clean_ev = re.sub(r"\s+", " ", raw_ev).strip()
            if len(clean_ev) > 360:
                clean_ev = clean_ev[:357].rstrip(" ,;，；") + "..."
            symptoms.append(
                {
                    "title": str(m.get("title") or ""),
                    "location": f"{m_path}:{m_line}" if m_line else m_path,
                    "endpoint": str(m.get("endpoint") or ""),
                    "evidence_summary": clean_ev,
                }
            )
            for loc in m.get("code_locations") or []:
                if isinstance(loc, dict) and (loc.get("fix_before") or loc.get("fix_after")):
                    fix_snippets.append(
                        {
                            "file": str(loc.get("file") or m_path),
                            "fix_before": str(loc.get("fix_before") or ""),
                            "fix_after": str(loc.get("fix_after") or ""),
                        }
                    )

        root_causes.append(
            {
                "root_cause_id": f"RC-{stable_id}",
                "cwe": cwe,
                "severity": severity,
                "severity_zh": SEVERITY_ZH.get(severity, severity),
                "title": str(primary.get("title") or f"{cwe} 根因缺陷"),
                "control_point": control_key,
                "primary_location": f"{anchor_path}:{anchor_line}" if anchor_line else anchor_path,
                "root_cause_analysis": str(
                    primary.get("root_cause")
                    or primary.get("description")
                    or "该信任边界缺少统一的输入校验/权限控制。"
                ),
                "impact": str(primary.get("impact") or ""),
                "remediation": str(
                    primary.get("remediation_steps")
                    or primary.get("remediation")
                    or "在共享控制点补齐强校验/鉴权约束，并对所有入口补充回归单测。"
                ),
                "fix_snippets": fix_snippets,
                "symptom_count": len(symptoms),
                "symptoms": symptoms,
                "sandbox_verified": True,
            }
        )

    root_causes.sort(key=lambda r: (SEVERITY_RANK.get(r["severity"], 4), r["cwe"], r["root_cause_id"]))
    return root_causes, dropped_items


def parse_engine_findings(run_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """读取底层引擎目录中的 vulnerabilities.json（主）与 run.json（元数据）。"""
    vuln_file = run_dir / "vulnerabilities.json"
    run_file = run_dir / "run.json"
    raw_findings: list[dict[str, Any]] = []
    run_meta: dict[str, Any] = {}

    if vuln_file.is_file():
        data = json.loads(vuln_file.read_text(encoding="utf-8"))
        if isinstance(data, list):
            raw_findings = data
        elif isinstance(data, dict) and isinstance(data.get("vulnerabilities"), list):
            raw_findings = data["vulnerabilities"]

    if run_file.is_file():
        meta = json.loads(run_file.read_text(encoding="utf-8"))
        if isinstance(meta, dict):
            run_meta = meta

    return raw_findings, run_meta


def render_chinese_fix_report(
    *,
    mode_zh: str,
    target: str,
    run_id: str,
    root_causes: list[dict[str, Any]],
    dropped_items: list[dict[str, Any]],
    run_meta: dict[str, Any],
    budget_usd: float | None = None,
) -> str:
    """生成给本地研发/安全同学直接阅读和确认修复的中文根因报告。"""
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    total_symptoms = sum(rc["symptom_count"] for rc in root_causes)
    usage = run_meta.get("llm_usage") if isinstance(run_meta.get("llm_usage"), dict) else {}
    cost_usd = usage.get("cost")
    req_count = usage.get("requests")
    in_tok = usage.get("input_tokens")
    out_tok = usage.get("output_tokens")
    cached_tok = 0
    if isinstance(usage.get("input_tokens_details"), list):
        cached_tok = sum(
            int(item.get("cached_tokens", 0))
            for item in usage["input_tokens_details"]
            if isinstance(item, dict)
        )
    elif isinstance(usage.get("cached_tokens"), int):
        cached_tok = usage["cached_tokens"]

    lines = [
        f"# {mode_zh}报告（仅保留沙盒实证 · 按 CWE 根因归并）",
        "",
        f"- **运行编号**：`{run_id}`",
        f"- **审计目标**：`{target}`",
        f"- **生成时间**：{now_str}",
        f"- **验证通过的根因漏洞**：**{len(root_causes)} 个**（由 {total_symptoms} 条表象告警按 CWE 根因归并）",
        f"- **已拦截的未验证噪声**：{len(dropped_items)} 条（未通过沙盒实证，自动过滤不打扰研发）",
    ]
    budget_exhausted = False
    actual_cost_val: float | None = None
    if budget_usd is not None:
        if isinstance(cost_usd, (int, float)) and cost_usd > 0:
            actual_cost_val = float(cost_usd)
            cost_text = f"实耗 \\${actual_cost_val:.2f}"
        elif isinstance(in_tok, int) and in_tok > 0:
            uncached = max(0, in_tok - cached_tok)
            actual_cost_val = (uncached * 1.0 + cached_tok * 0.2 + (out_tok or 0) * 3.2) / 1_000_000
            cost_text = f"按默认费率估算约 \\${actual_cost_val:.2f}"
        else:
            cost_text = "见 scan-manifest.json"
        if actual_cost_val is not None and actual_cost_val >= budget_usd * 0.90:
            budget_exhausted = True
            cost_text += " ⚠️ 已触达预算上限并提前中止"
        lines.append(f"- **预算护栏**：上限 \\${budget_usd:.2f}（{cost_text}）")
    if isinstance(in_tok, int) and in_tok > 0:
        cache_pct = (cached_tok / in_tok * 100.0) if in_tok else 0.0
        lines.append(
            f"- **模型调用统计**：{req_count or 0} 次请求 · 输入 {in_tok:,} tokens（缓存命中 {cache_pct:.1f}%）· 输出 {out_tok or 0:,} tokens"
        )

    lines.extend(["", "---", ""])

    if not root_causes:
        if budget_exhausted:
            lines.append("## 审计结论：⚠️ 因触达预算上限提前中止（未完成全量验证，切勿视为安全通过）")
            lines.append("")
            lines.append(
                f"本次扫描在消耗约 \\${actual_cost_val:.2f}（上限 \\${budget_usd:.2f}）时由预算护栏强制中止，部分高危候选尚未完成沙盒实证。建议适当调高 `--max-budget`（白盒建议 ≥\\$5，黑盒建议 ≥\\$8）或缩小扫描范围后复测。"
            )
        else:
            lines.append("## 审计结论：未发现通过沙盒实证的高置信度漏洞 ✅")
            lines.append("")
            lines.append("本次隔离沙盒深度审计未检出需要阻断修复的实证漏洞。")
    else:
        lines.append("## 已实证 CWE 根因清单与本地修复建议")
        lines.append("")
        lines.append("> 💡 **下一步操作**：如需我直接帮你在本地改代码并复验，只需回复「**修复第 1 条**」或「**全部修复**」即可（修改前不会自动改动业务文件）。")
        lines.append("")

        for idx, rc in enumerate(root_causes, 1):
            lines.extend(
                [
                    f"### {idx}. [{rc['severity_zh']}] {rc['title']}（`{rc['cwe']}` · `{rc['root_cause_id']}`）",
                    "",
                    f"- **共享控制点 / 主定位**：`{rc['primary_location']}`（控制点：`{rc['control_point']}`）",
                    f"- **沙盒验证状态**：✅ 已通过隔离沙盒实证（归并 {rc['symptom_count']} 处关联表象）",
                    f"- **漏洞本质（为什么错）**：{rc['root_cause_analysis']}",
                ]
            )
            if rc["impact"]:
                lines.append(f"- **真实影响**：{rc['impact']}")
            lines.append(f"- **最小根因修复建议（Fix 方案）**：{rc['remediation']}")

            if rc["symptoms"]:
                lines.append("- **关联表象与沙盒验证摘要**：")
                for sym in rc["symptoms"]:
                    lines.append(f"  - `{sym['location']}` — {sym['title']}（验证：{sym['evidence_summary']}）")

            if rc["fix_snippets"]:
                for snip in rc["fix_snippets"]:
                    lines.append(f"- **参考补丁片段（`{snip['file']}`）**：")
                    if snip["fix_before"]:
                        lines.append("  - 修改前：")
                        lines.append("    ```")
                        lines.append(f"    {snip['fix_before']}")
                        lines.append("    ```")
                    if snip["fix_after"]:
                        lines.append("  - 修改后：")
                        lines.append("    ```")
                        lines.append(f"    {snip['fix_after']}")
                        lines.append("    ```")
            lines.append("")

    if dropped_items:
        lines.extend(
            [
                "---",
                "",
                "## 已过滤的未验证噪声（不计入正式问题，仅供审计留痕）",
                "",
            ]
        )
        for d in dropped_items:
            lines.append(f"- `{d['cwe']}` {d['title']} — 拦截原因：{d['drop_reason']}")
        lines.append("")

    return "\n".join(lines)


def write_unified_artifacts(
    *,
    output_dir: Path,
    mode: str,
    mode_zh: str,
    target: str,
    run_id: str,
    root_causes: list[dict[str, Any]],
    dropped_items: list[dict[str, Any]],
    run_meta: dict[str, Any],
    budget_usd: float | None = None,
) -> dict[str, Path]:
    """将归一化结果统一落盘到 audit_runs/<run-id>/，彻底屏蔽底层引擎路径和命名。"""
    output_dir.mkdir(parents=True, exist_ok=True)

    findings_payload = {
        "schema_version": "1.0",
        "mode": mode,
        "run_id": run_id,
        "target": target,
        "verified_root_causes": root_causes,
        "dropped_unverified": dropped_items,
    }
    findings_path = output_dir / "findings.json"
    findings_path.write_text(json.dumps(findings_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    manifest_payload = {
        "schema_version": "1.0",
        "mode": mode,
        "run_id": run_id,
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "budget_usd_limit": budget_usd,
        "verified_root_cause_count": len(root_causes),
        "dropped_unverified_count": len(dropped_items),
        "engine_telemetry_disabled": True,
        "findings_sha256": hashlib.sha256(findings_path.read_bytes()).hexdigest(),
    }
    manifest_path = output_dir / "scan-manifest.json"
    manifest_path.write_text(json.dumps(manifest_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    report_md = render_chinese_fix_report(
        mode_zh=mode_zh,
        target=target,
        run_id=run_id,
        root_causes=root_causes,
        dropped_items=dropped_items,
        run_meta=run_meta,
        budget_usd=budget_usd,
    )
    report_path = output_dir / "audit_report.md"
    report_path.write_text(report_md, encoding="utf-8")

    return {
        "manifest": manifest_path,
        "findings": findings_path,
        "report": report_path,
    }
