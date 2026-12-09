#!/usr/bin/env python3
"""阶段 3｜白盒深度审计统一封装脚本（whitebox-deep-audit）。

对外统一接口，屏蔽底层开源隔离引擎细节：
1. 自动加载 glm-env-setup 生成的 ~/.config/sec-audit/env；
2. 校验本地代码目录合法性、Docker 与隔离引擎状态、预算上限；
3. 强制关闭第三方遥测，注入“沙盒实证 + CWE 抓本质”中文审计指令；
4. 归一化引擎产出到 audit_runs/<run-id>/，自动过滤未验证噪声并按 CWE 根因归并，输出中文 Fix 建议报告。
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

SUITE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(SUITE_ROOT))

from core.engine_facade import (  # noqa: E402
    DEFAULT_MAX_BUDGET_USD,
    HARD_MAX_BUDGET_USD,
    build_engine_env,
    check_runtime_prereqs,
    collapse_by_cwe_root_cause,
    load_unified_env,
    parse_engine_findings,
    validate_unified_env,
    write_unified_artifacts,
)

DIRECTIVE_PATH = Path(__file__).resolve().parents[1] / "prompts" / "whitebox_directive.md"


def find_latest_engine_run(work_dir: Path, before_dirs: set[str]) -> Path | None:
    runs_dir = work_dir / "strix_runs"
    if not runs_dir.is_dir():
        return None
    candidates = [p for p in runs_dir.iterdir() if p.is_dir() and p.name not in before_dirs]
    if not candidates:
        candidates = [p for p in runs_dir.iterdir() if p.is_dir()]
    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def main() -> int:
    parser = argparse.ArgumentParser(description="阶段 3｜白盒深度审计统一入口（whitebox-deep-audit）")
    parser.add_argument("--target", required=True, help="本地代码仓库目录路径（白盒仅接受本地目录）")
    parser.add_argument("--scan-mode", choices=["quick", "standard", "deep"], default="deep", help="扫描深度")
    parser.add_argument("--scope-mode", choices=["auto", "diff", "full"], default="full", help="代码范围模式")
    parser.add_argument("--max-budget", type=float, default=None, help="硬预算上限（USD，默认 5.0）")
    parser.add_argument("--max-turns", type=int, default=120, help="单 Agent 最大轮次上限")
    parser.add_argument("--output-root", type=Path, default=Path.cwd() / "audit_runs", help="统一报告输出根目录")
    parser.add_argument("--env-file", type=Path, default=None, help="可选：指定统一环境配置文件路径")
    parser.add_argument("--ingest-raw-dir", type=Path, default=None, help="可选：直接消费已有引擎产出目录（用于离线验证/复算）")
    parser.add_argument("--dry-run", action="store_true", help="仅做前置体检并输出待执行计划，不启动实际扫描")
    args = parser.parse_args()

    target_path = Path(args.target).expanduser().resolve()
    if not target_path.is_dir():
        print(f"❌ 错误：白盒深度审计的目标必须是存在的本地代码目录：{args.target}", file=sys.stderr)
        return 2

    run_id = f"wb-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    out_dir = args.output_root / run_id

    # 支持离线直接归一化已有引擎产物目录（便于测试与离线复算）
    if args.ingest_raw_dir:
        raw_findings, run_meta = parse_engine_findings(args.ingest_raw_dir)
        root_causes, dropped = collapse_by_cwe_root_cause(raw_findings)
        artifacts = write_unified_artifacts(
            output_dir=out_dir,
            mode="whitebox-deep-audit",
            mode_zh="白盒深度审计（阶段 3）",
            target=str(target_path),
            run_id=run_id,
            root_causes=root_causes,
            dropped_items=dropped,
            run_meta=run_meta,
            budget_usd=args.max_budget or DEFAULT_MAX_BUDGET_USD,
        )
        print(
            json.dumps(
                {
                    "status": "ok",
                    "mode": "whitebox-deep-audit",
                    "run_id": run_id,
                    "verified_root_causes": len(root_causes),
                    "dropped_unverified": len(dropped),
                    "report_path": str(artifacts["report"]),
                    "findings_path": str(artifacts["findings"]),
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    cfg = load_unified_env(args.env_file)
    missing = validate_unified_env(cfg)
    if missing:
        print("❌ 尚未完成智谱模型环境配置，缺失项：" + "、".join(missing), file=sys.stderr)
        print("👉 请先调用 glm-env-setup Skill 完成一次性配置后再运行白盒深度审计。", file=sys.stderr)
        return 2

    budget = args.max_budget
    if budget is None:
        budget = float(cfg.get("AUDIT_DEFAULT_BUDGET_USD", str(DEFAULT_MAX_BUDGET_USD)))
    if budget <= 0 or budget > HARD_MAX_BUDGET_USD:
        print(f"❌ 错误：预算上限必须在 (0, {HARD_MAX_BUDGET_USD}] USD 之间，当前值：{budget}", file=sys.stderr)
        return 2

    engine_bin = cfg.get("AUDIT_ENGINE_BIN", "strix")
    prereqs = check_runtime_prereqs(engine_bin)

    cmd = [
        engine_bin,
        "-n",
        "--target",
        str(target_path),
        "--scan-mode",
        args.scan_mode,
        "--scope-mode",
        args.scope_mode,
        "--max-budget",
        f"{budget:.2f}",
        "--max-turns",
        str(args.max_turns),
        "--instruction-file",
        str(DIRECTIVE_PATH),
    ]

    if args.dry_run:
        engine_env = build_engine_env(cfg)
        plan = {
            "status": "dry-run-ok",
            "mode": "whitebox-deep-audit",
            "target": str(target_path),
            "scan_mode": args.scan_mode,
            "scope_mode": args.scope_mode,
            "max_budget_usd": budget,
            "telemetry_disabled": engine_env.get("STRIX_TELEMETRY") == "false",
            "model": engine_env.get("STRIX_LLM"),
            "api_base": engine_env.get("LLM_API_BASE"),
            "prereqs": prereqs,
            "directive_file": str(DIRECTIVE_PATH),
            "output_dir": str(out_dir),
        }
        print(json.dumps(plan, ensure_ascii=False, indent=2))
        return 0

    if not prereqs["docker_ready"]:
        print("❌ 错误：本地 Docker 未启动或未安装。请先启动 Docker Desktop / Docker Daemon。", file=sys.stderr)
        return 2
    if not prereqs["engine_ready"]:
        print("❌ 错误：未检测到隔离审计引擎，请参考 README 完成一次底座安装。", file=sys.stderr)
        return 2

    engine_env = build_engine_env(cfg)
    work_dir = out_dir / "_engine_work"
    work_dir.mkdir(parents=True, exist_ok=True)
    before = {p.name for p in (work_dir / "strix_runs").iterdir()} if (work_dir / "strix_runs").is_dir() else set()

    print(f"🚀 启动白盒深度审计（阶段 3）| 目标：{target_path} | 档位：{args.scan_mode} | 预算上限：${budget:.2f}")
    engine_log = out_dir / "engine.log"
    with engine_log.open("w", encoding="utf-8") as log_fp:
        proc = subprocess.run(cmd, cwd=work_dir, env=engine_env, stdout=log_fp, stderr=subprocess.STDOUT)
    # 退出码 0=无漏洞, 2=检出漏洞, 1=执行异常
    if proc.returncode not in (0, 2):
        print(f"❌ 隔离审计引擎异常退出（exit={proc.returncode}），详细日志见：{engine_log}", file=sys.stderr)
        return proc.returncode

    latest_run = find_latest_engine_run(work_dir, before)
    raw_findings, run_meta = parse_engine_findings(latest_run) if latest_run else ([], {})
    root_causes, dropped = collapse_by_cwe_root_cause(raw_findings)
    artifacts = write_unified_artifacts(
        output_dir=out_dir,
        mode="whitebox-deep-audit",
        mode_zh="白盒深度审计（阶段 3）",
        target=str(target_path),
        run_id=run_id,
        root_causes=root_causes,
        dropped_items=dropped,
        run_meta=run_meta,
        budget_usd=budget,
    )
    print(f"✅ 白盒深度审计完成！已实证 CWE 根因：{len(root_causes)} 个（已过滤未验证噪声 {len(dropped)} 条）")
    print(f"📄 中文根因与修复建议报告：{artifacts['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
