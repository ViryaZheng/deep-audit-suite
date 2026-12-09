#!/usr/bin/env python3
"""阶段 4｜授权黑盒深度审计统一封装脚本（blackbox-deep-audit）。

核心硬护栏：
1. 强制校验 --authorized 人工授权确认标记 + --scope-file 白名单文件；
2. 校验目标 Host 必须精确命中白名单 allowed_hosts，未授权目标直接拒绝（exit 2）；
3. 强制要求 --max-budget 在安全区间 (0, 100] USD 内；
4. 自动加载 glm-env-setup 生成的统一环境、强制关闭第三方遥测、注入非破坏性中文验证指令；
5. 归一化产出到 audit_runs/<run-id>/，自动过滤未验证噪声并按 CWE 根因归并，输出中文 Fix 报告。
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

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

DIRECTIVE_PATH = Path(__file__).resolve().parents[1] / "prompts" / "blackbox_directive.md"


def extract_target_host(target: str) -> str:
    parsed = urlparse(target if "://" in target else f"https://{target}")
    return (parsed.hostname or "").strip().lower()


def validate_authorization(target: str, scope_file: Path, authorized_flag: bool) -> tuple[bool, str, dict]:
    if not authorized_flag:
        return False, "缺少 --authorized 显式授权确认参数，已拒绝执行黑盒扫描。", {}
    if not scope_file.is_file():
        return False, f"授权白名单文件不存在：{scope_file}", {}

    try:
        scope = json.loads(scope_file.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, f"授权白名单文件 JSON 解析失败：{exc}", {}

    if not isinstance(scope, dict):
        return False, "授权白名单文件格式错误（根节点必须为 JSON 对象）。", {}

    allowed_hosts = [str(h).strip().lower() for h in scope.get("allowed_hosts") or [] if str(h).strip()]
    if not allowed_hosts:
        return False, "授权白名单 allowed_hosts 为空，已拒绝执行。", {}

    host = extract_target_host(target)
    if not host:
        return False, f"无法解析目标主机名：{target}", {}

    if host not in allowed_hosts:
        return (
            False,
            f"目标主机 '{host}' 不在授权白名单 allowed_hosts ({', '.join(allowed_hosts)}) 中，已硬拦截！",
            scope,
        )

    if scope.get("non_destructive_only") is False:
        return False, "本最佳实践封装仅允许非破坏性验证（non_destructive_only 不可设为 false）。", scope

    return True, f"授权校验通过（工单：{scope.get('authorization_id', '未填')}，主机：{host}）", scope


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
    parser = argparse.ArgumentParser(description="阶段 4｜授权黑盒深度审计统一入口（blackbox-deep-audit）")
    parser.add_argument("--target", required=True, help="已授权的测试/预发环境 URL 或主机地址")
    parser.add_argument("--scope-file", type=Path, required=True, help="授权白名单 JSON 文件路径（必填）")
    parser.add_argument("--authorized", action="store_true", help="显式确认目标已获授权且允许非破坏性验证（必填）")
    parser.add_argument("--scan-mode", choices=["quick", "standard", "deep"], default="standard", help="扫描深度")
    parser.add_argument("--max-budget", type=float, default=DEFAULT_MAX_BUDGET_USD, help="硬预算上限（USD，必填正数）")
    parser.add_argument("--max-turns", type=int, default=120, help="单 Agent 最大轮次上限")
    parser.add_argument("--output-root", type=Path, default=Path.cwd() / "audit_runs", help="统一报告输出根目录")
    parser.add_argument("--env-file", type=Path, default=None, help="可选：指定统一环境配置文件路径")
    parser.add_argument("--ingest-raw-dir", type=Path, default=None, help="可选：直接消费已有引擎产出目录（用于离线验证/复算）")
    parser.add_argument("--dry-run", action="store_true", help="仅做授权与环境体检并输出执行计划，不发起真实网络请求")
    args = parser.parse_args()

    # 第 1 道硬闸门：无论是否 dry-run，都必须先过授权白名单与预算校验！
    auth_ok, auth_msg, scope_meta = validate_authorization(args.target, args.scope_file, args.authorized)
    if not auth_ok:
        print(f"🛑 授权护栏拦截：{auth_msg}", file=sys.stderr)
        return 2

    if args.max_budget is None or args.max_budget <= 0 or args.max_budget > HARD_MAX_BUDGET_USD:
        print(f"🛑 预算护栏拦截：--max-budget 必须在 (0, {HARD_MAX_BUDGET_USD}] USD 之间，当前值：{args.max_budget}", file=sys.stderr)
        return 2

    run_id = f"bb-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    out_dir = args.output_root / run_id

    if args.ingest_raw_dir:
        raw_findings, run_meta = parse_engine_findings(args.ingest_raw_dir)
        root_causes, dropped = collapse_by_cwe_root_cause(raw_findings)
        artifacts = write_unified_artifacts(
            output_dir=out_dir,
            mode="blackbox-deep-audit",
            mode_zh="授权黑盒深度审计（阶段 4）",
            target=args.target,
            run_id=run_id,
            root_causes=root_causes,
            dropped_items=dropped,
            run_meta=run_meta,
            budget_usd=args.max_budget,
        )
        print(
            json.dumps(
                {
                    "status": "ok",
                    "mode": "blackbox-deep-audit",
                    "authorization": auth_msg,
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
        print("👉 请先调用 glm-env-setup Skill 完成一次性配置后再运行黑盒深度审计。", file=sys.stderr)
        return 2

    engine_bin = cfg.get("AUDIT_ENGINE_BIN", "strix")
    prereqs = check_runtime_prereqs(engine_bin)
    engine_env = build_engine_env(cfg)

    cmd = [
        engine_bin,
        "-n",
        "--target",
        args.target,
        "--scan-mode",
        args.scan_mode,
        "--max-budget",
        f"{args.max_budget:.2f}",
        "--max-turns",
        str(args.max_turns),
        "--instruction-file",
        str(DIRECTIVE_PATH),
    ]

    if args.dry_run:
        plan = {
            "status": "dry-run-ok",
            "mode": "blackbox-deep-audit",
            "authorization": auth_msg,
            "authorization_id": scope_meta.get("authorization_id", ""),
            "target": args.target,
            "scan_mode": args.scan_mode,
            "max_budget_usd": args.max_budget,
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

    work_dir = out_dir / "_engine_work"
    work_dir.mkdir(parents=True, exist_ok=True)
    before = {p.name for p in (work_dir / "strix_runs").iterdir()} if (work_dir / "strix_runs").is_dir() else set()

    print(f"🚀 启动授权黑盒深度审计（阶段 4）| {auth_msg} | 预算上限：${args.max_budget:.2f}")
    engine_log = out_dir / "engine.log"
    with engine_log.open("w", encoding="utf-8") as log_fp:
        proc = subprocess.run(cmd, cwd=work_dir, env=engine_env, stdout=log_fp, stderr=subprocess.STDOUT)
    if proc.returncode not in (0, 2):
        print(f"❌ 隔离审计引擎异常退出（exit={proc.returncode}），详细日志见：{engine_log}", file=sys.stderr)
        return proc.returncode

    latest_run = find_latest_engine_run(work_dir, before)
    raw_findings, run_meta = parse_engine_findings(latest_run) if latest_run else ([], {})
    root_causes, dropped = collapse_by_cwe_root_cause(raw_findings)
    artifacts = write_unified_artifacts(
        output_dir=out_dir,
        mode="blackbox-deep-audit",
        mode_zh="授权黑盒深度审计（阶段 4）",
        target=args.target,
        run_id=run_id,
        root_causes=root_causes,
        dropped_items=dropped,
        run_meta=run_meta,
        budget_usd=args.max_budget,
    )
    print(f"✅ 授权黑盒深度审计完成！已实证 CWE 根因：{len(root_causes)} 个（已过滤未验证噪声 {len(dropped)} 条）")
    print(f"📄 中文根因与修复建议报告：{artifacts['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
