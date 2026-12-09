#!/usr/bin/env python3
"""智谱模型环境一键配置脚本（glm-env-setup）。

支持三档接入模式：
- public-zdr      : 公有云零留存（国内 open.bigmodel.cn 或 Coding Plan）
- enterprise-vpc  : 企业专属集群 / VPC 网关
- onprem-airgap   : 央国企纯内网私有化（附离线镜像导入傻瓜指南）
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import urllib.error
import urllib.request
from pathlib import Path

SUITE_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(SUITE_ROOT))

from core.engine_facade import DEFAULT_ENV_PATH, check_runtime_prereqs, load_unified_env  # noqa: E402

PROVIDER_BASES = {
    "bigmodel": "https://open.bigmodel.cn/api/paas/v4",
    "coding-plan": "https://api.z.ai/api/coding/paas/v4",
}


def mask_secret(secret: str) -> str:
    if not secret:
        return "(未设置)"
    if len(secret) <= 8:
        return "****"
    return f"{secret[:4]}...{secret[-4:]}"


def test_openai_compatible_endpoint(api_base: str, api_key: str, model: str, timeout: int = 15) -> tuple[bool, str]:
    """发送极小 1-token 握手请求验证模型接口可达与鉴权有效。"""
    url = api_base.rstrip("/") + "/chat/completions"
    bare_model = model.split("/", 1)[1] if model.startswith("openai/") else model
    payload = json.dumps(
        {
            "model": bare_model,
            "messages": [{"role": "user", "content": "ping"}],
            "max_tokens": 4,
            "temperature": 0,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if 200 <= status < 300:
                return True, f"HTTP {status} 连通正常（模型 {bare_model} 已响应）"
            return False, f"HTTP {status} 响应异常"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}（请检查 API Key、模型名或端点路径）"
    except Exception as exc:
        return False, f"连接失败：{type(exc).__name__}"


def print_airgap_guide(sandbox_image: str) -> None:
    image = sandbox_image or "ghcr.io/usestrix/strix-sandbox:latest"
    print("\n=== 国企纯内网离线沙箱镜像导入指南（0 字节出内网） ===")
    print("1) 在有外网的准备机上拉取并打包镜像：")
    print(f"   docker pull {image}")
    print(f"   docker save -o audit-sandbox.tar {image}")
    print("2) 通过内网摆渡机将 audit-sandbox.tar 拷入内网机器并导入：")
    print("   docker load -i audit-sandbox.tar")
    print("3) 确认配置文件中已写入内网私有化模型地址与镜像名即可离线运行，遥测默认强制关闭。")


def write_env_file(env_path: Path, values: dict[str, str]) -> None:
    env_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# 由 glm-env-setup 自动生成（权限 0600，请勿提交到 Git 仓库）",
        f'AUDIT_PROFILE="{values["AUDIT_PROFILE"]}"',
        f'AUDIT_MODEL="{values["AUDIT_MODEL"]}"',
        f'AUDIT_API_BASE="{values["AUDIT_API_BASE"]}"',
        f'AUDIT_API_KEY="{values["AUDIT_API_KEY"]}"',
        f'AUDIT_REASONING_EFFORT="{values["AUDIT_REASONING_EFFORT"]}"',
        f'AUDIT_DEFAULT_BUDGET_USD="{values["AUDIT_DEFAULT_BUDGET_USD"]}"',
    ]
    if values.get("AUDIT_SANDBOX_IMAGE"):
        lines.append(f'AUDIT_SANDBOX_IMAGE="{values["AUDIT_SANDBOX_IMAGE"]}"')
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(env_path, stat.S_IRUSR | stat.S_IWUSR)


def main() -> int:
    parser = argparse.ArgumentParser(description="智谱模型环境一键配置向导（glm-env-setup）")
    parser.add_argument("--env-file", type=Path, default=DEFAULT_ENV_PATH, help="统一环境配置文件路径")
    parser.add_argument("--status", action="store_true", help="查看当前配置与运行环境状态（不打印明文 Key）")
    parser.add_argument(
        "--profile",
        choices=["public-zdr", "enterprise-vpc", "onprem-airgap"],
        help="接入档位：public-zdr / enterprise-vpc / onprem-airgap",
    )
    parser.add_argument(
        "--provider",
        choices=["bigmodel", "coding-plan"],
        default="coding-plan",
        help="公有云接入通道（仅 public-zdr 使用）",
    )
    parser.add_argument("--api-base", help="自定义模型接口地址（enterprise-vpc / onprem-airgap 必填）")
    parser.add_argument("--model", default="glm-5.3", help="默认审计模型名（默认 glm-5.3）")
    parser.add_argument("--reasoning-effort", default="high", choices=["low", "medium", "high"], help="推理思考档位")
    parser.add_argument("--default-budget", type=float, default=5.0, help="默认单次扫描预算上限（USD）")
    parser.add_argument("--sandbox-image", default="", help="可选：企业内网离线沙箱镜像名")
    parser.add_argument("--api-key-env", default="INPUT_GLM_KEY", help="从指定环境变量读取密钥（避免命令行历史泄露）")
    parser.add_argument("--test-connection", action="store_true", help="写入后发送 1-token 握手请求验证连通性")
    parser.add_argument("--print-airgap-guide", action="store_true", help="输出纯内网离线导入镜像指南")
    args = parser.parse_args()

    if args.status:
        cfg = load_unified_env(args.env_file)
        prereqs = check_runtime_prereqs()
        summary = {
            "env_file": str(args.env_file),
            "configured": bool(cfg.get("AUDIT_API_KEY") and cfg.get("AUDIT_API_BASE")),
            "profile": cfg.get("AUDIT_PROFILE", "(未配置)"),
            "model": cfg.get("AUDIT_MODEL", "(未配置)"),
            "api_base": cfg.get("AUDIT_API_BASE", "(未配置)"),
            "api_key_masked": mask_secret(cfg.get("AUDIT_API_KEY", "")),
            "sandbox_image": cfg.get("AUDIT_SANDBOX_IMAGE", "(默认)"),
            "docker_ready": prereqs["docker_ready"],
            "docker_version": prereqs["docker_version"],
            "isolated_engine_ready": prereqs["engine_ready"],
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    if not args.profile:
        print("错误：请指定 --profile（public-zdr / enterprise-vpc / onprem-airgap），或使用 --status 查看当前状态。", file=sys.stderr)
        return 2

    api_base = args.api_base
    if args.profile == "public-zdr":
        api_base = api_base or PROVIDER_BASES[args.provider]
    elif not api_base:
        print(f"错误：档位 {args.profile} 必须通过 --api-base 指定企业/内网模型接口地址。", file=sys.stderr)
        return 2

    api_key = os.environ.get(args.api_key_env, "").strip()
    if not api_key:
        existing = load_unified_env(args.env_file)
        api_key = existing.get("AUDIT_API_KEY", "").strip()
    if not api_key:
        print(
            f"错误：未检测到密钥。请先执行 export {args.api_key_env}='你的密钥' 后重试（禁止直接在命令行参数里明文传 Key）。",
            file=sys.stderr,
        )
        return 2

    model_name = args.model.strip()
    if "/" not in model_name:
        model_name = f"openai/{model_name}"

    values = {
        "AUDIT_PROFILE": args.profile,
        "AUDIT_MODEL": model_name,
        "AUDIT_API_BASE": api_base.strip(),
        "AUDIT_API_KEY": api_key,
        "AUDIT_REASONING_EFFORT": args.reasoning_effort,
        "AUDIT_DEFAULT_BUDGET_USD": f"{args.default_budget:.2f}",
        "AUDIT_SANDBOX_IMAGE": args.sandbox_image.strip(),
    }
    write_env_file(args.env_file, values)

    print(f"✅ 统一配置已写入：{args.env_file}（权限 0600）")
    print(f"   - 接入档位：{values['AUDIT_PROFILE']}")
    print(f"   - 默认模型：{values['AUDIT_MODEL']}（思考档位：{values['AUDIT_REASONING_EFFORT']}）")
    print(f"   - 接口地址：{values['AUDIT_API_BASE']}")
    print(f"   - 接口密钥：{mask_secret(api_key)}")

    if args.print_airgap_guide or args.profile == "onprem-airgap":
        print_airgap_guide(args.sandbox_image)

    prereqs = check_runtime_prereqs()
    print(
        f"   - 运行底座体检：Docker={'就绪 (' + prereqs['docker_version'] + ')' if prereqs['docker_ready'] else '未启动/未安装'} | "
        f"隔离审计引擎={'就绪' if prereqs['engine_ready'] else '未安装'}"
    )

    if args.test_connection:
        ok, msg = test_openai_compatible_endpoint(values["AUDIT_API_BASE"], api_key, values["AUDIT_MODEL"])
        print(f"   - 接口连通性：{'✅ ' if ok else '❌ '}{msg}")
        return 0 if ok else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
