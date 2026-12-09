# 深度安全审计最佳实践套件（1 个环境底座 + 白盒/黑盒双 Skill）

本套件面向开发者、企业安全团队与央国企内网研发场景，提供**零门槛、人机协同、本地自扫自修**的深度安全审计最佳实践：
- **不强绑飞书表单或机器人回调**：扫完直接在本地输出中文 CWE 根因报告与最小修复建议（Fix），用户确认后由 Agent 直接在本地改代码并复验；
- **两条核心铁律内嵌进 Skill 与封装层**：① **必须经过隔离沙盒实证验证**（自动丢弃未实证猜测噪声）；② **必须抓 CWE 漏洞本质**（按共享控制点合并表象，在根因处一次性修净）；
- **统一对外接口 + 强制零遥测**：对外统一使用 `glm-env-setup`、`whitebox-deep-audit`、`blackbox-deep-audit` 与 `audit_runs/` 产物规范，底层默认关闭所有第三方遥测信标（`STRIX_TELEMETRY=false`）。

---

## 5 分钟傻瓜式上手手册

### 第 0 步：一行安装 3 个中文 Skill（支持 ZCode / Claude Code / Agent）
```bash
curl -fsSL https://raw.githubusercontent.com/ViryaZheng/deep-audit-suite/main/install.sh | bash
```

### 第 1 步：一次性安装本地 Docker 与隔离审计底座
1. 确保本机已安装并启动 Docker（`docker info` 正常返回）；
2. 安装隔离审计底座（基于 Apache-2.0 开源执行引擎，见 `THIRD_PARTY_NOTICES.md`）：
   ```bash
   curl -sSL https://strix.ai/install | bash
   ```
   *(纯内网断外网国企环境：在外网机器提前 `docker save` 沙箱镜像并通过摆渡机 `docker load` 导入即可，详见 `glm-env-setup` 的 `--print-airgap-guide` 输出。)*

### 第 2 步：运行 1 次 `glm-env-setup`（配好一次，全套 5 个安全 Skill 通用）
直接在 ZCode / Agent 里说：
> **「帮我用 glm-env-setup 配置一下智谱模型环境」**

Agent 会引导你三选一（公有云 ZDR / 企业专属集群 / 国企内网私有化），把配置安全写入 `~/.config/sec-audit/env`（权限 `0600`）并自动测通接口连通性。

### 第 3 步：按需调用白盒或黑盒深度审计 Skill

- **阶段 3｜主分支定期 / 发版前（白盒深度审计）**
  在 ZCode / Agent 里直接说：
  > **「用 whitebox-deep-audit 深度审计 `./my-service`，预算上限 5 美元」**
  Agent 会自动完成：环境检查 → 本地 Docker 隔离白盒深扫 → 过滤未验证噪声 → 按 CWE 根因归并 → 输出 `audit_runs/wb-*/audit_report.md` 中文根因与 Fix 建议 → **等你确认后直接在本地改代码并复验**。

- **阶段 4｜上线运行后 / 预发环境巡检（授权黑盒深度审计）**
  1. 先从 `skills/blackbox-deep-audit/templates/authorized_scope.example.json` 复制一份授权白名单，填入已获内部授权的测试/预发主机名；
  2. 在 ZCode / Agent 里直接说：
     > **「用 blackbox-deep-audit 对授权预发环境 `https://staging.example.internal` 做黑盒验证，白名单是 `./authorized_scope.json`，预算上限 5 美元」**
  Agent 会先硬校验授权白名单与预算上限 → 执行非破坏性隔离验证 → 同样输出中文 CWE 根因与修复建议。

---

## 套件目录说明
- `skills/glm-env-setup/`：公共环境配置 Skill（三档接入 + 连通性体检 + 离线镜像导入指南）
- `skills/whitebox-deep-audit/`：阶段 3 白盒深度审计 Skill + 中文审计指令 + 统一封装脚本
- `skills/blackbox-deep-audit/`：阶段 4 授权黑盒深度审计 Skill + 中文非破坏性指令 + 授权白名单模板 + 统一封装脚本
- `core/engine_facade.py`：统一环境变量翻译、遥测关闭、沙盒实证过滤闸门、CWE 根因折叠器与中文 Fix 报告生成器
- `tests/test_deep_audit_suite.py`：全链路端到端自动化测试
- `THIRD_PARTY_NOTICES.md`：第三方开源组件许可与归属声明
