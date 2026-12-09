---
name: glm-env-setup
description: 智谱模型环境一键配置向导。用于一次性配置并检测智谱公有云 ZDR、企业专属集群或国企内网私有化模型接口，生成全套安全审计 Skills（阶段 0–4）共用的统一配置文件。当用户要配置智谱 API、切换内网/私有化模型地址或排查连接问题时使用。
---

# 智谱模型环境一键配置（`glm-env-setup`）

本 Skill 只做一件事：**帮用户一次性配好智谱大模型接入环境并测通连接**，把配置安全写入 `~/.config/sec-audit/env`（文件权限自动设为 `0600`）。配完一次后，后续所有安全审计 Skill（`whitebox-deep-audit`、`blackbox-deep-audit` 等）直接读取该配置，无需重复设置 API Key 或内网地址。

---

## 三档接入模式（对号入座）

| 档位 | 适用场景 | 你只需要准备什么 |
|---|---|---|
| **1. 公有云零留存（`public-zdr`）** | 个人开发者 / 互联网团队（最省事） | 1 个智谱 API Key（支持 BigModel 开放平台或 Coding Plan） |
| **2. 企业专属集群（`enterprise-vpc`）** | 中大厂 / 金融 / 车企（代码不出专属 VPC） | 公司专属模型网关地址（`https://...`）+ 专属 Key |
| **3. 纯内网私有化（`onprem-airgap`）** | 央国企 / 政务 / 涉密内网（彻底断外网） | 内网私有化 GLM 接口地址 + Key +（可选）内网离线沙箱镜像名 |

---

## Agent 执行步骤（按顺序完成）

1. **先查当前状态**（不打印任何明文 Key）：
   ```bash
   python3 ~/.local/share/deep-audit-suite/skills/glm-env-setup/scripts/setup_env.py --status
   ```
   - 如果已配置且连通性正常，直接告知用户当前档位、模型名和掩码后的地址，询问是否需要覆盖修改。

2. **询问用户选哪一档**（仅问必要信息，绝不在终端回显明文 Key）：
   - 档位：`public-zdr` / `enterprise-vpc` / `onprem-airgap`
   - 若选 `public-zdr`：确认走 `bigmodel`（国内 `open.bigmodel.cn`）还是 `coding-plan`（`api.z.ai/api/coding/paas/v4`），模型默认 `glm-5.3`（轻量高频可选 `glm-5.3-flash`）。
   - 若选 `enterprise-vpc` / `onprem-airgap`：收集内网 `API Base URL`、模型名、以及（如断外网）内网沙箱镜像地址。
   - **安全铁律**：让用户把密钥放到环境变量 `INPUT_GLM_KEY` 中再运行配置脚本，**严禁在聊天记录或命令行历史里明文粘贴生产密钥**，脚本执行输出也严禁打印明文 Key。

3. **写入统一配置并测通连接**：
   - 公有云示例：
     ```bash
     python3 ~/.local/share/deep-audit-suite/skills/glm-env-setup/scripts/setup_env.py \
       --profile public-zdr \
       --provider coding-plan \
       --model glm-5.3 \
       --api-key-env INPUT_GLM_KEY \
       --test-connection
     ```
   - 国企内网私有化示例（附生成离线 Docker 镜像打包/导入傻瓜命令）：
     ```bash
     python3 ~/.local/share/deep-audit-suite/skills/glm-env-setup/scripts/setup_env.py \
       --profile onprem-airgap \
       --api-base https://glm.intranet.corp/v1 \
       --model glm-5.3 \
       --sandbox-image registry.intranet.corp/sec/audit-sandbox:latest \
       --api-key-env INPUT_GLM_KEY \
       --print-airgap-guide
     ```

4. **输出验收摘要**：
   - 向用户汇报：① 配置文件路径与权限（`0600`）；② 当前档位与接口地址；③ 模型连通性结果；④ 本地 Docker 与隔离审计引擎就绪状态；⑤ 提示现在可以直接调用 `whitebox-deep-audit` 或 `blackbox-deep-audit`。
