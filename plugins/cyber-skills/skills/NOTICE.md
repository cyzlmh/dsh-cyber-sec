# 资产来源与许可

`skills/` 下的技能包移植自 [CyberStrikeAI](https://github.com/CyberStrikeAI/CyberStrikeAI)，
上游采用 **Apache License 2.0**（见上游仓库 LICENSE）。

移植改动（依据 Apache 2.0 §4 声明）：

1. **工具词汇替换**：`terminal:` → `bash:`；`browser_navigate` → `bash`（curl）；
   `upsert_project_fact` / `record_vulnerability` / `list_vulnerabilities` / `get_project_fact`
   → `record_evidence` / `search_evidence`（本项目的证据 seam）。
2. **`pentest-blackboard` 整体重写**：上游的 fact 图模型（fact_key/edges/项目绑定 SQLite）
   适配为本项目的证据模型（kind/confidence/severity + FTS + 自动黑板快照）。
3. **本项目特有的模型差异**：上游 `confidence` 语义保留（confirmed/tentative），
   负结果用 `negative` 替代上游的 deprecated 流程（本项目证据库 append-only，无废弃操作）。
4. **`unlimited-attack-scope` 合规澄清**：补“授权范围仍是硬约束”一行——上游“不设限”
   指方法论与攻击面想象力，本项目定位授权测试，越权=违规。

## 移植清单（21/23）

通用方法论（14）：attack-surface-recon、capability-primitive-search、component-vuln-intel、
pentest-agent-os、pentest-blackboard、pentest-output-standards、pentest-verification、
post-exploitation、proxy-tool-bootstrap、redteam-opsec、source-code-hunting、
specialized-attack-playbooks、unlimited-attack-scope、zero-day-discovery

领域特定（7）：active-directory-attack、ai-llm-app-attack、binary-mobile-reversing、
blockchain-contract-attack、cloud-attack-methods、web-attack-methods、wireless-hardware-attack

未移植（2）：

- `initial-access-phishing`：钓鱼初始访问——滥用面最高的社工向资产，与授权测试定位不匹配；
  有真实授权需求时再从上游补。
- `cyberstrike-eino-demo`：上游框架演示件，非方法论资产。

上游版权声明：Copyright CyberStrikeAI authors. 本目录文件在 Apache 2.0 条款下使用。
