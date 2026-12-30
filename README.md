# YASA-Engine 源码解读与 Python 静态分析工程实践

本仓库收录面向 `antgroup/YASA-Engine` 开源共建计划（Issue `#56` `【OSCP】YASA原理与代码解读`）的两篇源码级技术分析文章，所有源码路径、实验数据与对比结论均基于 `antgroup/YASA-Engine` 主干源码与对应 PR 的实际验证结果。

## 文章目录

1. [YASA 污点分析引擎标识符标签传播与多语言 Checker 缺陷分析：从 Open WebUI CVE-2024-6707 漏报到引擎层修复](./articles/01_yasa_taint_identifier_tag_clobber_and_engine_fixes.md)
   - 涵盖：Open WebUI CVE-2024-6707 最小控制变量排错、`source-util.ts` 全局标识符标签保留机制（PR `#453`）、JS/Go 4 个 Checker 克隆返回值写回缺失与 `GoAnalyzer` 重复 hook 审计（PR `#486`）、FastAPI/Flask 入口点收集修复（PR `#485`），以及 `PythonAnalyzer` 单入口时间预算与超时锁存机制实现。
2. [YASA Python 静态分析扩展实践：Streamlit/LangChain 框架建模与上下文感知专项 Checker 设计](./articles/02_yasa_python_ai_framework_and_precision_checkers.md)
   - 涵盖：YASA Python 三层扩展点剖析、Streamlit `session_state` 键级隔离与回调建模（PR `#436`）、LangChain LCEL 管道运算符建模及 3 个官方仓库（65 文件 / 9,883 LoC）实测（PR `#484`）、SQLi/CMDi/SSRF 上下文感知专项 Checker 设计（PR `#487`、`#488`、`#489`）以及 `uast4py` 点分模块导入解析细节。

3. [YASA vs Semgrep OSS vs Bandit：Python 跨过程污点检测精度、误报率与性能量化对比评测](./articles/03_yasa_vs_semgrep_vs_bandit_python_benchmark.md)（对应 Issue `#60`）
   - 涵盖：9 场景 28 标注点（13 TP + 15 TN）精度与误报控制矩阵、5 个真实开源 Python 仓库（Open WebUI / Ray / LangChain / Kohya_ss）端到端耗时与峰值 RSS 实测，附完整复现脚本 [run_python_sast_benchmark.py](./benchmark/run_python_sast_benchmark.py) 与原始 JSON 结果 [benchmark_results.json](./benchmark/benchmark_results.json)。

## 关联上游 PR

| 类别 | 编号 | 简述 |
| :--- | :---: | :--- |
| Bug 修复（`#62`） | `#453` | 修复全局标识符污点源覆盖既有标签及 5 个 Python 子 Checker 标签绑定 |
| Bug 修复（`#62`） | `#485` | 修复带类型标注 FastAPI 实例与限定名 Flask 类视图基类收集 |
| Bug 修复（`#62`） | `#486` | 修复 JS/Egg/Express/Go Checker 丢失 `introduceTaintAtIdentifier` 克隆写回与 Go 重复 `checkAtIdentifier` |
| 框架适配（`#64`） | `#436` | 新增 Python + Streamlit 框架污点分析支持 |
| 框架适配（`#64`） | `#484` | 新增 Python + LangChain 框架及 LCEL 管道污点分析支持 |
| 专项 Checker（`#63`） | `#487` | 新增参数化查询感知 Python SQL 注入检查器（CWE-89） |
| 专项 Checker（`#63`） | `#488` | 新增子进程与 Shell 标志/解释器感知 Python 命令注入检查器（CWE-78） |
| 专项 Checker（`#63`） | `#489` | 新增 URL 参数位与主机校验感知 Python SSRF 检查器（CWE-918） |
| 专项 Checker（`#63`） | `#503` | 新增动态代码执行与导入注入 Python 检查器（CWE-94/95） |
| 专项 Checker（`#63`） | `#504` | 新增 NoSQL（PyMongo/Motor）与 LDAP（ldap3/python-ldap）注入 Python 检查器（CWE-943/90） |
| 功能增强 | `#494` | 在 `PythonAnalyzer` 中接入单入口时间预算与超时锁存机制 |
