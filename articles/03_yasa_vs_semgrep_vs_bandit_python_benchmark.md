# YASA vs Semgrep OSS vs Bandit：Python 跨过程污点检测精度、误报率与性能量化对比评测

> 对应任务：`antgroup/YASA-Engine` Issue `#60`（`【OSCP】YASA-使用效果比对`）
> 评测维度：**Python 跨过程污点检测精度（Recall / Precision / F1）、真实 CVE 检出能力、误报控制与运行性能（耗时 / 峰值内存 RSS）**
> 完整复现脚本与原始 JSON 数据均随本文公开：[run_python_sast_benchmark.py](../benchmark/run_python_sast_benchmark.py)、[benchmark_results.json](../benchmark/benchmark_results.json)

---

## 1. 评测概述

### 1.1 参测工具与版本信息

| 工具 / 配置 | 版本 / 基线 | 核心分析范式 | 启用规则集 |
| :--- | :--- | :--- | :--- |
| **Bandit** | `1.9.4`（Python 3.14.4） | 单文件 AST 模式匹配 | 默认全部内置安全插件（`bandit -r -f json`） |
| **Semgrep OSS** | `1.190.0`（OSS 引擎） | AST 模式匹配 + 过程内（intra-procedural）污点分析 | 官方规则集 `p/python` + `p/security-audit` |
| **YASA Mainline** | `antgroup/YASA-Engine` (`eb812a9`) | 跨过程（inter-procedural）UAST 符号执行 + 污点追踪 | 默认规则包 `taint-flow-python-default` + `rule_config_python.json` |
| **YASA + 专项适配（对照）** | `eb812a9` + PR `#436`/`#453`/`#484`/`#487`/`#488`/`#489`/`#503`/`#504` | 跨过程污点追踪 + 上下文感知专项 Checker / 框架建模 | 对应专项规则包（SQLi/CMDi/SSRF/CodeExec/NoSQL-LDAP/Streamlit/LangChain）与 `#453` 修复 |

### 1.2 测试环境配置

- **CPU / 内存**：AMD Ryzen 9 8945HX / 32 GB RAM（WSL2 Ubuntu Linux 环境运行）
- **运行时**：Node.js `v22.14.0`（`tsx/cjs`）、Python `3.14.4`
- **计时与内存采集**：统一由 Python `time.perf_counter()` 测量端到端墙钟耗时，由 `/usr/bin/time -v` 采集子进程 `Maximum resident set size`（Peak RSS，单位 MB）

---

## 2. 评测数据集与指标定义

为避免单一合成用例或单一仓库造成结论失真，评测设计了两个互补套件：

1. **套件一（精度与误报控制矩阵，9 个文件，共 13 个正例 TP + 15 个安全/干扰负例 TN）**：
   - `01_interproc_cmdi.py`：FastAPI 路由经 2 层辅助函数跨过程传播至 `os.system`（TP）vs 常量命令 `os.system("date")`（TN）；
   - `02_sqli_param_vs_fmt.py`：SQLite f-string SQL 拼接（TP）vs 参数化查询 `cur.execute("... ?", (uid,))`（TN）；
   - `03_cmdi_shell_flag.py`：`subprocess.run(..., shell=True)` 与 `["/bin/bash", "-c", ...]` 解释器绕过（2 TP）vs 默认 `shell=False` 常量程序列表 `["git", "show", user_arg]` 及 `shlex.quote` 净化（2 TN）；
   - `04_ssrf_url_vs_params.py`：`requests.get(url)` 与 `httpx.Client().get(url)`（2 TP）vs 固定域名带受污 `params` 及前置 `urlparse` 白名单校验（2 TN）；
   - `05_code_exec_vs_decoy.py`：`eval(expr)` 与 `importlib.import_module(mod)`（2 TP）vs `ast.literal_eval`、`re.compile`、PyTorch 风格 `model.eval()`（3 TN）；
   - `06_nosql_ldap.py`：PyMongo `users.find(raw_filter)` 与 `ldap3.Connection.search` 过滤注入（2 TP）vs `ObjectId(uid)`、`escape_filter_chars`、`"hello".find(uname)`（3 TN）；
   - `07_streamlit_xss.py`：`st.text_input` -> `st.markdown(..., unsafe_allow_html=True)`（TP）vs 默认转义 `st.markdown(user_bio)`（TN）；
   - `08_langchain_lcel.py`：LCEL 管道 `RunnableLambda(wrap_cmd) | RunnableLambda(exec_cmd)`（TP）vs 安全 `PromptTemplate`（TN）；
   - `09_openwebui_filename_collision.py`：复现 Open WebUI `CVE-2024-6707` 触发条件（FastAPI 路由参数命名为 `filename` 并传入 `open()`，TP）vs 常量路径 `open("/etc/hostname")`（TN）。
2. **套件二（真实开源仓库扫描性能与 CVE 检出对比，5 个真实 Python 仓库，单次超时上限 45s）**：
   - **Open WebUI**（`CVE-2024-6707` 历史漏洞目录，26 `.py` 文件，核验 `rag/main.py:448` 检出情况）；
   - **Ray**（`CVE-2023-6019` 历史漏洞目录，24 `.py` 文件）；
   - **LangChain `streamlit-agent`**（官方仓库，13 `.py` 文件）；
   - **LangChain `chat-langchain/src`**（官方仓库，26 `.py` 文件）；
   - **Kohya_ss**（`CVE-2024-32022` 历史漏洞目录，42 `.py` 文件，用于验证大体积 Gradio 应用下的分析耗时边界）。

**指标定义**：
- $\text{Precision} = \frac{\text{TP}}{\text{TP} + \text{FP}}$，$\text{Recall} = \frac{\text{TP}}{\text{TP}_{\text{expected}}}$，$\text{F1} = \frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$。

---

## 3. 套件一实测结果：精度、召回率与误报控制

### 3.1 总体指标对比

| 工具 / 配置 | TP（/13） | FP（/15） | Precision | Recall | F1 | 总耗时 | 峰值 RSS |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Bandit 1.9.4** | 7 / 13 | 5 / 15 | 58.3% | 53.8% | 56.0% | **93.9 ms** | **29.9 MB** |
| **Semgrep OSS 1.190.0** (`p/python`+`p/security-audit`) | 3 / 13 | 3 / 15 | 50.0% | 23.1% | 31.6% | 2,563.9 ms | 196.6 MB |
| **YASA Mainline (`eb812a9` 默认配置)** | 6 / 13 | 5 / 15 | 54.5% | 46.2% | 50.0% | 1,450.5 ms | 196.5 MB |
| **YASA + 上下文感知 PR 集** *(9 次独立进程合计)* | **12 / 13** | **0 / 15** | **100.0%** | **92.3%** | **96.0%** | 9,873.6 ms *(均值 1,097 ms/次)* | 185.0 MB |

### 3.2 分场景逐项拆解（TP / FP）

| 测试文件 | Bandit 1.9.4 | Semgrep OSS 1.190.0 | YASA Mainline (`eb812a9`) | YASA + 专项 PR |
| :--- | :---: | :---: | :---: | :---: |
| `01_interproc_cmdi.py`（跨函数 `os.system`） | TP 1/1, **FP 1/1** | TP 0/1, FP 0/1 | **TP 1/1, FP 0/1** | **TP 1/1, FP 0/1** |
| `02_sqli_param_vs_fmt.py`（SQLi 参数化） | **TP 1/1, FP 0/1** | TP 0/1, FP 0/1 | TP 1/1, **FP 1/1** | **TP 1/1, FP 0/1** |
| `03_cmdi_shell_flag.py`（`shell` 标志/净化） | TP 2/2, **FP 2/2** | TP 1/2, **FP 1/2** | TP 2/2, **FP 2/2** | **TP 2/2, FP 0/2** |
| `04_ssrf_url_vs_params.py`（SSRF 参数位/防护） | TP 1/2, **FP 2/2** | TP 1/2, **FP 2/2** | TP 1/2, **FP 2/2** | **TP 2/2, FP 0/2** |
| `05_code_exec_vs_decoy.py`（`eval`/动态导入） | TP 1/2, FP 0/3 | TP 1/2, FP 0/3 | TP 1/2, FP 0/3 | **TP 2/2, FP 0/3** |
| `06_nosql_ldap.py`（PyMongo/LDAP3） | TP 0/2, FP 0/3 | TP 0/2, FP 0/3 | TP 0/2, FP 0/3 | **TP 2/2, FP 0/3** |
| `07_streamlit_xss.py`（Streamlit XSS） | TP 0/1, FP 0/1 | TP 0/1, FP 0/1 | TP 0/1, FP 0/1 | **TP 1/1, FP 0/1** |
| `08_langchain_lcel.py`（LangChain LCEL） | TP 1/1 *(仅因裸 `os.system`)* | TP 0/1, FP 0/1 | TP 0/1, FP 0/1 | TP 0/1 *(注 1)* |
| `09_openwebui_filename_collision.py`（`filename` 冲突） | TP 0/1, FP 0/1 | TP 0/1, FP 0/1 | TP 0/1, FP 0/1 | **TP 1/1, FP 0/1** |

> *注 1*：`08_langchain_lcel.py` 在本次对照脚本中仅传入 `--checkerPackIds taint-flow-python-langchain` 而未同时传入 `--ruleConfigFile rule_config_python.json`（该用例最终汇点为通用标准库 `os.system`，而非 LangChain 内置的 `PythonREPL`/`ShellTool`），因此独立规则包未加载 `os.system` 通用规则；若联合 `rule_config_python.json` 运行则正常检出。此处保留脚本原始实测数据不做手动改写。

### 3.3 关键差异分析

1. **跨过程污点追踪与常量过滤（`01_interproc_cmdi.py`）**：
   - Bandit 对所有 `os.system(...)` 调用无差别报警（B605），连 `os.system("date")` 常量调用也产生误报；
   - Semgrep OSS 缺乏跨函数污点传播能力，无法把 FastAPI 路由参数沿 `step_one -> step_two` 追踪至 `os.system`，产生漏报；
   - YASA Mainline 直接完成 3 跳跨过程追踪并自动忽略常量 `os.system("date")`，表现出符号执行引擎的本质优势。
2. **默认通配规则导致的误报与漏报（`02`–`04` & `09`）**：
   - YASA Mainline 默认规则对 `cursor.execute`、`subprocess.run`、`requests.get` 配置为 `args: ["*"]`，导致其在参数化 SQL、`shell=False` 安全参数列表以及固定域名 `params=` 场景下与 Bandit 一样产生 5 个误报（Precision 仅 54.5%）；同时在 `09` 中因裸 `"filename"` 全局源覆盖问题出现漏报；
   - 接入上下文感知专项 Checker 与 `#453` 修复后，YASA 在同一语料上误报从 5 降至 0（Precision 54.5% -> 100.0%），召回率从 46.2% 提升至 92.3%（F1 50.0% -> 96.0%）。
3. **Bandit / Semgrep 在 `04_ssrf_url_vs_params.py` 的误报来源**：
   - Bandit（B113 缺少 timeout 告警）与 Semgrep（`requests` 缺少 timeout / 通用审计规则）会对所有 `requests.get(...)` 报警，无法识别 URL 参数是否常量、亦无法识别同函数内的 `urlparse` + 白名单防护。

---

## 4. 套件二实测结果：真实开源仓库性能与 CVE 检出对比

在 5 个真实高星 Python 项目子目录上执行端到端扫描（单任务时间上限 45s），结果如下：

| 真实开源目标 | `.py` 文件数 | Bandit 1.9.4<br>（告警 / 耗时 / RSS） | Semgrep OSS 1.190.0<br>（告警 / 耗时 / RSS） | YASA Mainline<br>（告警 / 耗时 / RSS） | YASA + `#453`<br>（告警 / 耗时 / RSS） |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Open WebUI** (`CVE-2024-6707`) | 26 | 18 条 / **212.5 ms** / **34.7 MB**<br>CVE 检出：**否** | 9 条 / 2,686.2 ms / 225.2 MB<br>CVE 检出：**否** | 30 条 / 7,367.0 ms / 296.9 MB<br>CVE 检出：**否** | 57 条 / 7,270.5 ms / 295.1 MB<br>CVE 检出：**是 (`rag/main.py:448`)** |
| **Ray** (`CVE-2023-6019`) | 24 | 65 条 / **284.3 ms** / **38.6 MB** | 0 条 / 3,154.2 ms / 244.5 MB | 1 条 / 9,446.7 ms / 348.9 MB | 3 条 / 9,395.3 ms / 343.7 MB |
| **LangChain `streamlit-agent`** | 13 | 3 条 / **121.9 ms** / **31.3 MB** | 2 条 / 2,469.0 ms / 218.2 MB | 0 条 / 4,813.6 ms / 239.6 MB | 4 条 / 4,528.0 ms / 236.9 MB |
| **LangChain `chat-langchain/src`** | 26 | 9 条 / **271.4 ms** / **38.2 MB** | 1 条 / 3,121.7 ms / 242.6 MB | 26 条 / 18,468.0 ms / 397.1 MB | 34 条 / 19,576.0 ms / 398.5 MB |
| **Kohya_ss** (`CVE-2024-32022`) | 42 | 42 条 / **472.5 ms** / **45.1 MB** | 18 条 / 3,783.8 ms / 307.9 MB | **45s 超时中止** | **45s 超时中止** |

### 4.1 性能与可扩展性客观评价

1. **运行速度与内存开销**：
   - **Bandit** 速度最快（0.12s–0.47s），峰值内存仅 30–45 MB，比 YASA 快 **15–70 倍**，内存占用低 **6–10 倍**，适合作为 pre-commit 快速风格/低级缺陷门禁；
   - **Semgrep OSS** 耗时稳定在 2.4s–3.8s，峰值内存 218–308 MB，耗时随文件规模线性增长，不会出现单文件符号执行爆炸；
   - **YASA** 在中小规模目录（13–26 文件）耗时约 4.5s–19.6s，峰值内存 236–398 MB；但在包含大量长事件回调和动态控件的 **Kohya_ss**（42 文件）上，未启用单入口时间预算的 `eb812a9` 在 45s 内未能完成扫描。
2. **真实 CVE 检出与证据链质量**：
   - 在 Open WebUI `CVE-2024-6707` 上，Bandit 和 Semgrep OSS 均未能识别经过 FastAPI 路由参数进入 `open()` 的任意文件读取漏洞；YASA Mainline 因全局 `"filename"` 标签覆盖缺陷漏报，而合入 `#453` 修复后在 7.27s 内输出包含完整 4 步传播链的 SARIF 告警（同时耗时与内存较 Mainline 基本持平，无明显性能回归）。

---

## 5. 适用场景推荐与对 YASA 的工程改进建议

### 5.1 三款工具的工程选型建议

| 应用场景 | 推荐组合 | 原因 |
| :--- | :--- | :--- |
| 本地 IDE / Git `pre-commit` 秒级检查 | **Bandit** 或 **Semgrep OSS** | 毫秒至秒级响应、内存极低，拦截明显硬编码密钥、不安全哈希、`shell=True` 等低级失误 |
| CI 增量 PR 安全门禁 | **Semgrep OSS + YASA 专项规则包** | Semgrep 兜底常见语法反模式，YASA 专项包（SQLi/CMDi/SSRF/CodeExec/NoSQL-LDAP）以高 Precision 拦截跨函数真实数据流漏洞 |
| 深度代码审计 / 0-day 与 AI 框架漏洞挖掘 | **YASA（启用单入口时间预算 + 框架适配）** | 提供完整跨函数调用链（SARIF `codeFlows`）与 FastAPI/Flask/Django/Streamlit/LangChain 框架建模 |

### 5.2 基于本次实测给 YASA 团队的 4 条具体建议

1. **在 `PythonAnalyzer` 中默认启用单入口时间预算（对应 PR `#494`）**：Kohya_ss 实测直接暴露出无时间预算控制时单个大入口会拖死整次扫描的问题；引入与 `JavaAnalyzer` 对齐的 `DeadlinePlan` 与 `TimeoutLatch` 后，可保证超预算入口优雅跳过且不丢弃其余入口结果。
2. **逐步用参数位感知与净化感知逻辑替换 `rule_config_python.json` 中的通配 `args: ["*"]`**：套件一数据表明，YASA 引擎底层数据流能力显著强于 AST 工具，但默认规则过粗直接拉低了开箱 Precision（54.5% -> 100.0% 差距完全来自规则粒度与上下文校验）。
3. **提供 `yasa --builtin-python-rules` 或专项包自动合并通用汇点选项**：套件一 `08_langchain_lcel.py` 暴露了独立框架规则包在未显式传 `--ruleConfigFile` 时无法复用 `os.system` 等通用汇点的问题，建议框架包支持声明式继承基础通用 sink 集合。
4. **开放 `--entryPointTimeoutQuickMs` CLI 透传参数**：目前 `Config.entryPointTimeoutQuickMs` 已在 `src/config.ts` 中定义，但 CLI 尚未暴露直传参数，在 CI 中按仓库规模动态限流（如 15s/入口）将大幅改善用户体验。
