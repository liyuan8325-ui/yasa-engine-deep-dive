# YASA Python 静态分析扩展实践：Streamlit/LangChain 框架建模与上下文感知专项 Checker 设计

> 本文基于 `antgroup/YASA-Engine` 主干架构以及我们在 Python 框架适配（Streamlit PR `#436`、LangChain PR `#484`）与 Python 专项漏洞检查器（SQLi PR `#487`、CMDi PR `#488`、SSRF PR `#489`）开发中的工程实践，系统梳理 YASA Python 扩展的内部调用链、设计约束、UAST 细节与实测结果。

## 1. YASA Python 分析扩展的三层扩展点

在 YASA 中为 Python 生态新增框架支持或专项漏洞检查器，需要理解引擎从代码解析到报告输出之间的三个核心扩展点：

```mermaid
flowchart TD
    A["UAST 解析 (uast4py)"] --> B["PythonAnalyzer.preProcess / processModule"]
    B --> C["扩展点 1: 入口点与源收集<br/>python-entrypoint.ts + 框架 Collector"]
    C --> D["扩展点 2: 框架调用语义模型<br/>framework-call-model.ts (BinaryExpr / CallExpr)"]
    D --> E["扩展点 3: 专项 Checker 钩子<br/>triggerAtStartOfAnalyze / FunctionCallBefore / After"]
    E --> F["SanitizerChecker & TaintOutputStrategy -> SARIF"]
```

1. **入口点与源收集（EntryPoint Collector）**：
   位于 `src/engine/analyzer/python/common/entrypoint-collector/python-entrypoint.ts` 及各框架子目录。主要工作是扫描项目 AST 识别框架入口（路由、工具回调、顶层页面脚本），通过 `buildFclosIndex` 与 `lookupFclos` 关联到运行时符号闭包（`fclos`），并将入口函数参数或返回对象注册为污点源。
2. **框架调用模型（Framework Call Model）**：
   位于 `src/engine/analyzer/python/framework-call-model.ts`，在 `PythonAnalyzer` 执行函数调用或二元表达式（如 LCEL 管道运算符 `|`）时进行拦截，为未加载第三方库源码的框架 API 补全污点传播与回调调度语义。
3. **专项 Checker 与规则包配置**：
   继承 `PythonTaintAbstractChecker`，在 `resource/checker/checker-config.json` 与 `resource/checker/checker-pack-config.json` 中注册。专项 Checker 既可以随 `taint-flow-python-default` 联合运行，也可以作为独立规则包（`--checkerPackIds`）单独执行，在无默认 Checker 注册时自行完成入口点收集与 `PYTHON_INPUT` 标签绑定。

---

## 2. AI/Web 框架适配实践一：Streamlit 状态隔离与回调建模（PR `#436`）

Streamlit 与传统 Flask/FastAPI 路由模型不同：其应用以**顶层脚本整页重跑（top-down rerun）**驱动，用户输入通过交互组件返回值、`st.query_params`、`st.context.headers` 以及 `st.session_state` 注入，并通过 `on_click`/`on_change` 触发回调函数。

### 2.1 核心建模难点与实现

我们在 `src/engine/analyzer/python/streamlit/` 与 `src/checker/taint/python/streamlit-taint-checker.ts` 中解决了四个具体问题：

1. **文件级导入门控，避免非 Streamlit 文件误判**：
   仅当文件存在真实 `streamlit` 导入（`import streamlit as st`、`from streamlit import text_input` 等）时才启用框架建模；对定义同名 `text_input()` / `markdown()` 的非 Streamlit 模块不做任何污点注入。
2. **`st.session_state` 按 key 粒度隔离**：
   Streamlit 允许给输入组件指定 `key="user_prompt"`，之后脚本通过 `st.session_state["user_prompt"]` 或 `st.session_state.user_prompt` 读取该用户输入；但开发者也会将常量配置写入 `st.session_state["app_mode"] = "readonly"`。若将整个 `session_state` 粗暴标污，会导致大量误报。
   实现上，`streamlit-common.ts` 先在预处理阶段收集所有输入组件绑定的 `key` 集合，仅对命中用户组件 key 的键注入 `PYTHON_INPUT`，未绑定的常量 key 保持洁净。
3. **容器上下文与回调参数调度**：
   处理 `with st.sidebar:`、`st.columns()`、`st.tabs()`、`st.form()` 等容器返回对象上的链式组件调用，并在 `streamlit-call-model.ts` 中解析 `on_click=handler, args=(...)` / `kwargs={...}` 与 `@st.fragment` / `@st.dialog` 回调入口。
4. **框架专有 XSS 汇点条件判断**：
   `st.markdown(user_input)` 默认对 HTML 进行转义，仅当显式传入 `unsafe_allow_html=True` 时才构成 XSS 汇点；同时覆盖 `st.html(...)`、`components.v1.html(...)`、`components.v1.iframe(...)` 等高危渲染接口。

测试套件 `test/python/test-streamlit-taint.ts` 覆盖 15 个正负例场景（含组件、容器、`session_state` 安全 key vs 污染 key、回调、多页面导航及非 Streamlit 干扰文件），16/16 项测试通过。

---

## 3. AI/Agent 框架适配实践二：LangChain 与 LCEL 管道建模（PR `#484`）

LangChain 在 Python AI 应用中广泛使用，其静态分析面临两个显著挑战：一是入口分布零散（`@tool`、`@chain`、`BaseTool._run/_arun`、`Tool.from_function`、`StructuredTool`、`LangServe add_routes`、`BaseCallbackHandler`）；二是大量数据流通过 **LCEL（LangChain Expression Language）管道运算符 `|`** 组装（例如 `prompt | llm | StrOutputParser() | RunnableLambda(exec_fn)`），静态分析若不理解 `BinaryExpression` 中 `operator === '|'` 的语义，污点链路会在管道连接处直接断裂。

### 3.1 LCEL 管道的静态建模架构

在 `src/engine/analyzer/python/langchain/langchain-call-model.ts` 与 `langchain-common.ts` 中，我们为 LCEL 建立了显式的组合对象模型：

```mermaid
flowchart LR
    A["Runnable 节点构造<br/>PromptTemplate / RunnableLambda / RunnablePassthrough / Dict"] --> B["BinaryExpression: left | right"]
    B --> C["合成 RunnableSequence 对象<br/>有序保存 steps 列表"]
    C --> D["调用 chain.invoke(input) / ainvoke / stream / batch"]
    D --> E["按 steps 顺序逐级传递污点值"]
    E --> F{"步骤类型"}
    F -- "RunnableLambda / 函数" --> G["通过 executeCall 调用真实 Python 函数体"]
    F -- "RunnableParallel / dict" --> H["按键分别传播，保留安全分支与受污分支隔离"]
    F -- "内置高危工具 (PythonREPL / ShellTool)" --> I["在 LangChainTaintChecker 触发对应汇点告警"]
```

关键工程处理包括：
- **条件性高危汇点区分**：
  - `PromptTemplate(..., template_format="jinja2")` 与默认 `f-string` 模板在模板注入（SSTI）风险上存在本质区别，检查器显式解析 `template_format` 关键字参数，对默认 `f-string` 模板不产生 SSTI 误报；
  - `FAISS.load_local(..., allow_dangerous_deserialization=True)` 仅在显式开启危险反序列化开关时上报，`allow_dangerous_deserialization=False` 或省略时跳过；
  - 覆盖 `PythonREPLTool`、`ShellTool`、`SQLDatabase.run`、`WebBaseLoader`、`load_prompt`、`loads` 等 LangChain 生态特有汇点。
- **独立规则包与默认包双模式兼容**：
  在 `resource/checker/checker-pack-config.json` 中新增 `taint-flow-python-langchain` 规则包，既可独立扫描 LangChain 项目，也可与其他 Python 检查器组合运行。

### 3.2 真实开源仓库回归验证

除 19 个构造用例（`test/python/test-langchain-taint.ts` 21/21 通过）外，我们直接拉取了 `langchain-ai` 组织的 3 个真实官方项目进行扫描验证：

| 目标仓库（`langchain-ai`） | 分析文件数 | 代码行数（LoC） | LangChain 文件识别 | 非 LangChain 文件排除 | 收集入口点数 | LangChain 汇点误报 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `streamlit-agent` | 14 | 1,620 | 14 / 14 | 0 / 0 | 4 | 0 |
| `langserve/examples` | 39 | 5,909 | 27 / 27 | 12 / 12 | 16 | 0 |
| `chat-langchain/src` | 12 | 2,354 | 12 / 12 | 0 / 0 | 5 | 0 |
| **合计** | **65** | **9,883** | **53 / 53** | **12 / 12** | **25** | **0** |

实测表明，基于文件导入表与 AST 特征门控的收集器在真实多模块项目中保持了高识别率，且未对非框架工具文件产生噪声入口或误报。

---

## 4. 上下文感知 Python 专项 Checker 设计（PR `#487` / `#488` / `#489`）

在通用规则文件 `resource/example-rule-config/rule_config_python.json` 中，许多 Python 危险函数被配置为通配参数 `args: ["*"]`。这种配置在真实项目中会同时带来**误报**（把参数化 SQL 的绑定值、固定域名 HTTP 请求的 query 参数、`shell=False` 的安全参数列表全部当成漏洞）与**漏报**（漏掉 `["/bin/bash", "-c", tainted]` 解释器绕过、或未覆盖 `httpx.Client` / `aiohttp.ClientSession` 等客户端实例方法）。

为此，我们在 Issue `#63` 下实现了三个独立、可插拔的上下文感知 Python 专项 Checker：

| 专项 Checker | PR | CWE | 解决的核心精度问题 |
| :--- | :---: | :---: | :--- |
| `python-sqli-taint-checker.ts` | `#487` | CWE-89 | 仅检查 SQL 模板参数位（位置 0 / `sql=` / `query=`），对 DB-API 2.0、SQLAlchemy `text().bindparams()`、Django `raw()`/`extra()` 的参数化绑定（第 2 参数）不产生误报 |
| `python-cmdi-taint-checker.ts` | `#488` | CWE-78 | 区分 `subprocess.*` 的 `shell=True` 与默认 `shell=False`；识别 `argv[0]` 受控与 `sh/bash/cmd.exe/powershell -c` 绕过；识别 `shlex.quote`/`join`、`int`/`float`/`bool`/`len` 及包装后的 `str()` 净化 |
| `python-ssrf-taint-checker.ts` | `#489` | CWE-918 | 覆盖 `requests`/`httpx`/`aiohttp`/`urllib.request`/`urllib3`/`http.client` 模块级与实例级调用；仅检查 URL/Host 位置，忽略 `params`/`headers`/`json`/`data`；识别固定可信源安全编码路径与同函数前置 `urlparse` + 白名单/私网 IP 校验 |

### 4.1 实践中踩过的两个 UAST 细节

在开发上述 Checker 的过程中，我们通过直接打印 `Parser.parseSingleFile` 生成的 Python UAST 发现了两个文档中未明确说明、但对所有 Python Checker 编写者都非常关键的细节：

1. **点分模块导入（`import urllib.request` / `import http.client`）的 UAST 结构**：
   在 `uast4py` 生成的 AST 中，`import urllib.request` 对应的 `VariableDeclaration` 节点为：
   ```json
   {
     "type": "VariableDeclaration",
     "id": { "type": "Identifier", "name": "urllib.request" },
     "init": {
       "type": "ImportExpression",
       "from": null,
       "imported": { "type": "Literal", "value": "urllib.request" }
     }
   }
   ```
   注意其本地标识符 `id.name` 是完整的 `"urllib.request"`，而不是 `"urllib"`。如果符号解析器仅按 `qname.split('.')[0]`（即 `"urllib"`）去查导入表，就会解析失败导致 `urllib.request.urlopen(...)` 与 `http.client.HTTPConnection(...)` 漏报。
   正确做法是采用**最长点分前缀匹配**：从 `parts.length` 递减至 `1` 依次拼接前缀查表，即可同时兼容 `import urllib.request`、`import urllib.request as ur` 与 `from urllib.request import urlopen` 三种导入写法。

2. **净化函数嵌套包装（`str(int(user_num))`）的 AST 与符号双层校验**：
   Python 业务代码中常见 `os.system("sleep " + str(int(user_num)))` 或先赋值 `n = int(user_num); s = str(n)` 再拼接。如果净化判定仅检查最外层调用名 `str`，会把已由 `int()` 净化的表达式当成普通字符串拼接而误报。
   我们在 `python-cmdi-taint-checker.ts` 中同时实现了：
   - **AST 递归校验**：`isAstSanitizedForShell` 遇到 `str(...)` 时递归检验所有实参是否均受安全函数包裹；
   - **运行时调用后传播**：`triggerAtFunctionCallAfter` 遇到 `str(arg)` 且 `arg` 已带 `PYTHON_CMDI_SANITIZED` 标记时，将净化标记延续到返回值上。

---

## 5. 工程经验总结与对 Python 扩展生态的建议

在连续完成 2 个 AI/Web 框架适配与 3 个上下文感知专项 Checker 后，总结三条对后续 YASA Python 贡献者具有直接复用价值的经验：

1. **提取公共 Python 导入表与符号前缀解析工具**：目前 `streamlit`、`langchain`、`sqli`、`cmdi`、`ssrf` 均各自维护文件级导入索引（`fileImportRegistry` + 最长前缀解析）。建议在 `src/engine/analyzer/python/common/` 下抽离统一的 `PythonImportIndex` 工具，供所有框架模型与专项 Checker 复用，消除重复代码并避免点分导入解析差异。
2. **统一独立规则包的入口点准备逻辑**：当用户单独运行 `--checkerPackIds taint-flow-python-sqli` 等专项包时，如果未加载 `taint_flow_python_input`，专项 Checker 需调用 `findPythonFcEntryPointAndSource` 与 `getAllFileEntryPointsUsingFileManager` 准备入口点。该段模板逻辑建议下沉至 `PythonTaintAbstractChecker.prepareStandaloneEntryPointsIfNeeded(analyzer)`，大幅减少各专项 Checker 的样板代码。
3. **以“正例 + 高频安全负例 + 同名非目标模块干扰例”作为验收基线**：每一个新增框架或专项 Checker 在编写单测时，除了验证可检出的漏洞路径，应强制纳入三类负例（安全参数化/防护写法、常量配置分支、非目标库同名方法），并在真实开源仓库上抽样检验误报率与扫描耗时，确保规则可以直接落地到 CI 流水线。
