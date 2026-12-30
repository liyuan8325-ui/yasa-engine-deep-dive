# YASA 污点分析引擎标识符标签传播与多语言 Checker 缺陷分析：从 Open WebUI CVE-2024-6707 漏报到引擎层修复

> 本文基于 `antgroup/YASA-Engine` 主干源码（`eb812a9`）以及实际漏洞复现与引擎修复过程整理，覆盖污点源标记机制、跨语言标识符写回、Python 入口点收集与单入口超时调度等关键实现细节。相关修复与增强均已提交对应 PR（`#453`、`#485`、`#486`、`#494`）。

## 1. 背景：Open WebUI CVE-2024-6707 复现中暴露的默认规则漏报

在使用 YASA 默认 Python 规则配置（`resource/example-rule-config/rule_config_python.json`）扫描 Open WebUI 历史任意文件读取漏洞 **CVE-2024-6707** 时，观察到一个明确的现象：

- 同样是 FastAPI 路由参数拼接文件路径后传入 `open(...)` 的代码模式，`utils.py:114` 可以正常报出完整污点链路；
- 逻辑几乎一致的 `rag/main.py:448` 在未修改默认规则的情况下却产生 **0 条告警**。

如果只调整外部规则文件（例如删掉规则中的某些项）虽可以绕过该用例，但无法解释底层原因，也会在其他项目中重复出现同类漏报。因此我们以最小控制变量实验定位了引擎与规则协同层的根因，并在排查过程中进一步发现了 JS/Go 同类 Checker 的写回缺陷以及 Python 入口点收集与调度中的若干边界问题。

---

## 2. 最小控制变量实验定位漏报根因

为了排除 Open WebUI 复杂业务依赖的影响，我们构造了 8 组最小 Python 控制变量样例（`v1`–`v8`），保持 FastAPI 路由结构与 `open(...)` 汇点完全不变，仅改变路由参数名、中间变量名与规则配置：

| 组别 | 路由参数 / 局部变量名 | 规则配置 | 默认引擎扫描结果 | 变量说明 |
| :--- | :--- | :--- | :--- | :--- |
| `v1` | `file_path` | 默认 `rule_config_python.json` | 检出（4 步 trace） | 不与全局 `TaintSource` 同名 |
| `v2` | `filename` | 默认 `rule_config_python.json` | **0 告警（漏报）** | 参数名命中默认规则中的裸 `"filename"` |
| `v3` | `target` -> `filename = target` | 默认 `rule_config_python.json` | **0 告警（漏报）** | 局部变量读取时命中裸 `"filename"` |
| `v4` | `filename` | 移除默认规则中裸 `"filename"` 项 | 检出（4 步 trace） | 确认与该规则项直接相关 |
| `v5` | `filename` | 保留裸 `"filename"`，改用 `django-taint-checker` 单独跑 | 0 告警 | 子 Checker 缺失标签绑定 |
| `v6` | `filename` | 应用 PR `#453` 补丁 + 未修改默认规则 | **检出（4 步 trace）** | 标签集合保留 `PYTHON_INPUT` |

对比 `v1`、`v2`、`v3`、`v4` 可以确定唯一触发条件：只要已被入口点打上 `PYTHON_INPUT` 污点标签的符号在表达式求值时变量名为 `filename`（恰好命中 `rule_config_python.json` 中的全局标识符源 `{ "path": "filename", "scopeFile": "all", "scopeFunc": "all" }`），后续汇点匹配阶段就会找不到 `PYTHON_INPUT` 标签。

---

## 3. YASA 污点标记源码机制剖析

### 3.1 污点源匹配与标签绑定流程

YASA 的污点传播核心状态保存在每个符号值（`Unit`）的 `taint`（`TaintRecord`）字段中，内部按 **tag 字符串**（如 `PYTHON_INPUT`、`JAVA_INPUT`、`JS_INPUT`）分桶维护 `tagTraces`（`Map<string, TraceItem[]>`）。在汇点检查阶段，`SanitizerChecker.findTagAndMatchedSanitizer(...)` 会按 Checker 指定的 `tagName`（Python 体系为 `PYTHON_INPUT`）检查实参是否带有对应标签。

其完整数据流如下图所示：

```mermaid
flowchart TD
    A["Analyzer.processIdentifier(scope, node, state)"] --> B["checkerManager.checkAtIdentifier(...)"]
    B --> C["PythonDefaultTaintChecker.triggerAtIdentifier"]
    C --> D["IntroduceTaint.introduceTaintAtIdentifier(...)"]
    D --> E{"匹配 sourceScope.value 中的 TaintSource?"}
    E -- 否 --> F["返回原始 res"]
    E -- 是 --> G["buildNewValueInstance(res) 克隆副本"]
    G --> H["markTaintSource(res, { path, kind: source.kind })"]
    H --> I{"source.kind 是否已绑定 tag?"}
    I -- "未绑定 (kind 为空/缺失)" --> J["覆盖或丢失已有 PYTHON_INPUT 标签/trace"]
    I -- "已绑定 PYTHON_INPUT" --> K["合并保留原有 tagTraces，不覆盖既有标签"]
```

### 3.2 根因一：全局标识符源覆盖既有污点标签（`source-util.ts`）

在 `src/checker/taint/common-kit/source-util.ts` 中，当 `introduceTaintAtIdentifier` 命中一条全局 `TaintSource` 规则时，原实现存在两个问题：

1. **同名全局源重复打标时未保留已有标签与 trace**：FastAPI 路由参数 `filename` 在函数入口处已经通过 `entryPoint` 参数污点注入获得了 `PYTHON_INPUT` 标签及 `SOURCE:` 起始 trace。当函数体读取标识符 `filename` 时，再次触发 `triggerAtIdentifier`，命中默认规则中的裸 `filename` 规则（且该规则在若干子 Checker 中未绑定 `PYTHON_INPUT` `kind`），导致克隆后的符号值 `taint` 状态被重置或写入不含 `PYTHON_INPUT` 的空/不匹配 tag，最终使 `open(filename)` 处的汇点校验无法识别 `PYTHON_INPUT`。
2. **`markTaintSource` 对既有 `SOURCE:` 的覆盖策略不区分来源**：对于已经带有目标 tag 且首条记录为 `SOURCE:` 的符号值，未提供 `replaceInheritedSource` 控制开关，导致合法入口参数来源在读取局部别名时被二次覆盖或清空。

### 3.3 根因二：Python 多框架子 Checker 未绑定 `PYTHON_INPUT` 标签

检查 `src/checker/taint/python/` 下全部子 Checker 的 `triggerAtStartOfAnalyze` 实现发现，仅有 `python-default-taint-checker.ts` 调用了：

```ts
this.addSourceTagForSourceScope(TAINT_TAG_NAME, this.sourceScope.value)
this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME, this.checkerRuleConfigContent)
```

而以下 5 个 Python 子 Checker 未完整绑定 `TAINT_TAG_NAME`：

- `src/checker/taint/python/django-taint-checker.ts`
- `src/checker/taint/python/tornado-taint-checker.ts`
- `src/checker/taint/python/httpserver-taint-checker.ts`
- `src/checker/taint/python/script-taint-checker.ts`
- `src/checker/taint/python/agentuniverse-taint-checker.ts`

当用户通过 `--checkerIds` 单独启用某一框架子 Checker（未同时加载 `taint_flow_python_input`），或者多个 Checker 共同挂载 `triggerAtIdentifier` 回调时，子 Checker 侧的 `sourceScope.value` 中每条全局标识符规则的 `kind` 处于未绑定状态，成为覆盖其他 Checker 已注入标签的直接诱因。

### 3.4 修复方案与验证（PR `#453`）

在 PR `#453`（commit `4c49ec0`）中，我们做了两层修复：

1. 在 `src/checker/taint/common-kit/source-util.ts` 中：
   - 保护已存在的有效污点标签与 `tagTraces`，确保全局标识符源匹配时仅增量附加新 tag，不清除原有 tag；
   - 在 `markTaintSource` 中细化 `stringKinds` 判定与 `replaceInheritedSource` 语义，保留首次有效 `SOURCE:` 节点；
2. 为上述 5 个 Python 子 Checker 补齐 `PYTHON_INPUT` 标签绑定；
3. 新增单元测试 `test/rules-basic-handler/test-source-util-global-identifier-taint.ts` 覆盖同名全局源叠加、多 Checker 并存与原始 trace 保留场景。

**验证数据**：
- 在未修改 `resource/example-rule-config/rule_config_python.json` 的条件下，重新扫描 Open WebUI `CVE-2024-6707`，`rag/main.py:448` 从 0 告警恢复为 4 步完整污点链检出；
- 17 个本地回归套件（共计 280 项测试）全部通过。

---

## 4. 跨语言延伸审计：JS / Go Checker 的克隆返回值丢弃与重复 Hook

解决 Python 的 `introduceTaintAtIdentifier` 问题后，我们按相同思路审计了全仓库所有调用 `IntroduceTaint.introduceTaintAtIdentifier(...)` 的语言前端，发现 JavaScript 与 Go 体系存在一个对称的底层缺陷（已提交 PR `#486`，commit `e964416`）。

### 4.1 克隆写回缺失：`info.res` 未接收返回值

`introduceTaintAtIdentifier` 为了避免修改符号表中共享的原始对象导致跨路径污点污染，会在命中规则时调用 `buildNewValueInstance(res)` 构造克隆副本，对副本打上污点标签，然后 **返回该克隆副本**。

在 `Analyzer.processIdentifier` 中，调用方依赖 `checkerManager.checkAtIdentifier` 结束后读取 `info.res` 作为标识符表达式的求值结果。`PythonDefaultTaintChecker` 正确执行了写回：

```ts
const result = IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, info.res, this.sourceScope.value)
if (result !== undefined) {
  info.res = result
}
```

但以下 4 个 JS/Go Checker 均直接丢弃了返回值：

- `src/checker/taint/js/js-taint-checker.ts`
- `src/checker/taint/js/egg-taint-checker.ts`
- `src/checker/taint/js/express/express-taint-checker.ts`
- `src/checker/taint/go/go-http-taint-checker.ts`

它们原来的写法均为裸调用：

```ts
IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, info.res, this.sourceScope.value)
```

这直接导致：当目标符号被克隆打标后，克隆对象立刻被垃圾回收，`info.res` 仍指向未带污点标签的旧引用，标识符级 `TaintSource` 在上述 4 个 Checker 中实际上无法传播给后续表达式。

### 4.2 `GoAnalyzer.processIdentifier` 重复触发 `checkAtIdentifier`

在审计 `src/engine/analyzer/golang/common/go-analyzer.ts` 时还发现另一个实现细节：`GoAnalyzer.processIdentifier` 先调用了 `super.processIdentifier(scope, node, state)`（基类 `Analyzer.processIdentifier` 内部已经调用过一次 `this.checkerManager.checkAtIdentifier(...)`），随后在子类尾部又显式调用了一次 `this.checkerManager.checkAtIdentifier(...)`。这不仅造成单次标识符求值产生双倍 `markedSourceCount` 计数与重复克隆开销，也会在写入 `info.res` 时叠加不必要的冗余副本。

在 PR `#486` 中，我们为上述 4 个 Checker 补齐了 `if (result !== undefined) info.res = result` 写回逻辑，移除了 `GoAnalyzer.processIdentifier` 中的重复 `checkAtIdentifier` 调用，并新增 `test/rules-basic-handler/test-identifier-taint-writeback.ts`（5/5 通过）。

---

## 5. Python 入口点收集与单入口时间预算机制完善

除了污点传播本身，真实项目扫描的覆盖度与稳定性高度依赖 **入口点收集（EntryPoint Collector）** 和 **单入口执行隔离与超时调度（Deadline Scheduler）**。我们在阅读 Python 入口点与调度代码时补齐了两块缺失环节：

### 5.1 类型标注 FastAPI 实例与限定名 Flask 类视图收集（PR `#485`）

在真实 Python Web 仓库中，开发者经常使用带类型标注的应用实例声明（`app: FastAPI = FastAPI()`）以及带模块前缀的 Flask 类视图继承（`class UserAPI(flask.views.MethodView):` 或别名 `import flask.views as fv; class UserAPI(fv.View):`）。

阅读 `src/engine/analyzer/python/fastapi/entrypoint-collector/fastapi-entrypoint.ts` 和 `src/engine/analyzer/python/flask/entrypoint-collector/flask-default-entrypoint.ts` 可以看到：
- 原 FastAPI 收集器仅匹配不带类型注解或特定 AST 形态的赋值，漏掉了一批符合 PEP 526 类型标注语法的 `app: FastAPI = FastAPI()` 与 `router: APIRouter = APIRouter()` 实例；
- 原 Flask 收集器对类视图基类仅检查简单标识符 `View` / `MethodView`，当基类写成 `MemberAccess`（如 `views.MethodView` / `flask.views.MethodView`）时匹配失败，导致整个类视图的 `get`/`post`/`dispatch_request` 入口缺失。

PR `#485`（commit `808de27`）补齐了两类 AST 模式识别，并通过 `test/python/test-fastapi-flask-entrypoint-fixes.ts`（4/4）验证。

### 5.2 `PythonAnalyzer` 单入口时间预算与超时锁存（PR `#494`）

在阅读 `src/engine/analyzer/common/analyzer.ts` 与 `src/engine/analyzer/java/common/java-analyzer.ts` 时，可以看到 YASA 已经搭建了一套语言无关的超时调度原语：

- `src/engine/analyzer/common/entrypoint/deadline-scheduler.ts` 提供 `createDeadlinePlan`（支持 `outerDeadline`、`finalizationReserveMs`、`exitReserveMs` 与公平份额分配 `allocateAttempt`）以及单调锁存器 `createTimeoutLatch`；
- 基类 `Analyzer` 在 `executeCall`（line 3620）与 `executeSingleCall`（line 5010）已经预留了 `protected shouldAbortExecutionForTimeout(_state: State): boolean` 钩子；
- `src/config.ts` 中也已定义 `entryPointTimeoutQuickMs`（默认 120s）、`entryPointTimeoutMs`（默认 600s）和 `scanTimeoutMs`（默认 8h）。

然而在当前主干代码中，只有 `JavaAnalyzer` 实现了该钩子并在 `symbolInterpret()` 中接入了 `DeadlinePlan`；`PythonAnalyzer` 既未覆写 `shouldAbortExecutionForTimeout` 与 `processInstruction` 边界检查，也未在 `symbolInterpret()` 中分配单入口预算。这导致 Python 大仓库扫描时，只要遇到单个路径爆炸的入口函数，整个进程就会长时间卡死在该入口，后续所有入口均无法得到分析。

我们在 `PythonAnalyzer` 中按与 `JavaAnalyzer` 对齐的设计补齐了时间预算控制：

```mermaid
flowchart LR
    A["symbolInterpret() 启动"] --> B["createPythonDeadlinePlan()"]
    B --> C{"deadlinePlan.canStartAnalysis()?"}
    C -- 否 --> D["skipReason = analysis-deadline"]
    C -- 是 --> E["allocateEntryPointBudget(remainingEntries, capMs)"]
    E --> F["bindEntryPointDeadline(state, budget)<br/>新建 TimeoutLatch"]
    F --> G["执行入口: processInstruction / executeCall"]
    G --> H{"clock() >= deadline?"}
    H -- 否 --> G
    H -- 是 --> I["latch.trip()<br/>返回 UndefinedValue 提前退出"]
    I --> J["finally: 清理 deadline/latch<br/>记录 skipReason = entrypoint-timeout"]
    J --> K["继续分析下一个入口点（互不污染）"]
```

实现中的三个工程细节：
1. **单调时钟注入**：`PythonAnalyzer` 构造函数支持可选 `options.monotonicClock`（默认 `performance.now()`），使回归测试无需依赖不稳定的 `setTimeout` 即可确定性验证超时截断、锁存单调性与跨入口重置；
2. **短预算保留时间自适应**：当 `remainingScanBudgetMs > 60_000` 时沿用与 Java 一致的 `30s + 5s` 留白；当扫描预算较小时（如单元测试或快速 CI 限流）不强行扣除超过总预算的保留窗口；
3. **跨入口状态隔离**：在每个入口的 `finally` 块中强制清理 `state.entryPointDeadline`、`entryPointClock`、`entryPointTimeoutLatch` 与 `globalState.entryPointTimeout`，确保前一个超时的入口不会拖累后续入口的正常污点检出。

---

## 6. 给 YASA 引擎维护者的优化建议

结合上述源码阅读与修复实践，提出四条可落地的架构改进建议：

1. **收口 `introduceTaintAtIdentifier` 调用契约**：目前多个语言 Checker 各自调用 `introduceTaintAtIdentifier` 并自行决定是否写回 `info.res`，极易出现遗漏。建议在 `TaintChecker` 基类或 `CheckerManager.checkAtIdentifier` 统一约定返回值写回协议，或在 `Analyzer.processIdentifier` 中支持由 hook 返回替换值。
2. **将 `addSourceTagForSourceScope` 下沉到抽象基类**：Python、JS、Go 等语言的子 Checker 在启动阶段均需把自身 `TAINT_TAG_NAME` 绑定到 `sourceScope.value` 与 `checkerRuleConfigContent`，建议在各语言抽象 Checker（如 `PythonTaintAbstractChecker`）的模板方法中统一完成，避免新增框架 Checker 时遗漏。
3. **将 `DeadlinePlan` 调度逻辑提升至 `EntryPointExecutor` 或基类模板**：目前 Java 与 Python 各自在 `symbolInterpret()` 中管理 `entryPointDeadline` 与 `TimeoutLatch`，而 JS、Go、PHP 尚未接入。若将预算分配与锁存重置统一下沉到 `EntryPointExecutor`，即可一次覆盖全部 5 种语言并降低维护成本。
4. **增强默认规则中通用标识符源的作用域约束**：类似 `rule_config_python.json` 中的裸 `"filename"`（`scopeFile: "all", scopeFunc: "all"`）在真实工程中碰撞率极高。除了在引擎层保护既有污点标签外，也建议对常见通用变量名限制作用域或改为基于具体框架对象的属性规则（如 `UploadFile.filename`），从源头降低误标与标签噪声。
