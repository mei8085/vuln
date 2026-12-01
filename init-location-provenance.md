# init-location-provenance.md

## govulncheck 初始化调用位置的证据溯源与精度改进

- 调查对象：`golang.org/x/vuln`（govulncheck），工作区快照提交 `ef4cb2f`（2026-11-17，`go.mod` 声明 `go 1.26.0`，依赖 `golang.org/x/tools v0.53.0`）
- 调查问题：当漏洞经由**初始化依赖**（blank import、包级 `init`、包级变量初始化器）触发时，govulncheck 文本与 SARIF 报告中的文件行号，究竟对应“包级依赖”“真实初始化调用”还是“展示层替代位置”；这些坐标何时足以支撑修复定位，何时只是一个看起来精确的替代锚点；以及如何在**不改变漏洞事实**的前提下让证据精度可被机器和人识别。
- 调查方法：
  1. 走查源码：`internal/vulncheck`（SSA 调用图、见证栈、位置修补）、`internal/govulncheck`（JSON 协议结构）、`internal/scan`（文本渲染）、`internal/sarif`（SARIF 渲染）、`internal/traces`（紧凑 trace）。
  2. 对照 `golang.org/x/tools@v0.53.0/go/ssa` 的位置语义核实列含义。
  3. 用本仓库源码构建 `govulncheck`，搭建 4 个受控复现应用 + 1 个 replace 对照应用、本地 OSV 数据库和 file-based module proxy，实际运行 `text`、`text -show traces`、`json`、`sarif`、`-scan package` 五种输出并逐帧核对坐标。
  4. 运行既有测试（`TestInits` 正是覆盖该机制的黄金测试）与相关包测试，全部通过。
  5. 核对上游起因 issue [golang/go#51575](https://github.com/golang/go/issues/51575)（“x/vuln/cmd/govulncheck: include the source code location of `init`”）及其讨论。

---

## 0. 结论摘要（TL;DR）

1. **init 链上的坐标有三种不同证据等级，但在所有输出里长得完全一样。** 它们分别是：
   - **Grade A — 真实源码 token 位**：漏洞符号定义名位置、显式 `init#d` 内真实调用的 `CallExpr.Lparen`、包级变量初始化器里的真实调用位。由 SSA/AST 直接产生。
   - **Grade B — import 说明重建位（语义精确的“引入源头”锚点）**：合成初始化器对被导入包 `init` 的调用在 SSA 中没有位置，`updateInitCallPosition` 用“导入该包的那条 `import` 说明的首 token”（blank import 时是 `_` 标识符）重建坐标（`internal/vulncheck/witness.go:340`）。它不是调用指令位置，但**精确标识了让初始化依赖进入程序的那条源码构造**。
   - **Grade C — `package` 子句代表位（纯替代位置）**：合成 `P.init` → 同包显式 `P.init#d` 的边、以及合成 init 自身缺失的函数位，被填成 `P` 包 `Syntax[0]`（`packages` 返回的第一个解析文件，实践中按文件名字典序）的 `package` 关键字位置。代码注释明确写道 “Pick the first file since it is as good as any”（`internal/vulncheck/witness.go:370`）。该坐标可能落在一个与 init/import 完全无关的文件里。
   - 另有 **Grade D — SARIF 主位置恒为 `go.mod:1`**（`internal/sarif/handler.go:183`），以及极端情况下的 **Grade E — 零值 / SARIF `1:1` 兜底**。

2. **默认文本输出行首的 `file:line` 对 init 场景恰好是 Grade B 的“用户模块内 import 锚”**。例如直接 blank import 场景的默认紧凑输出是：

   ```text
         #1: imports.go:5:8: appdirect.init calls thing.init, which eventually calls thing.Dangerous
   ```

   `imports.go:5:8` 指向 `import _ "example.com/vulnlib/thing"` 中的 `_`（第 5 行第 8 列）。对“漏洞仅因初始化副作用而可达”的情形，这就是用户真正可以动手的源头位置——删除该 blank import、或升级 `example.com/vulnlib` 到修复版本——因此**足以支撑修复定位决策**；但它不是漏洞调用点，行内列指向的是导入别名而非漏洞符号。

3. **`-show traces`、JSON、SARIF 给出完整链，但不标注坐标等级**。实测直接 init 场景的 JSON 调用级 finding（sink 在前）为：

   | 帧（JSON 顺序） | 函数 | 坐标 | 等级 | 坐标实际指向 |
   |---|---|---|---|---|
   | Trace[0] | `thing.Dangerous`（sink） | `thing/vuln.go:4:6` | A | `func Dangerous` 的**函数名**标识符（`types.Func.Pos()`） |
   | Trace[1] | `thing.init#1`（用户显式 `func init`） | `thing/init.go:5:11` | A | init 体内 `Dangerous()` 调用的**左括号**（SSA `Call.Pos()` = `CallExpr.Lparen`） |
   | Trace[2] | `thing.init`（SSA 合成包初始化器） | `thing/aaa_package.go:5:1` | **C** | `Syntax[0]` 文件 `aaa_package.go` 的 **`package thing` 关键字**；该文件没有任何 init/import |
   | Trace[3] | `appdirect.init`（用户主包合成初始化器，入口） | `imports.go:5:8` | **B** | 用户代码中 blank import 说明的 `_` token |

   一个消费者若把四帧同等对待，就会误以为 `thing.init` 真的定义在 `aaa_package.go:5`。

4. **SARIF 把最粗的锚放在 Result 主位置，把精细链放在 `stacks`/`codeFlows`**：每个 source 扫描 Result 的 `locations[0]` 永远是 `go.mod:1`（`uriBaseId="%SRCROOT%"`）；Grade A/B/C 坐标只出现在 `stacks[].frames[]` 与 `codeFlows[].threadFlows[]` 的 `physicalLocation` 中；依赖模块坐标被拼成 `example.com/vulnlib@v1.0.0/thing/aaa_package.go` + `%GOMODCACHE%`，且 Run **没有声明** `uriBaseIds`/`originalUriBaseIds`（`internal/sarif/sarif.go:30` 注释说明由客户端负责解析）。

5. **推荐的兼容改进是“只加标注、不改事实”**：在 JSON `Frame` 上增加可选的 `position_provenance`（`kind` / `precision` / `derived_from`），内部给 `CallSite`/`FuncNode` 携带同类标记并在 `updateInitPositions` 打标；文本 verbose 与 SARIF property bag / `relatedLocations` 同步显式化。现有坐标值、trace 拓扑、OSV 匹配与 finding 计数全部不变，旧客户端忽略未知字段即可。后续可再把 Grade C 的“同包 init 边”坐标升级为 callee 显式 init 的真实声明位（`next.Function.Pos` 已可用），这是坐标质量修复，但会改变黄金输出，需要测试更新与发布说明。

---

## 1. 调查范围与关键代码路径

| 环节 | 文件 | 职责 |
|---|---|---|
| 包/模块加载 | `internal/vulncheck/packages.go:199` | `packages.Load`，symbol 级需要 `NeedSyntax|NeedTypes|NeedTypesInfo`（`packages.go:229`） |
| 漏洞匹配三级粒度 | `internal/vulncheck/vulncheck.go:265`（`ForPackage`）、`vulncheck.go:298`（`ForSymbol`） | 模块版本区间 + OSV 包路径 + 符号名 |
| 包级依赖遍历 | `internal/vulncheck/source.go:114`（`importedVulnPackages`） | 从 top 包沿 `pkg.Imports` 递归，blank import 与命名 import 无差别 |
| SSA/调用图构建 | `internal/vulncheck/utils.go:30`（`buildSSA`）、`utils.go:63`（VTA callgraph） | |
| 入口点 | `internal/vulncheck/entries.go:19` | main 包入口 = `main` + 所有 `init`/`init#x`；普通包入口 = 导出函数 + 合成 `init` |
| 调用图 → 报告模型 | `internal/vulncheck/source.go:225`（`vulnCallGraph`） | 每个边生成 `CallSite{Pos: instrPosition(call)}`（`source.go:259`）；每个函数生成 `FuncNode{Pos: funcPosition(f)}`（`source.go:295`） |
| 代表栈选择 | `internal/vulncheck/witness.go:73`（`sourceCallstack`） | 从 sink BFS 到入口，最短、动态站点最少、每函数只访问一次 |
| **init 位置修补** | `internal/vulncheck/witness.go:299`（`updateInitPositions`） | 本报告核心 |
| Finding 发射 | `internal/vulncheck/emit.go:61`（`emitCallFindings`）、`emit.go:87`（`traceFromEntries`）、`emit.go:101`（`posFromStackEntry`） | 栈 → JSON `Frame` |
| JSON 协议 | `internal/govulncheck/govulncheck.go:169`（`Frame`）、`govulncheck.go:201`（`Position`） | 无任何位置精度字段 |
| 文本渲染 | `internal/scan/text.go:343`（`traces`）、`internal/scan/template.go:202`（`compactTrace`）、`internal/traces/traces.go:16`（`Compact`） | |
| SARIF 渲染 | `internal/sarif/handler.go:176`（`results`）、`handler.go:291`（`stack`）、`handler.go:361`（`threadFlows`）、`handler.go:401`（`fileURIInfo`） | |

---

## 2. 三层依据：包级依赖、实际初始化调用、最终展示位置

### 2.1 第一层：包级依赖只回答“依赖了什么”，本身没有源码行

govulncheck 的扫描按三个精度递进发射 Finding（`internal/vulncheck/source.go:82-110`）：

1. **模块级**：`FetchVulnerabilities` 按 `graph.Modules()` 拉取每个模块版本的 OSV，`emitModuleFindings` 为每条适用 OSV 发一个单帧 Finding，帧里只有 `module`/`version`（`emit.go:30-43`、`emit.go:186`）。
2. **包级**：`importedVulnPackages` 从用户 top 包沿 `pkg.Imports` 遍历整个导入图，凡 OSV `ecosystem_specific.imports[].path` 命中的包发一个单帧 Finding，帧里有 `package` 但**没有 `function`、没有 `position`**（`emit.go:46-57`、`emit.go:172`）。Go 语言中 `import _ "x"` 与 `import "x"` 在 `packages.Package.Imports` 中完全同构——blank import 的语义就是“仅为初始化副作用而依赖”，这正是 init 触发漏洞的依赖依据。
3. **符号级**：SSA 调用图证明漏洞符号从入口（含合成 init）可达后，`emitCallFindings` 发多帧 trace（`emit.go:61-82`）。

在输出端，文本处理器按 OSV 分组并把同 OSV 的模块/包/符号 Finding 折叠展示（`internal/scan/text.go:192-250`）；SARIF 用 `moreSpecific` 为每个 OSV 只保留最精确一级的 Finding（`internal/sarif/handler.go:61-108`）。因此：

- **“包级依赖”的证据是模块路径 + 版本 + 导入图边 + OSV 包路径匹配**；它是漏洞事实成立的依据，但在 JSON 里对应无位置帧，在 SARIF 里被统一挂到 `go.mod:1`。
- 用户在默认文本的 “Module / Found in / Fixed in” 区块看到的就是这一层（`internal/scan/text.go:272-311`），它足以决定“升级哪个模块”，但不能指出“哪条导入/哪个 init 触发了调用”。

一个实测旁证：复现中 `app-direct-init` 同时 require 了含 `thing` 与 `varinit` 两个包的 `example.com/vulnlib@v1.0.0`，本地库为两个包各放一条 OSV。即使应用只 blank-import 了 `thing`，JSON 流里仍会出现 `VULN-INIT-VAR-2` 的**模块级** Finding（单帧、无包无位置，被文本归为 “modules you require … doesn’t appear to call”），而 `VULN-INIT-DIRECT-1` 依次出现模块级、包级、符号级三条 Finding。这说明三层位置信息是独立发射、逐层加精的。

### 2.2 第二层：SSA 里的初始化调用，哪些有坐标、哪些天然没有

govulncheck 的调用图建立在 `golang.org/x/tools/go/ssa` 之上。理解 init 坐标的关键是 SSA 为每个 Go 包合成的**包初始化器** `init`：

- 合成初始化器在 `CreatePackage` 时创建，**没有设置 `pos`**（`x/tools@v0.53.0/go/ssa/create.go:205-217`），即 `token.NoPos`。govulncheck 的 `funcPosition` 对它调用 `Fset.Position(NoPos)` 得到零值 `token.Position`，`IsValid()` 为 false（`internal/vulncheck/utils.go:188`）。
- 合成 init 的函数体 `buildPackageInit`（`x/tools@v0.53.0/go/ssa/builder.go:3197`）按顺序做三件事，坐标来源各不相同：

  1. **调用每个被导入包的合成 init**（`builder.go:3213-3224`）：
     ```go
     var v Call
     v.Call.Value = prereq.init
     v.Call.pos = fn.pos   // fn 是合成 init，pos == NoPos
     fn.emit(&v)
     ```
     这条“`P.init → Q.init`”的边在 SSA 指令层面**没有源码位置**。它对应的源码事实是 P 中的一条 `import Q` 说明。
  2. **初始化包级变量**（`builder.go:3232-3262`）：RHS 表达式走常规 AST 表达式构建，因此 `var Config = Risky()` 中的 `Risky()` 调用保留真实位置（实测列正是 `CallExpr.Lparen`）。
  3. **按源文件顺序调用用户显式声明的 `init#1`、`init#2`…**（`builder.go:3269-3283`）：
     ```go
     v.Call.Value = declaredInit
     p.init.emit(&v)   // 未设置 v.Call.pos → NoPos
     ```
     这条“`P.init（合成）→ P.init#d（用户显式）`”的边同样**没有调用位置**；但被调的 `init#d` 是真实 AST 函数，其 `Function.Pos()` 来自 `types.Func.Pos()`，即**函数名标识符**的位置（`create.go:127`，`fn.pos = obj.Pos()`）。

- 位置列的语义（已对照 x/tools 源码与实测列号确认）：
  - `ssa.Function.Pos()` = 函数名 ident 的位置（例如 `func Dangerous()` 中 `Dangerous` 在 `vuln.go:4:6`）。
  - `ssa.CallInstruction.Pos()` 对源自 AST 的调用返回 `ast.CallExpr.Lparen`（`x/tools@v0.53.0/go/ssa/ssa.go:1467` 注释 “position of CallExpr.Lparen, iff explicit in source”）。所以 `Dangerous()` 报在左括号列（`init.go:5:11`、`call.go:8:17`），行号就是调用所在行。
  - `go/token` 的列按字节计、Tab 算 1 列，因此带缩进的文件列号可由源码直接复核。

调用图切片时，`vulnCallGraph` 把每条边的 `edge.Site`（SSA Call 指令）位置写入 `CallSite.Pos`（`internal/vulncheck/source.go:258-265`），把函数位置写入 `FuncNode.Pos`（`source.go:291-303`）。随后 `sourceCallstack` 做 BFS 选出**一条**代表性栈（最短、动态站点最少、确定性排序；每个函数在一次搜索中只取最小调用点、只访问一次，`witness.go:120-146`）。

**因此，init 链的特殊性在于：链上最关键的两类“init 间调用边”在编译器/SSA 层面根本没有源码坐标**——govulncheck 必须在展示层重建它们。这正是 `updateInitPositions` 存在的原因，也是本报告要厘清的“依据”。

### 2.3 第三层：`updateInitPositions` 如何重建 init 坐标（issue #51575 的落地）

`sourceCallstacks` 在选出每漏洞的代表栈后调用 `updateInitPositions`（`witness.go:66`、`witness.go:301-310`）。它只改写栈条目的 `Function.Pos` / `Call.Pos` 指针，**不触碰调用图、OSV 匹配和栈结构**。补丁规则如下：

| 规则 | 触发条件 | 填入的坐标 | 代码 | 证据等级 |
|---|---|---|---|---|
| R1 | 栈帧函数是 init（`init` 或 `init#x`）且其 `Function.Pos` 无效 | 该包 `Syntax[0].Package`（第一个解析文件的 **`package` 关键字**） | `witness.go:377-386`、`366-373` | C（代表位） |
| R2 | 当前帧是合成 `P.init`，下一帧是**同包** `P.init#d`，且当前帧 `Call.Pos` 无效 | 同样取 `P` 的 `Syntax[0]` package 子句 | `witness.go:328-331` | C（代表位） |
| R3 | 当前帧 `P.init` → 下一帧是**异包** `Q.init`，且 call pos 无效 | 在 `P.Syntax` 所有文件的 `Imports` 中找路径等于 `Q.PkgPath` 的 `ast.ImportSpec`，取 `importSpec.Pos()`（spec 首 token：有别名时是别名/`_`，否则是路径字符串首引号） | `witness.go:332-335`、`340-364` | B（import 重建锚，语义精确） |
| R4 | R3 找不到 import spec（“wild call graph imprecision”） | 零值 `token.Position{}`（Line=0） | `witness.go:357-360` | E（无效） |

`isInit` 的判定同时覆盖 SSA 合成 init（名字恰为 `init`，`Synthetic=="package initializer"`）与用户显式 init / init 内匿名函数（SSA 命名 `init#1`、`init#2`…）（`witness.go:388-393`；命名规则见 `x/tools/go/ssa/func.go:513` 附近注释）。

这套启发式正是上游 issue #51575 讨论中形成的方案：报告者最初看到的全是 `init(...) (-)` 缺位置；维护者指出合成 init “built during compilation and don't on their own have source positions”，并讨论了“用 import 语句位置作为跨包 init 边的位置”这一启发式（hyangah：“Using the import statement location of the problematic package seems like a reasonable choice”），以及同包 `init#1` 应如何定位的开放问题。当前代码用 R2 的 package 子句回答了同包边问题，但选择了“任意首文件”的代表位而非 `init#d` 的真实声明位（见 §5.4 的改进点）。

### 2.4 第四层：各输出通道取哪个位置、如何呈现

栈是**入口在前、sink 在后**（`callChain.CallStack` 前插自身再递归 child，`witness.go:204-209`）。`traceFromEntries` 反向遍历生成 JSON trace（sink 在前、入口在末），并按帧角色取位（`emit.go:87-125`）：

- **sink 帧**（trace[0]）：取 `e.Function.Pos`——漏洞符号的**定义名位置**（Grade A）。
- **其余每一帧**：取 `e.Call.Pos`——该帧函数指向下一帧的**调用边位置**。对普通边这是真实调用左括号（Grade A）；对 init 边这是 R2/R3 重建的坐标（Grade C/B）。
- 文件名经 `pathRelativeToMod` 转成**相对于所属模块目录**的 `/` 分隔路径（处理 `replace` 与 `vendor`，`emit.go:134-170`），所以 JSON 里看到的是 `thing/init.go`、`imports.go` 这类可移植路径，绝对路径不泄漏。

各通道的差异：

- **JSON（`-format json` / `-json`）**：逐 Message 流式输出 Finding；`Frame.Position` 含 `filename/offset/line/column`（`govulncheck.go:201-206`），但结构里**没有任何字段说明该位置是真实调用位还是重建位**。`Position` 指针非 nil 即输出（`Frame.Position` 带 `omitempty`，零值字段仍会序列化）。
- **默认文本**：`newFindingSummary` 预先算 `Compact`（`template.go:118-123`）。`traces.Compact` 从 sink 侧找第一个与顶层模块同模块的帧作为“用户模块出口” `iTop`，最多保留 `[sink, iTop-2?, iTop-1, iTop]` 四帧（`internal/traces/traces.go:16-46`）。`compactTrace` 只把**顶帧（用户模块入口帧）的位置**作为整行前缀（`template.go:211-215`），句子只渲染 `compact[0]`（sink）、`compact[iTop-1]`、`compact[iTop]` 的符号；`compact[iTop-2]` 被保留在切片里但**不打印符号与位置**，仅以 “eventually” 承认中间还有跳数（`template.go:217-233`）。非 verbose 文本因此每行只有一个 `file:line`。
- **`-show traces` 文本**：按 trace 从入口到 sink 逐帧打印 `符号 @ 模块/路径:行:列`（`text.go:395-404`、`text.go:409-413`），其中 `symbolPath` 用 `t.Module + "/" + posToString(...)`——**文本路径不含 `@version`**（版本只在 “Found in” 区块出现）；`posToString` 还会用 `AbsRelShorter` 尝试相对化（`template.go:171-181`、`internal/scan/filepath.go:15`）。
- **`-scan package` / `-scan module` 文本**：Finding trace 只有包/模块帧、`Compact` 为空，`traces()` 不输出任何 “Example traces”，即**没有任何文件行号**（实测输出只有 Module/Found in/Fixed in）。
- **SARIF**：
  - Result 主位置对 source 模式恒为 `{uri:"go.mod", uriBaseId:"%SRCROOT%", region:{startLine:1}}`（`handler.go:179-192`），消息是固定文案 “Findings for vulnerability …”。
  - `stacks[].frames[]`（完整 trace，帧序为入口→sink）与 `codeFlows[].threadFlows[].locations[]`（Compact 后的帧）逐帧写 `PhysicalLocation`，region 为 `startLine/startColumn`（`handler.go:303-320`、`377-393`）。
  - URI 由 `fileURIInfo` 决定（`handler.go:401-409`）：帧模块 == trace 顶帧模块（用户主模块）→ 模块相对路径 + `%SRCROOT%`；stdlib → 路径 + `%GOROOT%`；依赖模块 → `"<module>@<version>/<filename>"` + `%GOMODCACHE%`。
  - 若帧没有 Position，SARIF 用 `{Line:1,Column:1}` 兜底（`handler.go:298-301`、`372-375`）；但若 Position 非 nil 且 `Line==0`（R4 零值），则会原样写出 `startLine:0`（SARIF 规范要求 ≥1）——这是一个仅在重建失败时出现的边角不一致。
  - `sarif.Log/Run` 结构**没有 `uriBaseIds`/`originalUriBaseIds`/`artifacts` 字段**，实测输出中 `run.uriBaseIds` 为 `<none>`；`sarif.go:30-35` 的包注释明确：`%SRCROOT%` 等偏移 “are not explicitly defined in the sarif output. It is the clients responsibility to set them to resolve paths at their local machines.”

---

## 3. 受控复现与实测证据

### 3.1 夹具设计

在工作区 `.task-scratch/repro/` 下构建了自包含复现（临时目录，不属于提交内容；报告所有结论均已内联摘录）：

- 本地 OSV 库 `.task-scratch/repro/db/VULN-INIT-{DIRECT-1,VAR-2,CHAIN-3}.json`（flat OSV 目录，文件名 `<ID>.json`，被 `client.newHybridSource` 识别）。
- 三个被依赖模块，经自建 file proxy（`.task-scratch/proxy/`，标准 `<module>/@v/v1.0.0.{info,mod,zip}` 布局）以**发布版本**消费，避免 replace 干扰：
  - `example.com/vulnlib@v1.0.0`：包 `thing`（多文件：`aaa_package.go` 仅含注释+`package thing` 且文件名字典序第一；`init.go` 有显式 `func init(){ Dangerous() }`；`vuln.go` 定义 `Dangerous`）与包 `varinit`（`var Config = Risky()`）。
  - `example.com/vulnchain@v1.0.0`：包 `chainpkg`，`var chained = ChainHit()`。
  - `example.com/redirector@v1.0.0`：包 `redirect`，仅一行 blank import `_ "example.com/vulnchain/chainpkg"`。
- 四个应用（均为 `package main` + 空 `main`）：
  | 应用 | 导入结构 | 触发路径 | 对应问题 |
  |---|---|---|---|
  | `app-direct-init` | blank import `vulnlib/thing`（`imports.go:5`） | app 合成 init → thing 合成 init → `thing.init#1` → `Dangerous` | 直接 blank import + 显式 init；同时制造 Grade C 首文件 package 锚 |
  | `app-transitive` | blank import `redirector/redirect`（`imports.go:5`） | app init → redirect init → chainpkg init（var 初始化器）→ `ChainHit` | 两跳传递 blank-import 链；依赖包内 import 锚 + 真实 var 调用位 |
  | `app-varinit` | blank import `vulnlib/varinit`（`imports.go:5`） | app init → varinit 合成 init（var 初始化器）→ `Risky` | 包级变量初始化触发 |
  | `app-normal-call` | 命名 import `vulnlib/thing`，`main → callVulnerable → thing.Dangerous` | 普通直接调用链（最短栈胜出） | 对照：Grade A 真实调用位；init 路径被代表栈选择省略 |
  | `app-replace`（对照） | `replace vulnlib => ../lib-vulnlib` + blank import | 同 direct | 验证 replace 对漏洞库查询身份的影响（§3.7） |

运行方式（Go 1.26.11 直接作为 PATH 上的 `go`，`GOPROXY=file://…/proxy,https://proxy.golang.org GOSUMDB=off`，用本仓库 `go build -o .task-scratch/govulncheck ./cmd/govulncheck` 构建的二进制）：

```bash
govulncheck -db file://<…>/.task-scratch/repro/db -C <app> ./...
govulncheck -db … -show traces -C <app> ./...
govulncheck -db … -format json   -C <app> ./...
govulncheck -db … -format sarif  -C <app> ./...
govulncheck -db … -scan package  -C <app> ./...
```

五个应用 × 五种输出全部成功采集；`go test ./internal/vulncheck ./internal/sarif ./internal/traces ./internal/scan -count=1` 全部 `ok`，其中 `TestInits` 单独运行通过（其黄金期望与本报告的坐标语义一致）。

### 3.2 场景 D：直接 blank import + 显式 init（核心证据）

默认文本（rc=3 为 govulncheck “发现漏洞”的退出码，属正常）：

```text
=== Symbol Results ===

Vulnerability #1: VULN-INIT-DIRECT-1
    Demo vuln reached from thing package init (init-triggered)
  More info: https://pkg.go.dev/vuln/VULN-INIT-DIRECT-1
  Module: example.com/vulnlib
    Found in: example.com/vulnlib@v1.0.0
    Fixed in: example.com/vulnlib@v1.1.0
    Example traces found:
      #1: imports.go:5:8: appdirect.init calls thing.init, which eventually calls thing.Dangerous

Your code is affected by 1 vulnerability from 1 module.
This scan also found 0 vulnerabilities in packages you import and 1
vulnerability in modules you require, but your code doesn't appear to call these
vulnerabilities.
Use '-show verbose' for more details.
```

`-show traces` 全文链（注意四行坐标的证据等级不同，但排版完全一致）：

```text
      #1: for function example.com/vulnlib/thing.Dangerous
        init @ example.com/appdirect/imports.go:5:8
        init @ example.com/vulnlib/thing/aaa_package.go:5:1
        init#1 @ example.com/vulnlib/thing/init.go:5:11
        Dangerous @ example.com/vulnlib/thing/vuln.go:4:6
```

JSON 调用级 Finding 原文（`-format json` 流中第 4 条 Finding；前三条为同 OSV 的模块/包级 Finding 与另一条 OSV 的模块级 Finding）：

```json
{
  "osv": "VULN-INIT-DIRECT-1",
  "fixed_version": "v1.1.0",
  "trace": [
    {
      "module": "example.com/vulnlib", "version": "v1.0.0",
      "package": "example.com/vulnlib/thing", "function": "Dangerous",
      "position": { "filename": "thing/vuln.go", "offset": 89, "line": 4, "column": 6 }
    },
    {
      "module": "example.com/vulnlib", "version": "v1.0.0",
      "package": "example.com/vulnlib/thing", "function": "init#1",
      "position": { "filename": "thing/init.go", "offset": 112, "line": 5, "column": 11 }
    },
    {
      "module": "example.com/vulnlib", "version": "v1.0.0",
      "package": "example.com/vulnlib/thing", "function": "init",
      "position": { "filename": "thing/aaa_package.go", "offset": 286, "line": 5, "column": 1 }
    },
    {
      "module": "example.com/appdirect",
      "package": "example.com/appdirect", "function": "init",
      "position": { "filename": "imports.go", "offset": 153, "line": 5, "column": 8 }
    }
  ]
}
```

逐坐标复核（与夹具源码行一一对应）：

- `thing/vuln.go:4:6`：第 4 行 `func Dangerous() {`，`Dangerous` 名字首字符在第 6 列（`func ` 占 5 列）→ Grade A 定义位。
- `thing/init.go:5:11`：第 5 行 `\tDangerous()`，Tab 占 1 列、`Dangerous` 占第 2–10 列、`(` 在第 11 列 → Grade A 调用左括号位。
- `thing/aaa_package.go:5:1`：该文件前 4 行是注释，第 5 行 `package thing`，`package` 关键字在第 1 列 → R2/R1 的 package 子句替代位（Grade C）。`thing` 包目录下文件按名排序为 `aaa_package.go`、`init.go`、`vuln.go`，故 `Syntax[0]` 正是它。
- `imports.go:5:8`：第 5 行 `import _ "example.com/vulnlib/thing"`，`import` 占 1–6 列、空格第 7、`_` 在第 8 列 → R3 import spec 首 token（Grade B）。

SARIF（`-format sarif`）中该 OSV 仅保留调用级 Result（`level:"error"`），其主位置与栈帧为：

```json
"locations": [ { "physicalLocation": {
  "artifactLocation": { "uri": "go.mod", "uriBaseId": "%SRCROOT%" },
  "region": { "startLine": 1 } },
  "message": { "text": "Findings for vulnerability VULN-INIT-DIRECT-1" } } ]
```

```text
STACK frame: example.com/appdirect@        uri=imports.go                                              base=%SRCROOT%    5:8
STACK frame: example.com/vulnlib@v1.0.0   uri=example.com/vulnlib@v1.0.0/thing/aaa_package.go       base=%GOMODCACHE% 5:1
STACK frame: example.com/vulnlib@v1.0.0   uri=example.com/vulnlib@v1.0.0/thing/init.go              base=%GOMODCACHE% 5:11
STACK frame: example.com/vulnlib@v1.0.0   uri=example.com/vulnlib@v1.0.0/thing/vuln.go               base=%GOMODCACHE% 4:6
```

`codeFlows[].threadFlows[]` 的四个位置与栈帧相同（此链 Compact 后仍为 4 帧）；整个 Run 中没有 `uriBaseIds`/`originalUriBaseIds` 声明。同一次 SARIF 里 `VULN-INIT-VAR-2`（应用未导入 `varinit`，仅模块版本命中）是 `level:"note"` 的 Result，只有 `go.mod:1` 主位置、无 stacks/codeFlows。

### 3.3 场景 T：两跳传递 blank-import 链

默认紧凑文本：

```text
      #1: imports.go:5:8: appchain.init calls redirect.init, which eventually calls chainpkg.ChainHit
```

`-show traces`（JSON 帧坐标一致）：

```text
        init      @ example.com/appchain/imports.go:5:8                          # R3：app 导入 redirect 的 import 锚（Grade B，用户模块）
        init      @ example.com/redirector/redirect/redirect.go:5:8            # R3：redirect 导入 chainpkg 的 import 锚（Grade B，依赖模块内）
        init      @ example.com/vulnchain/chainpkg/chainpkg.go:5:23          # Grade A：var chained = ChainHit() 的调用左括号
        ChainHit  @ example.com/vulnchain/chainpkg/chainpkg.go:8:6            # Grade A：sink 定义名
```

SARIF 依赖帧 URI 完整呈现模块缓存逻辑路径：

```text
uri=example.com/redirector@v1.0.0/redirect/redirect.go  base=%GOMODCACHE% 5:8
uri=example.com/vulnchain@v1.0.0/chainpkg/chainpkg.go   base=%GOMODCACHE% 5:23
uri=example.com/vulnchain@v1.0.0/chainpkg/chainpkg.go   base=%GOMODCACHE% 8:6
```

这个场景把 Grade B 的两面性展示得最清楚：**顶层** `appchain/imports.go:5:8` 在用户自己的仓库里、可编辑、是真正的引入源头；**中间层** `redirect/redirect.go:5:8` 同样是精确的 import 重建锚，但位于 module cache（`example.com/redirector@v1.0.0`），用户无法直接改，只能升级 `redirector` 或换依赖。

### 3.4 场景 V：包级变量初始化器

```text
默认文本:
      #1: imports.go:5:8: appvar.init calls varinit.init, which calls varinit.Risky

-show traces:
        init    @ example.com/appvar/imports.go:5:8                # Grade B（用户 import 锚）
        init    @ example.com/vulnlib/varinit/varinit.go:6:19     # Grade A：var Config = Risky() 的 Lparen
        Risky   @ example.com/vulnlib/varinit/varinit.go:9:6       # Grade A：sink 定义名
```

该链只有 3 帧，Compact 句子没有 “eventually”，且中间帧 `varinit.init` 携带的是**真实** var 初始化调用位（`varinit.go:6:19`，`Risky(` 的左括号）——说明“init 链 = 替代位置”并不成立：凡是调用发生在显式 init 体内或包级变量初始化器里，最深的调用边都有 Grade A 坐标；只有“合成 init 之间的调用边”和“合成→显式 init 边”需要重建。

### 3.5 场景 N：普通直接调用对照（代表栈选择的边界）

`app-normal-call` 中 `main` 直接调用 `callVulnerable`，后者直接调用 `thing.Dangerous`；同时 `call.go` 的命名 import 也会触发 `thing` 的 init 链。BFS 选择最短栈，输出为：

```text
默认文本:
      #1: call.go:8:17: appnormal.callVulnerable calls thing.Dangerous

-show traces:
        main            @ example.com/appnormal/main.go:4:16      # Grade A：main 内 callVulnerable() 的 Lparen
        callVulnerable  @ example.com/appnormal/call.go:8:17      # Grade A：thing.Dangerous() 的 Lparen
        Dangerous       @ example.com/vulnlib/thing/vuln.go:4:6   # Grade A：定义名
```

此时**init 路径（4 帧）因更长而不被选为代表栈，报告里完全不出现 init 坐标**。这不是位置 bug，而是 `sourceCallstack` “最短唯一栈 + 每函数访问一次”的见证策略（`witness.go:37-46` 注释明示 “not all call stacks are analyzed”）。对本任务的含义是：init 溯源信息只在代表栈经过 init 时才可见；当同一漏洞符号同时存在更短的普通调用路径时，用户看到的是普通调用位——这通常正是最可操作的修复位置，但“该依赖也通过 init 暴露风险”这一事实不会在 trace 中体现。

### 3.6 五种输出通道对同一条 init 漏洞的位置供给对照

| 通道 | 是否出现文件行号 | 出现的坐标 | 坐标等级 | 消费者看到的“主位置” |
|---|---|---|---|---|
| 文本默认（symbol 级） | 是，每行 1 个前缀 | 仅用户模块顶帧位置（init 场景 = R3 import 锚） | B（init 场景）/ A（普通调用） | 行首 `file:line` 自动链接 |
| 文本 `-show traces` | 是，每帧一个 | 完整 trace 全部帧 | A/B/C 混合且无标记 | 逐帧 `@ module/path:line:col` |
| 文本 `-scan package` | 否 | 无 | — | 仅模块/包名与版本 |
| 文本 `-scan module` | 否 | 无 | — | 仅模块名与版本 |
| JSON `-format json` | 是，每帧 `position` | 完整 trace 全部帧 + offset/column | A/B/C 混合且无字段区分 | 程序化消费，`Trace[0]` 为 sink |
| SARIF `results[].locations` | 是（固定） | `go.mod:1` | D | SARIF 查看器/Code Scanning 的告警主位置 |
| SARIF `stacks[].frames` | 是 | 完整栈帧 PhysicalLocation | A/B/C 混合 | 栈视图中的可点击帧 |
| SARIF `codeFlows[].threadFlows` | 是 | Compact 后帧（≤4） | A/B/C 混合 | 代码流视图 |

### 3.7 两个附带观察

1. **文本渲染器对缺 `database_specific` 的 OSV 会 nil  panic**：复现最初的手工 OSV 没有 `database_specific` 字段，文本/`-show traces` 在打印 “More info:” 后于 `internal/scan/text.go:270` 解引用 `findings[0].OSV.DatabaseSpecific.URL` 触发空指针（JSON/SARIF 不受影响，均正常退出）。官方 vuln.go.dev 条目与仓库测试库 `cmd/govulncheck/testdata/common/vulndb-v1/ID/GO-2021-0059.json` 都带 `"database_specific":{"url":"https://pkg.go.dev/vuln/…"}`，所以真实扫描不会触发；但 client 支持“flat OSV 目录”隐藏特性（`internal/client/source.go:88`）和第三方库，缺少该字段时文本通道会在分析完成后的 Flush 阶段崩溃。建议顺手加 nil 防护（与本报告的精度主题无关，但属于报告位置/元数据健壮性）。
2. **本地 `replace` 会改变漏洞库查询的模块身份**：`FetchVulnerabilities` 对带 Replace 的模块使用 `mod.Replace.Path` 作为查询路径（`internal/vulncheck/fetch.go:18-26`）。把 `app-direct-init` 换成 `replace example.com/vulnlib => ../lib-vulnlib` 的 `app-replace` 后，本地库按 `example.com/vulnlib` 建索引，而查询发出的是 `../lib-vulnlib`，实测文本输出 `No vulnerabilities found.`、JSON 中 Finding 列表为空（包加载本身成功，`go list -m all` 能看到替换关系）。对“replace 到同名本地路径做开发调试”的常见场景，这会让 govulncheck 静默漏报；对 replace 到 fork 路径则是预期行为（漏洞应记在 fork 模块名下）。这提示“包级依赖依据”中的模块身份需要在报告层显式区分“要求的模块”与“实际构建的替换目标”。

---

## 4. 精度判定：文件行号何时足以支撑修复定位，何时只是替代位置

### 4.1 五级证据分类

| 等级 | 坐标来源 | 行/列指向的语法实体 | 产生位置 | 精度性质 | 修复可操作性 |
|---|---|---|---|---|---|
| **A 精确源码位** | SSA/AST 直接位置 | 函数名 ident（定义帧）；`CallExpr.Lparen`（调用帧，含显式 init 体内调用、包级 var 初始化器调用、普通调用） | `utils.go:188/195`；x/tools `create.go:127`、`ssa.go:1467` | `exact`：坐标就是程序源码中的 token | 用户模块内的 A 位可直接改代码；依赖模块内的 A 位用于理解/核验，修复杠杆是升级、replace 或联系上游 |
| **B import 重建锚** | `ast.ImportSpec.Pos()`（R3） | 导入说明首 token：blank/别名导入时是 `_`/别名 ident；普通导入是路径字符串首引号；行 = 该 spec 所在行（括号分组导入时是 spec 自己的行，不一定是 `import (` 行） | `witness.go:340-364` | `anchored`：坐标是真实源码构造，但它锚定的是**导入关系**而非合成调用指令 | 对 init-only/副作用可达是**最直接的用户侧修复点**：删除该导入、去掉 blank 导入、或升级被导入模块；多行/分组导入时按行+路径文本可唯一定位 |
| **C package 子句代表位** | `pkg.Syntax[0].Package`（R1/R2） | 第一个解析文件的 `package` 关键字 | `witness.go:366-386` | `representative`：与具体 init/调用无对应关系，文件选择取决于 packages 返回顺序（通常文件名字典序），代码自述 “as good as any” | 仅支持**包级**定位（知道是哪个包的初始化链）；不能据此找到 `func init` 或调用点；若被 UI 渲染成可点击“问题行”，会误导 |
| **D 清单锚** | SARIF 固定 `go.mod:1` | 模块清单首行 | `sarif/handler.go:183-191` | `manifest`：修复决策（改 require 版本）的正确入口，但无 init 溯源信息 | 对“升级模块修复”足够；对“哪条导入引入”不足 |
| **E 无效/兜底** | 零值 Position 或 SARIF `1:1` | 无（R4 找不到 import spec；帧 Position 为 nil 时 SARIF 编造 1:1） | `witness.go:357`；`sarif/handler.go:298` | `unknown` | 不应作为定位依据；消费者应忽略 Line≤0 或带 `unknown` 标记的坐标 |

### 4.2 对核心问题的直接判断

**问：文本与 SARIF 中的文件行号何时足以支撑修复定位？**

- **默认文本的行首坐标（init 场景 = Grade B）足以支撑“找到真正引入风险的源头”这一目标。** 理由：代表栈的顶帧永远是用户 top 包的入口函数（init 场景即用户主包合成 `init`），而该帧对外输出的位置在 init 边被 R3 重写为**用户仓库内那条导入问题包的 import 说明**。复现中 `imports.go:5:8` 与源码 `import _ "example.com/vulnlib/thing"` 精确对应，且该导入正是让 `thing` 的 init（进而调用 `Dangerous`）进入程序的唯一源码构造。用户据此可以：删除/改写该导入（若副作用非必需）、或在 `go.mod` 升级 `example.com/vulnlib`（文本同时给出 Found in/Fixed in 版本）。这正是任务要求的“报告位置帮助用户找到真正引入风险的源头”——**默认文本当前已经做到了这一点，只是没有声明该坐标是 import 锚而非调用点**。
- **`-show traces`/JSON 中依赖包内的 Grade A 坐标足以支撑“核验漏洞如何被触发”**：如 `thing/init.go:5:11`（显式 init 调用漏洞符号）、`chainpkg/chainpkg.go:5:23`（var 初始化器调用）、`vuln.go:4:6`（漏洞定义）。它们行号可靠、可在模块缓存或上游仓库中复核；但它们不在用户可编辑的模块内，直接修复手段仍是升级版本。
- **普通调用场景的默认行首是 Grade A 真实调用位**（`call.go:8:17`），完全足以支撑代码级修复。
- **SARIF 的 `result.locations`（go.mod:1，Grade D）只足以支撑清单级修复（升级依赖）**；若 SARIF 消费者只展示 Result 主位置（GitHub Code Scanning 等通常以 `locations[0]` 作为告警锚点），用户看到的是 `go.mod` 第 1 行，init 导入源头需要展开 stacks/codeFlows 才能看到。

**问：何时只是替代位置？**

- 凡是 Trace 中 `function=="init"`（SSA 合成初始化器）且其 `position` 落在 `package` 子句上的帧（Grade C，如 `thing/aaa_package.go:5:1`），都是**替代位置**：它把“合成 init → 显式 init”这条无源坐标的边，映射到包内任意首文件的 package 声明。它在 JSON/verbose/SARIF 中与 Grade A/B 同形，若没有精度标注，最容易被误读为“init 定义在这一行”。
- SARIF 主位置 `go.mod:1` 是**展示层替代锚**（所有漏洞统一挂清单首行），不是任何调用或导入位置。
- 当重建失败出现 Line=0 或 SARIF 兜底 `1:1` 时是**无效坐标**，不应参与定位。
- 此外有三个“坐标之外”的精度限制会影响定位充分性：
  1. **紧凑文本省略中间帧**：D 场景紧凑句中的 `thing.init` 帧实际携带 Grade C 坐标，而携带 Grade A 真实调用位的 `thing.init#1` 帧（`init.go:5:11`）属于被 Compact 保留但不打印的 `compact[iTop-2]`；T 场景同理省略了携带 `chainpkg.go:5:23` 的帧。默认文本用户看不到最深调用位，但行首 import 锚已足够行动。
  2. **单一代表栈可能不经 init**（§3.5 场景 N）：若存在更短普通调用，init 暴露路径不展示。
  3. **SARIF base id 未声明**：`%GOMODCACHE%` 等是逻辑基名，输出本身不提供 `originalUriBaseIds` 映射；在没有 govulncheck 专用集成的查看器里，依赖帧 URI 可能无法直接解析到本地文件。

### 4.3 给消费者/集成方的判定准则

1. 对 init 链，优先信任并展示**用户模块（`uriBaseId=%SRCROOT%` 或 JSON 中模块 == SBOM roots 模块）顶帧**的坐标：init 场景它是 Grade B import 锚，是用户侧修复入口。
2. 依赖模块内、函数名为 `init`（合成）且坐标行内容是 `package` 子句的帧，按 Grade C 处理：只作包级上下文，不要高亮为问题行。
3. 坐标列若对应调用左括号/函数名，行号可直接用于代码导航；列的语义不必过度解读（SSA 调用位在 `(`，函数位在名字）。
4. SARIF 以 `stacks`/`codeFlows` 还原完整证据链；Result 主位置 `go.mod:1` 仅用于聚合与修复版本决策。
5. 忽略 `line<=0` 的 Position；对 SARIF 缺失位置兜底的 `1:1` 保持怀疑。

---

## 5. 兼容改进提案（不改变漏洞事实）

设计原则：**OSV 匹配、Finding 的有无与计数、trace 拓扑、现有坐标数值全部不变**；新增信息一律可选、 additive（JSON 新字段 `omitempty`、SARIF 自定义 property），旧消费者忽略未知字段；文本/SARIF 的默认坐标与排版保持兼容，精度标注以附加标记或新通道提供。

### 5.1 P1（核心）：JSON 协议增加位置出处描述 `position_provenance`

在 `internal/govulncheck/govulncheck.go` 的 `Frame` 上增加可选字段（协议仍是流式 JSON；按项目 ProtocolVersion 策略可保持 `v1.0.0` 的 additive 变更或在发布时升 `v1.1.0`）：

```go
// Frame 中新增：
// PositionProvenance describes how Position was derived and how precise it is.
// Absent for older producers / when no position is available.
PositionProvenance *PositionProvenance `json:"position_provenance,omitempty"`

// PositionProvenance makes the evidence class of a frame coordinate explicit.
type PositionProvenance struct {
    // Kind is the syntactic/IR origin of the coordinate.
    //   "call-site"          : SSA call instruction position (CallExpr.Lparen)
    //   "symbol-definition"  : function/method name position (types.Func.Pos)
    //   "import-spec"        : reconstructed anchor at an import spec (init edge)
    //   "package-clause"     : representative package clause of Syntax[0]
    //   "module-manifest"    : go.mod anchor (SARIF primary location)
    //   "unknown"            : fallback / invalid
    Kind string `json:"kind"`

    // Precision is a consumer-facing confidence class.
    //   "exact"         : coordinate is a real source token of the shown construct
    //   "anchored"      : coordinate is a real source construct that induces the edge
    //   "representative": coordinate is an arbitrary representative for the package
    Precision string `json:"precision"`

    // DerivedFrom identifies the relation that produced a reconstructed position.
    //   "call-edge" | "sink-definition" |
    //   "init-import-edge" | "init-same-package-edge" | "init-function-fallback"
    DerivedFrom string `json:"derived_from,omitempty"`
}
```

内部 plumbing（最小改动）：

- 在 `CallSite` 与 `FuncNode`（`internal/vulncheck/vulncheck.go:66`、`97`）各加一个不参与比较的出处标记，例如 `PosKind string`（或复用一个小的 `PosProvenance` 结构）。
- `createNode`（`source.go:291`）对真实函数设 `symbol-definition/exact/sink-definition`（注：FuncNode 也用于中间帧函数，但中间帧对外用的是 Call.Pos；标记按“该 Pos 自身来源”设置即可）；`vulnCallGraph` 构造 `CallSite` 时设 `call-site/exact/call-edge`（`source.go:259`）。
- `updateInitCallPosition` 的 R3 分支给 `call.Pos` 打 `import-spec/anchored/init-import-edge`；R2 分支打 `package-clause/representative/init-same-package-edge`；`updateInitPosition` 的 R1 打 `package-clause/representative/init-function-fallback`。
- `posFromStackEntry`（`emit.go:101`）返回 `govulncheck.Position` 时同时把来源映射进 `Frame.PositionProvenance`（sink 帧取 `e.Function` 的标记，其余取 `e.Call` 的标记）。

收益与兼容性：

- 输出示例（D 场景 Trace[2]）变为：
  ```json
  {
    "function": "init",
    "position": { "filename": "thing/aaa_package.go", "line": 5, "column": 1, "offset": 286 },
    "position_provenance": {
      "kind": "package-clause", "precision": "representative",
      "derived_from": "init-same-package-edge"
    }
  }
  ```
- 坐标、行号、帧顺序、OSV、fixed_version 完全不变；`encoding/json` 对旧消费者天然前向兼容；`internal/govulncheck.HandleJSON` 与所有 Handler 不受影响；OpenVEX 处理器只读 `Trace[0]` 的模块/包/函数（`internal/openvex/handler.go:71`），不受影响。
- 这是把本报告 §4.1 的分级固化进协议，使 IDE 扩展、CI 注释、SARIF 转换层可以按精度决定如何展示/过滤坐标。

### 5.2 P2：文本与 SARIF 把精度显式化（不改坐标）

**文本（`internal/scan/text.go`）**：在 `-show traces` 的逐帧输出后追加轻量标记，例如：

```text
        init @ example.com/appdirect/imports.go:5:8  [import anchor]
        init @ example.com/vulnlib/thing/aaa_package.go:5:1  [package clause · representative]
        init#1 @ example.com/vulnlib/thing/init.go:5:11  [call site]
        Dangerous @ example.com/vulnlib/thing/vuln.go:4:6  [definition]
```

默认紧凑文本可在 init 场景的行首前缀后不加噪声，而在该条 trace 行尾补一个短说明（仅当顶帧为重建锚时）：

```text
      #1: imports.go:5:8: appdirect.init calls thing.init, which eventually calls thing.Dangerous
          (location is the blank import that triggers package initialization)
```

文本不是稳定协议，更新 `internal/scan` 的打印黄金测试（`print_test.go`、`template_test.go`、`testdata`）即可；标记文案建议集中为常量并加入 `TestInits` 同款夹具的 CLI 级断言（`cmd/govulncheck/main_test.go` + `testdata`）。

**SARIF（`internal/sarif/handler.go`、`sarif.go`）**，三种 additive 手段可一起做：

1. 给每个栈帧/ThreadFlowLocation 的 `Location` 增加 SARIF 允许的 `properties`：
   ```json
   "location": {
     "message": { "text": "example.com/vulnlib/thing.init" },
     "physicalLocation": { "artifactLocation": { "uri": "thing/aaa_package.go", "uriBaseId": "%GOMODCACHE%" },
                          "region": { "startLine": 5, "startColumn": 1 } },
     "properties": { "govulncheck/positionKind": "package-clause",
                     "govulncheck/precision": "representative" }
   }
   ```
   这需要在 `sarif.Location`（或 `Frame`/`ThreadFlowLocation`）结构上加 `Properties map[string]any \`json:"properties,omitempty"\``。
2. 保持 `results[].locations = [go.mod:1]` 不变（兼容 GitHub 等现有消费与 `handler_test.go`），**新增** `result.relatedLocations`，放入用户模块顶帧的 Grade B/A 锚（带同样 properties），让只读取 Result 级位置的集成也能拿到“引入源头”：
   ```json
   "relatedLocations": [ { "physicalLocation": {
       "artifactLocation": { "uri": "imports.go", "uriBaseId": "%SRCROOT%" },
       "region": { "startLine": 5, "startColumn": 8 } },
     "message": { "text": "import that triggers initialization of the vulnerable package" },
     "properties": { "govulncheck/positionKind": "import-spec", "govulncheck/precision": "anchored" } } ]
   ```
3. 在 Run 上声明 `originalUriBaseIds`（SARIF 2.1.0 标准字段；当前结构缺失），至少把 `%SRCROOT%` 映射到扫描根（可由 `cfg`/`-C`/进程 cwd 推导），`%GOMODCACHE%`/`%GOROOT%` 映射到 `go env GOMODCACHE/GOROOT` 的绝对 `file:` URI；若担心改变现有消费者的路径解析行为，可先只加 properties 与 relatedLocations，base 声明作为可选开关。

### 5.3 P3：把 Grade C 的同包 init 替代位升级为显式 init 的真实声明位（坐标质量修复，可选）

R2 当前对 `P.init（合成）→ P.init#d（显式）` 边填入 `Syntax[0]` package 子句；但 `next.Function.Pos` 已经是该显式 `init` 的真实函数名位置（实测 D 场景即 `thing/init.go:4:9`，而当前写出的是 `aaa_package.go:5:1`）。建议把 `updateInitCallPosition` 同包分支改为优先使用 callee 声明位：

```go
if curr.Function.Name == "init" && curr.Function.Package == next.Function.Package {
    // 合成 P.init 调用同包显式 P.init#d：边本身无源位置，
    // 但被调显式 init 的声明位置真实可用，指向用户编写的 func init。
    if next.Function.Pos != nil && next.Function.Pos.IsValid() {
        pos = *next.Function.Pos
        // 标记 kind=symbol-definition / derived_from=init-same-package-edge
    } else {
        pos = packageStatementPos(curr.Function.Package) // 回退 R1 的代表位
    }
}
```

效果（D 场景 verbose/JSON/SARIF 中 Trace[2] 帧坐标从 `aaa_package.go:5:1` 变为 `init.go:4:9`，即 `func init` 的 `init` 名字列）：替代位置变成“真实 init 声明位”，用户点击即可到达触发漏洞调用的初始化函数；Grade C 仅剩“合成 init 自身作为 sink”等极少数情形。

兼容性说明：这会改变坐标数值，`TestInits` 的 `want`（`internal/vulncheck/witness_test.go:199-216` 中 A 栈第二帧期望 `F:avuln.go:2:4 C:avuln.go:2:4`）以及任何 SARIF/文本黄金输出需要同步更新；由于新 `position_provenance` 会同时说明来源，消费者可区分新旧语义。若项目要求一个发布周期内坐标完全稳定，可把 P3 放在 P1 之后、以实验性 flag（如 `-show init-precise-locations`）或在次版本中开启。

### 5.4 P4：保留“init 入口”见证（中长期，结构性增强）

当前每漏洞符号只返回一条代表栈（`sourceCallstacks` 的 map 按 `*Vuln` 一键一栈，`witness.go:47-68`），场景 N 证明 init 路径可能被更短普通调用遮蔽。若产品上希望“只要漏洞可经初始化副作用到达就显式给出 init 链”，可在 BFS 候选中额外保留一条**入口函数为合成/显式 init** 的最短栈，并通过新增可选 Finding（JSON 流本就允许同一 OSV 多条 Finding；文本/SARIF 已能聚合多 trace/多 stack）或在 `PositionProvenance` 之外增加 `trace_kind`（`call`/`init`）暴露。该改动会增加报告条数，属于事实呈现范围的扩展而非事实改变，建议在 P1/P2 落地、消费方具备精度/类型判别后再评估。

### 5.5 测试与验证计划

1. **单元测试**：扩展 `TestInits`（`internal/vulncheck/witness_test.go:113`）——在 `fullStacksToString` 之外断言每个栈帧新打标的 `PosKind/Precision`：D 夹具期望顶帧 `import-spec/anchored`、同包合成 init 帧 `package-clause/representative`、`init#1` 调用边 `call-site/exact`、sink `symbol-definition/exact`；新增 R4（import spec 缺失）用例断言 `unknown`/零值。
2. **协议/渲染测试**：为 `govulncheck.Frame.PositionProvenance` 增加 JSON  golden（断言旧字段不变、新字段 omitempty）；更新 `internal/sarif/handler_test.go`（当前未断言 physicalLocation，可新增对 properties/relatedLocations/`originalUriBaseIds` 的断言）与 `internal/scan` 打印测试的 marker 黄金。
3. **端到端**：复用本报告 §3 的夹具与命令，比对改动前后：P1/P2 下坐标与文本主体不变（仅多字段/标记），SARIF 旧字段不变；P3 下仅 R2 相关帧坐标按预期移动并更新 `TestInits`。
4. **回归**：`go test ./...`（根 `all_test.go` 还会跑 `go vet -all ./...`、`go mod tidy` 检查与头注释检查）；本调查已在快照上验证 `internal/vulncheck`、`internal/sarif`、`internal/traces`、`internal/scan` 测试均通过。
5. **消费者验证**：用生成的 SARIF 在支持 SARIF 的查看器中确认 `properties` 可见、`relatedLocations` 可跳转；用 JSON 输出验证 IDE/CI 脚本在忽略未知字段后行为不变。

### 5.6 建议落地顺序

1. **第一步（低风险、高收益）**：P1 的内部标记 + JSON 可选字段 + P2 的 SARIF properties/relatedLocations 与文本 verbose 标记。坐标与事实零变化，直接解决“证据精度不可辨识”。
2. **第二步**：补文本 `text.go:270` 的 nil 防护与 replace 模块身份提示（§3.7）。
3. **第三步（需黄金更新）**：P3 同包 init 边坐标升级到显式 init 声明位。
4. **第四步（按需）**：P4 init 专属见证栈。

---

## 6. 复现实验附录（自包含命令与产物）

临时夹具位于工作区 `.task-scratch/`（调查用，可删除；本报告已摘录全部关键输出）：

```text
.task-scratch/
├── govulncheck                     # 由本快照源码构建：go build -o .task-scratch/govulncheck ./cmd/govulncheck
├── scripts/
│   ├── mkproxy.py                  # 用 lib-* 目录生成 file proxy（<module>/@v/v1.0.0.{info,mod,zip}）
│   ├── run-all.sh                  # 5 应用 × 5 格式扫描
│   ├── summarize_json.py          # 解析流式 pretty JSON 的 Finding trace
│   └── summarize_sarif.py          # 摘要 SARIF 主位置/栈帧/codeFlow
├── proxy/                          # file-based GOPROXY
├── repro/
│   ├── db/VULN-INIT-{DIRECT-1,VAR-2,CHAIN-3}.json
│   ├── lib-vulnlib/{go.mod,thing/{aaa_package.go,init.go,vuln.go},varinit/varinit.go}
│   ├── lib-vulnchain/go.mod,chainpkg/chainpkg.go
│   ├── lib-redirector/go.mod,redirect/redirect.go
│   ├── app-direct-init/ app-transitive/ app-varinit/ app-normal-call/ app-replace/
└── out/                            # 全部原始输出（*.text.out / *.traces.out / *.json.out / *.sarif.out / *.pkg.out）
```

关键复现命令（Go 工具链使用环境中预装的 `/srv/fb2/toolchains/go1.26.11/bin/go`，避免工具链切换；模块经 file proxy 解析，`GOSUMDB=off`）：

```bash
go build -o .task-scratch/govulncheck ./cmd/govulncheck
python3 -I .task-scratch/scripts/mkproxy.py
PATH=/srv/fb2/toolchains/go1.26.11/bin:$PATH \
GOPROXY=file://$PWD/.task-scratch/proxy,https://proxy.golang.org \
GOSUMDB=off GOTOOLCHAIN=local GOTELEMETRY=off \
  .task-scratch/govulncheck -db file://$PWD/.task-scratch/repro/db \
  -C .task-scratch/repro/app-direct-init -show traces ./...
```

既有测试锚点：`internal/vulncheck/witness_test.go:113` `TestInits` 的黄金期望精确记录了本报告的坐标语义（例如 A 栈 `x.init … C:x.go:5:5`（import 锚）、`avuln.init … F:avuln.go:2:4 C:avuln.go:2:4`（package 子句替代）、`avuln.init#1 … C:avuln.go:5:6`（真实调用位）、`avuln.A … F:avuln.go:8:9`（定义名位）），与本次独立复现的列语义完全一致（测试夹具缩进不同导致列号不同，等级与行对应关系相同）。

---

## 7. 参考依据

**仓库内权威代码位置**

- init 位置重建：`internal/vulncheck/witness.go:299-393`（`updateInitPositions` / `updateInitCallPosition` / `importStatementPos` / `packageStatementPos` / `updateInitPosition` / `isInit`）
- 栈选择与补丁调用：`internal/vulncheck/witness.go:47-166`
- 位置产生：`internal/vulncheck/utils.go:188-198`（`funcPosition`/`instrPosition`）、`internal/vulncheck/source.go:258-303`
- 帧位置发射：`internal/vulncheck/emit.go:87-170`
- JSON 协议：`internal/govulncheck/govulncheck.go:132-206`
- 文本紧凑/详细渲染：`internal/scan/text.go:341-413`、`internal/scan/template.go:171-234`、`internal/traces/traces.go:16-46`
- SARIF 位置：`internal/sarif/handler.go:176-206`、`291-327`、`361-409`；模型与 base id 约定 `internal/sarif/sarif.go:25-45`、`192-213`
- 模块查询身份：`internal/vulncheck/fetch.go:16-42`
- SSA 语义（依赖版本 `golang.org/x/tools v0.53.0`）：`go/ssa/create.go:115-141`（`Function.pos = obj.Pos()`）、`create.go:205-217`（合成 init 无 pos）、`go/ssa/builder.go:3213-3283`（合成 init 的三类调用）、`go/ssa/ssa.go:1467-1475`（`CallCommon.Pos` = Lparen）

**上游与规范**

- [golang/go#51575 — x/vuln/cmd/govulncheck: include the source code location of `init`](https://github.com/golang/go/issues/51575)：问题现象（init 帧 `(-)` 缺位置）、维护者对 SSA 合成 init 无位置的说明、import 语句启发式与同包 init 定位的讨论，以及该机制在新 govulncheck 中的落地。
- [govulncheck 命令文档（pkg.go.dev）](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck)
- [Go Vulnerability Management](https://go.dev/security/vuln/)
- [SARIF 2.1.0 规范（OASIS）](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)（`result.locations`、`stacks`、`codeFlows`、`originalUriBaseIds`、自定义 properties）
- [OSV Schema](https://ossf.github.io/osv-schema/)（`affected[].package`、`ecosystem_specific.imports[].symbols`）

> 注：本报告所有复现输出均来自上述快照源码构建的二进制与 `.task-scratch/repro` 受控夹具；夹具中的漏洞 ID（`VULN-INIT-*`）与模块（`example.com/*`）均为合成数据，仅用于位置溯源分析，不代表真实漏洞。
