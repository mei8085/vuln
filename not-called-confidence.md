# govulncheck「未调用」结论用于 OpenVEX 声明的可信度评估

> 评估对象：本仓库（`golang.org/x/vuln`，含 `cmd/govulncheck` 与 `internal/openvex`）
> 评估问题：能否把 govulncheck 的「未调用」结论直接转写为 OpenVEX
> `not_affected / vulnerable_code_not_in_execute_path` 声明，以及应当如何措辞。
> 核心立场：**govulncheck 的输出是「在特定分析模型与构建配置下未找到可达调用」的证据，
> 而不是「攻击路径不存在」的证明。** 没找到调用栈 ≠ 证明不存在执行路径。

---

## 1. 结论摘要（TL;DR）

1. govulncheck 的三档发现（module required → package imported → symbol called）是
   **逐级增强的证据**，不是三档等价的事实。OpenVEX 输出目前把前两档都压成
   `not_affected`，但两档的证据强度不同（见 §3、§5）。
2. 「未调用」仅在**源码模式 + symbol 扫描级别 + SSA/调用图成功构建**时，才建立在真实的
   调用图可达性分析之上（CHA + 两轮 VTA，见 `internal/vulncheck/utils.go:63-89`）。
3. 即使是最强的一档，结论也受静态分析固有盲区约束：`reflect` 动态调用、`unsafe`、
   泛型入口遗漏、构建标签/测试代码/平台配置差异、OSV 数据精度等都可能造成漏报
   （官方限制见 `cmd/govulncheck/doc.go:82-101`）。
4. **二进制模式不做调用图分析**（`internal/vulncheck/binary.go:46-48` 注释明示），
   其「called」只是符号表命中；但 OpenVEX handler 无法区分两种模式，会产出与源码模式
   同形的声明，这是当前输出链最大的语义错配（见 §4.2）。
5. 建议采用**分层表达 + 证据随附**方案：保持现有 JSON 字段稳定以兼容既有消费方，
   在文档侧（VEX 附属说明 / 组织内部 VEX 策略）显式记录扫描模式、扫描级别、证据类型与
   盲区，按证据强度选择措辞（见 §6、§7）。

---

## 2. 调用图与漏洞输出链：govulncheck 实际做了什么

### 2.1 源码模式的分析流水线

入口 `internal/scan/source.go:23` → `internal/vulncheck/source.go:Source`：

1. **加载包与模块图**：`PackageGraph.LoadPackagesAndMods`（`packages.go:199`），
   symbol 级别才加载语法/类型信息（`NeedSyntax | NeedTypes | NeedTypesInfo`，
   `packages.go:235-237`）。
2. **并行构建 SSA 与调用图**（`source.go:49-58`）：
   - `buildSSA` 以 `ssa.InstantiateGenerics` 构建程序（`utils.go:31`）；
   - `entryPoints` 收集入口：`main` 包只取 `main`/`init#`；其他包只取
     **导出的**非合成函数（`entries.go:19-56`）；
   - `callGraph`：先做 CHA（类层次分析，`utils.go:72`），从入口做前向切片后跑
     **两轮 VTA**（变量类型分析，`utils.go:74-87`），最后 `DeleteSyntheticNodes`。
3. **拉取并过滤漏洞**：`FetchVulnerabilities`（`fetch.go`）→
   `affectingVulnerabilities`（`vulncheck.go:125-189`）按版本范围、GOOS/GOARCH、
   withdrawn 状态过滤。注意版本为空或 `(devel)` 时**直接判为不受影响**
   （`vulncheck.go:194-204`）。
4. **三档发射发现**（`source.go:82-110`、`emit.go`）：
   - module 档：`emitModuleFindings`，trace 只有模块帧；
   - package 档：`emitPackageFindings`，沿 import 图找被传递导入的漏洞包
     （`importedVulnPackages`，`source.go:114-143`）；
   - symbol 档：`calledVulnSymbols`（`source.go:151-183`）把漏洞符号作为 sink，
     从 sink 反向切片再与入口前向可达图**取交集**，只有同时落在交集里的 sink 才算 called；
     再由 `sourceCallstacks`（`witness.go:47-68`）BFS 选一条代表性调用栈作证。

### 2.2 二进制模式的分析流水线（无调用图）

`internal/vulncheck/binary.go:binary`：

- 从二进制提取模块与符号表（`buildinfo.ExtractPackagesAndSymbols`），
  **不构建 SSA、不计算调用图**（文件头注释 `binary.go:46-48`）。
- 未 strip：用二进制中实际出现的包符号与 OSV 符号清单做名字匹配
  （`binVulnSymbols`，`binary.go:161-176`）；输出的 trace 是**单帧、无位置**
  （`binaryCallstacks`，`witness.go:396-408`；协议注释 `govulncheck.go:158-159`）。
- 已 strip（无符号表）：退化为「该模块所有已知漏洞符号」
  （`allKnownVulnerableSymbols`，`binary.go:107-111,180-207`，issue #57764），
  内联符号无法识别。官方文档明确承认此模式会「对二进制中存在但不可达的代码报假阳性」
  （`doc.go:92-94`）。

### 2.3 OpenVEX 输出如何把三档压成两种状态

`internal/openvex/handler.go` 消费 JSON 流，按 OSV 聚合、只保留最精确的一档发现
（`moreSpecific`，`handler.go:83-109`），在 `statements` 中判定
（`handler.go:177-229`）：

| 扫描级别配置 | 发现档位（trace[0] 内容） | OpenVEX status | justification |
|---|---|---|---|
| symbol（默认） | function 非空（called） | `affected` | — |
| symbol | package 非空、function 空（imported） | `not_affected` | `vulnerable_code_not_in_execute_path` |
| symbol | 仅 module（required） | `not_affected` | `vulnerable_code_not_present` |
| package | package/module | `affected` | — |
| module | module | `affected` | — |

固定影响声明文案为 `"Govulncheck determined that the vulnerable code isn't called"`
（`vex.go:20`）。两个关键事实：

- handler 只读 `cfg.ScanLevel`（`handler.go:179`），**不读 `ScanMode`**——
  即输出文档里不保留 source/binary/convert/query 任何来源信息；
- 没有任何 finding 的 OSV 会被整条跳过（`handler.go:192-194`），
  query 模式因此产出空 `statements`（`query.go` 只发 OSV 不发 finding）。

---

## 3. 现有证据能够支持哪些程序行为判断

按证据强度从强到弱排列。**只有第 1 条接近「执行路径」层面的判断，其余都是存在性判断。**

### 3.1 强证据：源码 symbol 模式下「漏洞符号从入口静态不可达」

成立条件（缺一不可）：

- 源码可编译、包加载与 SSA 构建无错误；
- symbol 扫描级别（默认值，`flags.go:48,92-94`）；
- 漏洞包确实被导入（产生了 package 档发现），但漏洞 sink 未通过
  反向×前向切片交集（`source.go:160-178`）。

测试夹具可复现该语义：`testdata/.../modules/vuln/vuln.go` 调用
`language.CompactIndex`，而 GO-2021-0113 的 OSV 只声明 `Parse/MustParse/...`
四个 sink（已核对 `vulndb-v1/ID/GO-2021-0113.json`，`CompactIndex` 不在其中），
于是 VEX 输出 `not_affected + vulnerable_code_not_in_execute_path`
（`source_call_vex.ct` 中 GO-2021-0113 条目）。

**它能支持的最严格表述是**：在本次构建配置下、在 govulncheck 的静态调用图模型中，
没有找到从分析入口到数据库所列漏洞符号的调用路径。

### 3.2 中等证据：漏洞包被导入，但无 sink 可达

即 §3.1 的现象侧：可以确认「含漏洞代码的包在依赖闭包中、且参与编译」
（import 图遍历，`source.go:114-143`），这本身是**存在性事实**，可信度高；
但「不可达」部分仍受 §4 的全部盲区约束。

### 3.3 弱证据：仅模块版本命中（required）

- 源码 symbol 模式下若只出现 module 档发现，说明漏洞包未出现在 import 闭包，
  VEX 给的是 `vulnerable_code_not_present` 而非 execute_path
  （`handler.go:220-226`），措辞与证据基本匹配。
- 但二进制 strip 场景下，module 档发现的含义是「无法分析」而不是「代码不存在」
  （§4.2），同一 justification 的证据强度被稀释。

### 3.4 可独立确认的工程事实（建议写进 VEX 随附信息）

这些不依赖可达性分析，确定性高，适合作为声明的客观边界：

- 扫描时的模块清单与版本（SBOM 消息，`govulncheck.go:89-110`）；
- 漏洞库 URL 与 `DBLastModified`（`run.go:103-105`）；
- 扫描级别与协议版本；
- 被分析的根包/二进制、Go 版本、GOOS/GOARCH（二进制模式）。

---

## 4. 可达性结论的盲区清单

按「对 not-in-execute-path 承诺的破坏力」排序。每项标注影响方向
（FN = 假阴性，即真实可达却被判未调用；FP = 假阳性）。

### 4.1 静态分析模型盲区（源码模式，影响 FN）

1. **`reflect` 动态调用完全不可见**。官方明确：仅通过 reflect 可达的漏洞代码不会被报告
   （`doc.go:88-90`）。这是对「不在执行路径」承诺最直接的反例——路径可能存在，
   只是静态不可见。
2. **`unsafe` 指针操作可导致假阴性**（`doc.go:90-91`）。
3. **接口/函数值调用是保守近似而非精确判定**。CHA + VTA 倾向过近似（主要制造
   FP 和不精确调用栈，`doc.go:86-87`），但 VTA 的精度依赖类型信息可追踪程度；
   跨反射、跨序列化边界获得的动态类型无法进入分析，与第 1 项叠加形成 FN。
4. **泛型入口函数可能被排除在入口集之外**。`entries.go:17-18` 留有
   TODO(go.dev/issue/57221)：泛型入口当前不被视为 entry point。若漏洞 sink 只能从
   这类入口到达，反向切片与入口集的交集为空 → 漏报。
5. **入口定义本身是策略性选择**。非 main 包只把**导出**函数当入口
   （`entries.go:48-56`）。未导出函数经外部机制（如通过反射按名调用、框架约定、
   `//go:linkname`、cgo 回调、汇编桩）被外部驱动时，不在入口覆盖范围内。
6. **构建配置只覆盖一个切片**。源码模式按当前 `go` 命令的构建配置分析
   （`doc.go:17-21`）；`-tags` 未覆盖的构建标签文件、默认不分析 `_test.go`
   （需显式 `-test`，`flags.go:40`）、其他 GOOS/GOARCH 下的文件均不在图中。
   「此配置不可达」不能外推为「产品的所有构建形态不可达」。
7. **cgo / 汇编 / linkname 跨语言边界**没有专门的调用边建模，经这些边界转入的
   Go 漏洞符号不会出现在可达集里。

### 4.2 二进制模式盲区（影响 FN 与语义错配）

8. **无调用图，只有符号表名字匹配**（`binary.go:46-48`）。「called」的真实含义是
   「漏洞符号名出现在二进制里」，与「被执行」之间隔着链接器死代码消除、初始化路径、
   可达性等多层推断。官方明示可能对不可达代码报 FP（`doc.go:92-94`）。
9. **strip 二进制退化为模块级泛报**（`binary.go:107-111`）：此时任何 module 档
   not_affected 都携带「分析能力不足」的成分；且内联符号无法检测（issue #57764，
   注释 `binary.go:108-110`），内联掉的 sink 会产生 FN。
10. **OpenVEX handler 不区分模式**（`handler.go:179` 仅看 ScanLevel；`vex.go`
    无 mode 字段）。二进制模式产出的 `vulnerable_code_not_in_execute_path`
    与源码模式同形，但前者根本没有 execute path 分析——**同一声明、两种证据**，
    消费方无法从文档自身分辨。
11. Go < 1.18 二进制只查标准库漏洞（`binary.go:82-88`、`doc.go:97-98`）；
    GOOS/GOARCH 提取失败只发 warning 后继续（`binary.go:90-95`），平台过滤可能失真。

### 4.3 数据与工程链路盲区（影响 FN/结论时效性）

12. **OSV 符号/包清单的精度决定结论上限**。sink 集合来自数据库
    （`ForSymbol`，`vulncheck.go:298-327`）；清单缺失、符号名编码差异
    （`dbFuncName` 对泛型实参、指针接收者做归一化，`utils.go:119-154`）都可能错配。
    无包/符号信息的 OSV 走「全包/全模块脆弱」通配逻辑（`vulncheck.go:280-283,308-311`），
    此时连 sink 边界都不明确。
13. **版本未知即静默跳过**：模块版本为 `""` 或 `(devel)` 时 `affected()` 返回 false
    （`vulncheck.go:194-204`），本地 replace、未打标签模块中的漏洞不会进入结论——
    「未发现」里混入了「未能判定」。
14. **SSA/调用图构建失败的处理缺陷**：`source.go:104-107` 中 `if buildErr != nil {
    return nil, err }` 返回的是外层始终为 nil 的 `err`（命名返回值缺失），构建失败
    可能被静默吞掉，调用方只拿到此前已发射的 package 档发现 → VEX 侧表现为
    「imported 但未调用」的假阴性结论。这是一个具体的代码级风险点。
15. **代表性调用栈是启发式抽样，不是穷举**。BFS 每函数只访问一次、只取最短/动态边最少的
    一条（`witness.go:73-166`）。它适合做证人，不适合做「所有路径」的证据；
    反向地，「没抽到栈」也只是算法在该图上的结果。
16. **时间与供应链时效性**：结论绑定扫描时刻的漏洞库（withdrawn 过滤见
    `vulncheck.go:137-140`）。新披露、新别名、重新引入的漏洞会改变结论；
    VEX 文档时间戳是生成时间（`handler.go:146`），但文档内不记录 DB 版本。
17. **convert 模式放大输入依赖**：`-mode convert` 直接重放旧 JSON
    （`run.go:75-76`、`govulncheck.HandleJSON`），可由任意来源的 JSON 生成同形 VEX，
    文档本身不携带原始扫描的 mode/级别/工具版本之外的可信锚点。

### 4.4 盲区与三档证据的对应关系

| 盲区编号 | 源码 symbol | 源码 package/module | 二进制（未 strip） | 二进制（strip） |
|---|---|---|---|---|
| reflect/unsafe (1,2) | FN | 不适用（不做调用分析） | 不适用 | 不适用 |
| 泛型/入口定义 (4,5) | FN | — | — | — |
| 构建标签/测试/平台 (6) | FN | 部分适用 | 平台 warning (11) | 同左 |
| 无调用图 (8) | — | — | 语义错配 (10) | 语义错配 (10) |
| 符号缺失/内联 (9,12) | 数据依赖 | — | FN | FN + 泛报 |
| 版本未知 (13) | 静默跳过 | 静默跳过 | 静默跳过 | 静默跳过 |
| SSA 失败吞错 (14) | FN | — | — | — |

---

## 5. 盲区如何影响「不在执行路径」承诺

OpenVEX 的 `vulnerable_code_not_in_execute_path` 在语义上是一个**关于运行时执行路径的
否定性断言**。把 govulncheck 结论映射到该断言时，存在三层推断跨越：

1. **模型跨越**：静态调用图 ⊉ 真实执行路径。reflect/unsafe/linkname/cgo/动态类型
   使「图中无边」推不出「运行时无路径」（盲区 1-3、5、7）。
2. **配置跨越**：一次扫描只覆盖一组构建标签、平台、测试开关与入口约定
   （盲区 4、6）。声明的实际作用域是「该构建配置 + 该入口定义」，而非产品全部交付形态。
3. **模式跨越**：二进制模式根本没有路径分析，strip 场景连符号都不全
   （盲区 8-11）。同名 justification 在不同模式下的证据内涵不同，而文档无法自证差异。

此外还有两个承诺工程化问题：

- **否定性结论无法自证完备**。govulncheck 的算法输出天然是「找到了什么」，
  「没找到」的可信度只能由分析模型的完备性论证间接支撑，而上述盲区说明该完备性不成立。
  因此正确的证据形态是「在 N 项明确限定条件下未发现」，而非「不存在」。
- **现有影响声明文案过强**。固定文案 `"the vulnerable code isn't called"`
  （`vex.go:20`）是一般现在时的事实陈述，对 imported 档（源码模式）尚可附条件接受，
  对二进制/strip 档则超出了证据所能支撑的范围。

---

## 6. 兼顾结果稳定与证据可信的表达方案

设计约束：① 不破坏现有 OpenVEX JSON 的字段与取值（测试夹具
`source_call_vex.ct`、`binary_vex.ct` 及 `handler_test.go` 已固化输出）；
② 让下游能区分证据强度；③ 不把「未找到栈」说成「证明无路径」。

### 6.1 方案 A（推荐，零输出变更）：文档分层 + 随附证据，不动工具输出

保持 `internal/openvex` 现状，在安全团队的 VEX 签发流程层增加约束：

1. **仅在「源码 + symbol + 调用图成功」条件下使用 execute_path 类声明**；
   二进制模式（尤其 strip）、package/module 级别、convert 重放一律降级措辞（见 §7 矩阵）。
2. 每份 VEX 文档随附一份**证据记录**（可作为 VEX 文档的外部配套文件或制品库元数据），
   至少包含：扫描命令与模式、scan level、Go 版本、构建标签、`-test` 状态、
   DB URL 与 last-modified、SBOM 根与模块数、该 OSV 的发现档位、代表性调用栈
   （JSON 流中原生保留）、已知盲区清单版本号。
3. 影响声明在组织模板中统一改为条件化措辞（§7），工具内英文常量保持不变以稳定输出，
   条件限定放在配套证据记录与签发流程中。
4. 声明设**有效期/复扫触发条件**：依赖变更、构建配置变更、漏洞库更新（尤其新符号信息）、
   Go 版本升级时重新评估，对应盲区 6、12、16。

### 6.2 方案 B（小幅工具增强，向后兼容）：在 VEX 文档内补充证据字段

OpenVEX 允许自定义属性；可在后续版本中以**新增可选字段、不改既有字段**的方式增强
（需同步更新 `handler_test.go` 与 `.ct` 夹具，故属独立变更而非本次文档动作）：

- 在 statement 级增加证据描述：`scan_mode`、`scan_level`、`finding_level`
  （required/imported/called，枚举已存在于 `handler.go:21-26`）、
  `evidence_strength`（strong/moderate/weak）；
- 文档级增加 `db_last_modified`、`go_version`、build tags 等（数据在
  `govulncheck.Config`/`SBOM` 中已具备，handler 目前丢弃）；
- 对二进制/strip 与 SSA 失败等情形，将 justification 保持标准值的同时，
  用自定义字段标注 `analysis_limited: true` 及原因，避免消费方误读为完备证明。

### 6.3 方案 C（可选的代码级硬化，独立排期）

- 修复 `source.go:105-106` 的 `err`/`buildErr` 缺陷，确保调用图构建失败显式报错而非
  静默降级（消除盲区 14 的假阴性来源）；
- OpenVEX handler 读取 `cfg.ScanMode`，为二进制模式选择不同证据标注（配合方案 B）；
- 在 `-format openvex` 输出中对 strip/Go<1.18/平台缺失等 warning 做可见化
  （目前 Progress 消息被 handler 直接丢弃，`handler.go:54-56`）。

### 6.4 不应采取的做法

- 不要把 justification 升级为比证据更强的断言（例如对二进制模式继续沿用无条件的
  「isn't called」文案并对外解释为「已证明不可利用」）；
- 不要在没有模式与级别记载的情况下，把 convert 重放的历史 JSON 转成新的 VEX 声明；
- 不要用单条 VEX 声明覆盖多个构建配置（不同 tags/平台/测试形态应分别留痕）；
- 不要因为一次扫描「零 called」就关闭该 OSV 的后续复扫。

---

## 7. 建议的声明措辞模板（按证据强度分级）

### 7.1 判定矩阵

| 情形 | 建议 OpenVEX status | justification（标准值保持不变） | 配套措辞强度 |
|---|---|---|---|
| 源码 symbol，imported 且 SSA/调用图成功，无 sink 可达 | `not_affected` | `vulnerable_code_not_in_execute_path` | 中：条件化否定 |
| 源码 symbol，仅 module 命中、漏洞包未导入 | `not_affected` | `vulnerable_code_not_present` | 中高：存在性否定 |
| 源码 package/module 扫描级别 | 不建议签发 execute_path 声明 | — | 低：能力不足，维持跟踪 |
| 二进制未 strip，符号未命中 | `not_affected`（若签发） | 建议按 not_present 处理而非 execute_path | 低：符号表证据 |
| 二进制 strip / Go<1.18 / 平台信息缺失 | 不建议签发 not_affected | — | 不足：显式标注 analysis limited |
| 任意模式下 called 命中 | `affected` | — | — |
| SSA 构建失败、版本 `(devel)`/未知、包加载错误 | 不出具否定性声明，转人工 | — | 不足：判定不可用 |

### 7.2 中文影响声明参考措辞

- **源码 symbol、imported 未调用（推荐基准措辞）**：
  「在 <go 版本>、构建标签 <tags>、<是否含测试> 的源码静态分析中，govulncheck
  （symbol 级，漏洞库 <db>@<last-modified>）未发现从本程序分析入口到
  OSV <ID> 所列漏洞符号的静态调用路径。该结论不覆盖 reflect/unsafe 动态调用、
  其他构建配置及未纳入分析的入口，不构成对运行时攻击路径不存在的证明。」
- **仅模块命中（not_present）**：
  「漏洞模块以受影响版本出现在构建清单中，但其含漏洞包未出现在本配置的导入闭包；
  结论以漏洞库当前符号/包数据为前提。」
- **二进制模式**：
  「结论基于二进制符号表匹配，未进行调用图分析；『未命中符号』不等同于
  『代码不可达』。strip/内联/平台信息缺失情形下结论进一步受限。」
- **统一有效期条款**：
  「本声明绑定上述扫描时刻的源码、依赖版本与漏洞库状态；依赖升级、构建配置变更或漏洞库
  更新后须重新评估。」

### 7.3 与现有输出的兼容方式

- 工具输出（`vex.go` 常量、JSON 结构、`.ct` 夹具）保持不变，保障现有消费方与测试稳定；
- 条件化措辞与盲区披露放在**签发侧模板与证据记录**中（方案 A），或通过**新增可选字段**
  承载（方案 B），均不改变既有字段语义；
- 对外审计时，以「JSON 流原始 finding（含 trace 档位）+ 证据记录 + 本矩阵」三件套
  作为 VEX 声明的支撑材料，而不是只出示 VEX 文档本身。

---

## 8. 签发前核查清单

- [ ] 扫描模式为 source 且 scan level = symbol（确认 JSON config 消息，而非假设默认值）
- [ ] 扫描过程无包加载错误、无 SSA/调用图构建错误（关注盲区 14 的静默降级）
- [ ] 记录 Go 版本、GOOS/GOARCH、构建 tags、`-test`、扫描根包
- [ ] 记录漏洞库 URL 与 last-modified、扫描时间
- [ ] 对每个 OSV 核对 finding 档位：called / imported / required，不以 VEX 终态反推档位
- [ ] 二进制模式单独标注「无调用图分析」；strip / Go<1.18 / 平台缺失不出具否定声明
- [ ] 检查目标模块是否存在 `(devel)`、空版本、本地 replace（盲区 13）
- [ ] 评估 reflect/unsafe/linkname/cgo/泛型入口在本代码库的实际使用情况，作为残余风险披露
- [ ] 声明附有效期与复扫触发条件
- [ ] 影响声明使用条件化措辞，不出现「已证明不存在攻击路径/不可利用」等超证据表述

---

## 附：关键源码索引

| 主题 | 位置 |
|---|---|
| OpenVEX 状态/justification 判定 | `internal/openvex/handler.go:177-229` |
| 固定影响声明文案 | `internal/openvex/vex.go:20,30-31` |
| 三档发现发射 | `internal/vulncheck/emit.go:30-82` |
| SSA + CHA/VTA 调用图 | `internal/vulncheck/utils.go:30-89` |
| 入口点定义与泛型 TODO | `internal/vulncheck/entries.go:17-56` |
| sink 反向×前向可达交集 | `internal/vulncheck/source.go:151-183` |
| 代表性调用栈启发式 | `internal/vulncheck/witness.go:47-166` |
| 二进制模式无调用图、strip 退化 | `internal/vulncheck/binary.go:46-48,107-111,161-207` |
| 版本未知静默判不受影响 | `internal/vulncheck/vulncheck.go:194-204` |
| 官方限制声明（reflect/unsafe/二进制） | `cmd/govulncheck/doc.go:82-101` |
| 扫描级别默认值与开关 | `internal/scan/flags.go:48,87-94` |
| VEX 实例夹具 | `cmd/govulncheck/testdata/common/testfiles/source-call/source_call_vex.ct`、`.../binary-call/binary_vex.ct` |
