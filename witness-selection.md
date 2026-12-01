# govulncheck 调用栈（witness）选择实现排查与修正规则

- 排查对象：`golang.org/x/vuln`（govulncheck），工作区 HEAD `ef4cb2f`（`go.mod: update golang.org/x dependencies`），工具链 go1.26.0。
- 分析范围：source 模式、`-scan symbol`（默认级别）下，从可达性计算到文本 / JSON / SARIF 展示的完整 witness 选择链路；二进制模式作为对照。
- 方法：通读实现与黄金文件（`cmd/govulncheck/testdata/.../*.ct`），运行既有单测，并在包内编写**临时**探针测试（合成图 + `packagestest` 端到端夹具 + 真实 Text/SARIF/JSON handler + 内存漏洞库）复现关键行为，多次重复验证稳定性。探针脚本与产物在分析完成后已清理，结论中的观测数据保留在本文第 5 节。

---

## 0. 结论速览

1. **可达性与代表栈是两层、单向依赖的。** 可达性事实由 `internal/vulncheck/source.go` 的"漏洞 sink ↔ 入口"双向切片交集确定（`calledVulnSymbols`），结果放进 `Result.Vulns`；`internal/vulncheck/witness.go` 的 `sourceCallstack` 只在这个已裁剪的图上为每个 `*Vuln` 挑**一条**代表栈，供 `emitCallFindings` 发 Finding。选栈逻辑不会回写可达性集合。因此"展示哪条栈"原则上不应改变"是否可达"的结论。
2. **最终展示是三个因素按固定优先级叠加的结果**：
   - **漏洞关联**先决定"为哪个 OSV×符号选栈、哪些节点被禁止当中间帧"（同 OSV+同包的兄弟 sink 去重 `skipSymbols`，`witness.go:101-107`）；
   - **最短路径偏好**是硬主键：反向 BFS + 每函数只访问一次 + 只收集最短长度候选（`witness.go:109-146`）；
   - **动态调用可信度**只是等长候选之间的次级排序键：`weight` = 栈中 `CallSite.Resolved == false`（SSA `StaticCallee()==nil`，即句法上的接口派发/函数值调用）的边数（`witness.go:215-223`、`utils.go:200-205`）。
   - 等长且等 weight 时，排序比较器对相等元素返回 `true`（`witness.go:160`），**不是合法的严格弱序**；实测它会把候选顺序反转，使"最后发现的候选"胜出——选择确定但理由是偶然的，且与定位价值无关。
3. **栈确实会误导或缺失**，且有三个可复现的具体机理：
   - **缺失（最严重）**：兄弟 sink 去重剪枝可能让某个真实可达的漏洞符号拿不到任何栈，`sourceCallstack` 返回 `nil`，`emitCallFindings` 静默跳过（`emit.go:69-71`）。端到端夹具中 `GO-SCRATCH-0002` 的内层符号 `ChainInner`（`main → ChainOuter → ChainInner`，两个符号同属一个 OSV/包）在 8 次重复运行中**从未产生 trace**，只有外层 `ChainOuter` 的栈被展示。下游文本/SARIF 会把该 OSV 仍归为"called"（靠兄弟栈），但内层符号的证据完全消失；若某 OSV 的所有 sink 都如此，文本会降级为"imported but doesn't appear to call"，SARIF 降级为 `warning/note`，文本退出码 3 的判定（`text.go:81-85`，依赖 call-level finding）也会受影响。
   - **误导**：等长等权的两条路径中，当前规则选中的是发现顺序最后的一条（实测 `main.go:10` 的 `PathB` 击败 `main.go:9` 的 `PathA`，8/8 稳定），而不是更贴近用户修复点的路径；动态边在 JSON/文本/SARIF 中**没有任何标注**，用户无法区分静态调用与接口/函数值派发，也看不到 VTA/CHA 的解析置信度。
   - **不完整**：BFS 的 `seen` 一次访问 + 每个调用者只保留位置最小的一个 call site（`witness.go:172-194`）明确放弃枚举全部栈（函数注释 `witness.go:42-46`），默认文本又经 `traces.Compact` 再压缩（长栈只留 ≤4 帧、散文只点名 3 个符号）。
4. **文本与 SARIF 的"证据内核"相同，投影不同。** 三者消费的是同一个 `govulncheck.Finding.Trace`（即选中的那条栈，sink 在首帧、入口在末帧）：JSON 逐帧原样输出；文本 `-show traces` 逐帧输出；SARIF `stacks[].frames` 逐帧输出（反转为根→叶顺序并带物理位置）。但**默认文本**只给 `traces.Compact` 的散文摘要（还会把 compact 中一帧折叠成 "eventually"），而 **SARIF 同时**给出完整 `stacks` 和基于同一 `Compact` 的 `codeFlows`（且 codeFlow 渲染全部 compact 帧）；SARIF 结果锚定在 `go.mod:1`（`handler.go:180-192`），文本摘要锚定在用户模块边界调用点；`-show` 标志对非文本格式直接报错（`flags.go:106-109`）。协议中没有任何字段表达动态性/选择排名/备选栈。
5. **修正方向**（第 4 节给出可落地规则 R1–R6）：把"选栈"从隐式偶然排序改为**显式、全序、带定位价值的排名**；把兄弟 sink 硬剪枝改为软惩罚 + 空结果兜底；在协议与三种输出中暴露动态边与（可选的）Top-K 备选；统一文本/SARIF 的压缩口径与锚点；用严格比较器和跨格式 parity 测试锁定稳定性。核心不变量：**witness 只负责"展示哪条证据"，任何选栈失败都不得改变可达性分类与退出信号。**

---

## 1. 数据流与代码地图

```
cmd/govulncheck/main.go
  └─ scan.Command / Cmd.Wait                     scan/scan.go:54-109
      └─ internal/scan.RunGovulncheck           internal/scan/run.go:27
          ├─ parseFlags（默认 -scan symbol，默认 text；-show 仅 text）  internal/scan/flags.go:48,101-109
          ├─ 选择 handler：Text / JSON(stream) / SARIF / OpenVEX       run.go:40-51
          └─ runSource                          internal/scan/source.go:23
              ├─ packages.Load（NeedSyntax|NeedTypes|NeedTypesInfo）  packages.go:199-238
              └─ vulncheck.Source               internal/vulncheck/source.go:20
                  ├─ source()                   source.go:36
                  │   ├─ buildSSA + callGraph（CHA → VTA ×2）         utils.go:30-89
                  │   ├─ entryPoints（main/init#/顶层包导出函数）       entries.go:19-56
                  │   ├─ FetchVulnerabilities + affectingVulnerabilities
                  │   ├─ emitOSVs / emitModuleFindings / emitPackageFindings（流式先发）
                  │   └─ calledVulnSymbols      source.go:151-183
                  │       ├─ vulnFuncs：CG 节点 ↔ OSV 符号匹配         source.go:279-289
                  │       ├─ callGraphSlice(backward from sinks)      source.go:187-222
                  │       ├─ 与 forward slice(entries) 求交
                  │       └─ vulnCallGraph：转成 FuncNode/CallSite    source.go:225-276
                  ├─ sourceCallstacks(vr)       witness.go:47-68  ← 本文主角
                  └─ emitCallFindings           emit.go:61-82
                      └─ handler.Finding(govulncheck.Finding{Trace})
                          ├─ JSON：逐条 Message 流式编码             internal/govulncheck/jsonhandler.go:47-49
                          ├─ Text：累积后 Flush 分组/压缩/渲染        internal/scan/text.go
                          └─ SARIF：累积按 OSV 去重，Flush 一次性出  internal/sarif/handler.go
```

关键类型契约（`internal/govulncheck/govulncheck.go:124-198`）：

- `Finding.Trace []*Frame`：**"Frames are sorted starting from the imported vulnerable symbol until the entry point. The first frame should match Symbol."** 即线序是 sink→entry；这与 `witness.CallStack` 的 root→sink 顺序相反，由 `traceFromEntries` 反转（`emit.go:87-99`）。
- `Frame` 只有 `Module/Version/Package/Function/Receiver/Position`，**没有**调用边的静态/动态属性，也没有排名或备选信息。
- `Finding` 注释（`govulncheck.go:129-131`）已为"同一符号展示多条 trace"预留了语义："Multiple symbol level findings can be emitted when multiple symbols of the same vuln are called or govulncheck decides to show multiple traces for the same symbol." 但当前实现每个 `*Vuln` 只产出一条栈。

---

## 2. 三个因素如何共同决定最终展示

### 2.1 漏洞关联：先确定"为谁选栈、哪些路不合法"

可达性阶段为每个"CG 中命中 OSV 符号的 sink 节点 × 每个匹配的 OSV"创建一个 `*Vuln{OSV, Symbol, CallSink, Package}`（`source.go:236-244, 305-312`）。一个 OSV 条目可含多个符号、多个包，因此一次扫描通常有多个 `*Vuln`；文本最终按 OSV 分组、按 sink 符号排序展示（`text.go:343-349`），SARIF 按 OSV 聚合成一个 Result、其下每个 sink 一个 stack/codeFlow（`handler.go:176-206, 274-359`）。

选栈前的第一道关联约束是 **同漏洞兄弟符号去重**（`witness.go:101-107`）：

```go
skipSymbols := make(map[*FuncNode]bool)
for _, v := range res.Vulns {
    if v.CallSink != nil && v != vuln &&
        v.OSV == vuln.OSV && v.Package == vuln.Package {
        skipSymbols[v.CallSink] = true
    }
}
```

BFS 向上扩展时，若新找到的调用者 `cs.Parent` 是另一个同 OSV+同包的漏洞 sink，就**不把该链入队**（`witness.go:124-126`）。意图写在注释里（`witness.go:97-100`）：避免一条栈穿过同一漏洞的其他漏洞符号，保证每个报告的栈是"unique call stack"。单测 `TestSourceUniqueCallStack`（`witness_test.go:75-109`）把这一行为固定为预期：`vuln2` 本可走 `entry1 → vuln1 → vuln2`（vuln1 是同 OSV 兄弟 sink），被剪枝后改走更长的 `entry2 → interm1 → interm2 → vuln2`。

注意两个实现细节，它们是第 3 节"缺失"的根源：

- 候选记录发生在入队之前，且 entry 判断独立于 skip 判断（`witness.go:123-144`）：被 skip 的兄弟节点**如果本身恰好是入口**，仍会记录一条终止于该兄弟 sink 的候选；但若兄弟节点不是入口，它这一支既不入队也不继续向上探索。
- `sourceCallstacks` 对每个 vuln 起 goroutine、把结果写进 `map[*Vuln]CallStack`（`witness.go:49-64`），**每个 vuln 都有一个 map 条目，值可能是 `nil`**；`emitCallFindings` 对 `stack == nil` 直接 `continue`（`emit.go:67-71`）。

### 2.2 最短路径偏好：反向 BFS 的真实语义

`sourceCallstack`（`witness.go:73-166`）从 `vulnSink` 出发，沿 `FuncNode.CallSites`（其中 `CallSite.Parent` 是调用者，即边方向为 `Parent → 当前函数`，见 `source.go:254-266` 的构造）向上做 BFS，目标是 `res.EntryFunctions`（main / `init#` / 顶层包导出函数，`entries.go:19-56`）。

决策顺序可以还原为：

1. **队列与去重**：初始链 `{f: vulnSink}`；弹出链 `c` 时若 `c.f` 已在全局 `seen` 中则跳过，否则标记（`witness.go:109-118`）。BFS 单位边、FIFO，弹出深度单调不减。
2. **每个函数只展开一组"代表调用点"**：`callsites(f.CallSites, seen)`（`witness.go:172-194`）把入边按 `cs.Parent`（调用者函数）分组，同一调用者对当前 callee 的多个调用语句只保留 `csLess` 最小（先比文件名/行/列，再比字符串）的一个；再按 `funcLess`（函数位置）排序调用者。注释明确"we visit a function only once"。
3. **只保留最短长度候选**：每发现一个入口父节点就把当前链物化成 `CallStack`；第一个候选设定 `candDepth`；之后长度相等才追加；一旦发现更长候选就 `queue.Init()` 清空队列结束搜索（`witness.go:128-144`）。注释（`witness.go:86-91`）说明这是"先收集所有最短长度候选，再按动态站点数择优"。
4. **等长候选按动态站点数排序**：`sort.SliceStable(candidates, ...)`，`weight` 小者在前（`witness.go:148-161, 215-223`）。

黄金夹具 `multientry` 展示了最短路径的正面价值（`cmd/govulncheck/testdata/common/testfiles/source-call/source_multientry_text.ct`）：`main` 分别调用 `A()/B()/C()/D()/E()/F()`，其中 `C()` 在 `main.go:44` 直接调用 `language.Parse`（`modules/multientry/main.go:43-45`，源码注释直言"This will be displayed by govulncheck, since it is the shortest path"），而 A/B/E/F 都要经过 `foo/moreFoo/stillMoreFoo` 再到 `Parse`。最终 `Parse` 的栈是唯一最短的 `main(main.go:22 调 C) → C(main.go:44 调 Parse) → Parse`（黄金文件 54-57 行），定位点正好是用户代码中最直接的调用语句。

但要准确理解"最短"的边界：

- 它是**剪枝后候选集合中的最短**，不是图中全部路径的最短枚举。全局 `seen` 与 `callsites` 的单站点选择使得部分路径根本不会成为候选（函数头注释 `witness.go:42-46` 自认"not all call stacks are analyzed"，目的是避免指数爆炸）。
- 长度单位是**栈帧数（边数）**，与"对修复是否有用"没有必然关系：一条经过用户模块内两层包装、直接调用漏洞符号的栈，和一条 `main → 依赖 wrapper → 漏洞符号` 的栈可能等长，但前者的修复点明确得多。当前排名不使用"用户代码邻近度"。
- 提前终止依赖 BFS 顺序；在 `seen` 剪枝与候选记录时机的共同作用下，算法保证返回某条最短合法栈，但不保证返回"最可定位"的那条。

### 2.3 动态调用可信度：`weight` 度量的是"句法间接性"，不是解析置信度

调用图本身对动态调用做了实质性解析：`callGraph`（`utils.go:63-89`）先用 CHA 建初始图，再用 VTA 做两轮类型传播精化（每轮先用 `forwardSlice` 限定从入口可达的函数闭包，`slicing.go:14-46`，且 `forwardSlice` 还会把指令操作数中的 `*ssa.Function`（如函数值）纳入）。因此接口派发 / 函数值调用在图里通常已有一条或多条到具体实现的边，可达性交集会把这些边计入。

但 witness 排序用的 `Resolved` 是另一回事（`utils.go:200-205`）：

```go
func resolved(call ssa.CallInstruction) bool {
    if call == nil { return true }
    return call.Common().StaticCallee() != nil
}
```

- 对普通静态调用（含静态分派的具体方法），`StaticCallee() != nil` → `Resolved=true`，`weight` 不计；
- 对 `InterfaceInvoke` 或函数值调用，即使 VTA 已把它收敛到唯一具体目标，SSA 指令层面 `StaticCallee()` 仍为 `nil` → `Resolved=false`，该边在栈中计 1。

所以 `weight` 的真实含义是**"栈中有多少条句法上非静态的边"**，作为"栈好不好理解"的近似（`witness.go:211-214` 注释："approximate measure of how easy is to understand the call stack … currently defined as the number of unresolved call sites"）。它**不区分**：

- VTA 唯一确定目标的动态边（高可信）与 CHA 阶段保留的多实现 fan-out（过近似、可能假阳性）；
- 接口调用与 `reflect` 调用（后者根本不在图中，`cmd/govulncheck/doc.go:88-91` 明确"Calls to functions made using package reflect are not visible"）；
- 同一条动态站点在图中对应多条 callee 边时，`vulnCallGraph` 会为每个 callee 生成一个字段相同、`Resolved:false` 的 `CallSite`（`source.go:258-266`），witness 侧也没有目标数信息。

官方文档把这一保守性列为已知限制（`cmd/govulncheck/doc.go:86-87`）："analyzes function pointer and interface calls conservatively, which may result in false positives or inaccurate call stacks in some cases."

本次端到端夹具实证了动态栈的选择与呈现。夹具中漏洞库 `example.com/vulnlib@v1.0.0` 定义：

```go
type Doer interface{ Do() }
type VulnDoer struct{}
func (VulnDoer) Do() {}          // OSV 符号 VulnDoer.Do
func Run(d Doer) { d.Do() }      // vuln.go:23 —— 接口派发点
```

`main` 以具体值 `vuln.VulnDoer{}` 调 `vuln.Run(d)`。真实管线产出的 call Finding（JSON 线序 sink→entry）为：

```
example.com/vulnlib/vuln.VulnDoer.Do @ vuln.go:20:17   (sink 声明位置)
example.com/vulnlib/vuln.Run          @ vuln.go:23:24   (d.Do() 调用点，Resolved=false)
example.com/app/main.main             @ main/main.go:14:10 (vuln.Run(d) 调用点)
```

即 VTA 正确把接口派发收敛到 `VulnDoer.Do`，栈被选中（该 sink 只有这一条最短路径，weight=1 不影响取舍）；但在 JSON 的 `Frame`、文本的 `Run @ ...`、SARIF 的 frame message/region 中，**完全没有"这是动态派发边"的标记**，读者无法知道中间经过了接口分派。

### 2.4 平局裁决：确定性存在，但规则是意外的

候选同长（`candidates` 中所有栈长度相同）后，排序键只有 `weight`；weight 也相同时：

```go
sort.SliceStable(candidates, func(i, j int) bool {
    s1, s2 := candidates[i], candidates[j]
    if w1, w2 := weight(s1), weight(s2); w1 != w2 {
        return w1 < w2
    }
    // At this point, the stableness/determinism ... is guaranteed by ...
    return true
})
```

`less(i,j)` 在等权时恒为 `true`，意味着 `less(i,j)` 与 `less(j,i)` 同时成立，违反 `sort.Interface` 对严格弱序的要求。`SliceStable` 内部插入排序在 `less(j,j-1)` 为真时交换相邻元素，**等权元素会被反转**；后续归并不再保持发现顺序。我用同形比较器做了最小实验：全等权输入 `[0..n-1]` 经该 `SliceStable` 后变为 `[n-1..0]`（n=2/3/5/21 均如此），混合权重时各权重组内顺序同样被置换。

在合成等长等权双路径图（候选发现顺序 `main→PathA→S`（`main.go:20` 侧、PathA 声明 `wrap_a.go:10`）先，`ExportedEntry→PathB→S` 后）上直接调用 `sourceCallstack` 200 次，结果 **200/200 选中最后发现的 `ExportedEntry->B->S`**；端到端夹具中两条真实静态等长路径（`main` 第 9 行调 `PathA`、第 10 行调 `PathB`，二者都直接调 `VulnFunc`）在 `go test -count=8` 下 **8/8 选中 `main.go:10` 的 `PathB`**，`PathA` 从未出现。

因此现状是：**在固定源码与工具链下结果可复现**（位置排序 `csLess/funcLess` 是确定的，生产图中 `FuncNode.Pos` 恒非空、等位置时还有 `String()` 兜底，`witness.go:227-297`），但平局选择不对应任何可解释的质量标准——它倾向于"发现顺序靠后/位置靠后"的路径，恰好可能避开更直观的最早调用点或 `main` 入口路径。注释中"determinism is guaranteed"只对"重复运行结果一致"成立，不对"选择了最优/最稳定语义的候选"成立。

附带两个确定性小瑕疵（仅在极端同位置场景触发）：

- `csLess` 的 sanity 分支格式化左侧时误用 `cs2.Name`（`witness.go:241` 与 `:252`：`fmt.Sprintf("%v.%v", cs1.RecvType, cs2.Name)`），同文件同行同列的两个调用点之间的字符串兜底实际只比较了 receiver 类型；
- `funcLess`/`csLess` 在 `Pos == nil` 的罕用路径上用"f2.Pos==nil 就 return true"，同样是非全序比较（合成单测 `TestSourceCallstacks` 的节点没有 Pos，靠当前实现恰好得到黄金预期，连跑 50 次无 flake，但这属于实现细节依赖）。

### 2.5 选中栈如何变成三种输出

`traceFromEntries`（`emit.go:87-99`）把 root→sink 的 `CallStack` 反转为线序 sink→entry；位置规则（`posFromStackEntry`，`emit.go:101-125`）：

- **sink 帧**用漏洞符号的**函数声明位置**（`Function.Pos`）；
- **其余帧**用该帧发出的、指向下一更深帧的**调用语句位置**（`Call.Pos`）；
- 文件名经 `pathRelativeToMod` 转成相对所属模块目录的斜杠路径（vendor/ replace 有专门重建，`emit.go:134-170`）。
- init 函数缺失的位置由 `updateInitPositions` 用 `package` 语句或 import 语句位置修补（`witness.go:301-393`，对应 issue #51575；黄金 `TestInits` 固定了 `x.go:5:5`（import 位置）这类并非真实调用语句的坐标）。

之后各 handler 的再加工见第 3.6 节矩阵。注意 `emitCallFindings` 遍历 `map[*Vuln]CallStack` 的顺序是随机的（`emit.go:62-67`），所以 **JSON 流中同一 OSV 的多条 call finding 顺序不保证**（协议本就声明消息顺序无保证，`govulncheck.go:21-23`）；文本与 SARIF 在 Flush 时各自重新排序。

---

## 3. 何时栈会误导或缺失

### 3.1 缺失：兄弟 sink 剪枝 → 可达符号没有 witness（已实证）

机理链：

1. 同一 OSV+包列出多个符号，且代码中一个漏洞符号调用另一个（`Outer()` 调 `Inner()`，两者都在 DB symbols 中）；
2. 为内层 `Inner` 选栈时，`skipSymbols` 含 `Outer`；若入口到 `Inner` 的唯一上行路径经过 `Outer`，该边不入队、`Outer` 又不是入口，候选为空；
3. `sourceCallstack` 返回 `nil`（`witness.go:162-165`）；
4. `sourceCallstacks` 仍在 map 中存入 `nil`（`witness.go:57-60`），`emitCallFindings` 跳过该 vuln（`emit.go:69-71`）——**没有任何 call-level Finding 发出**；
5. 但可达性阶段 `Inner` 确实在 `Result.Vulns` 中（交集切片包含它），包级 Finding 早在 `source()` 中对整个导入包发出（`source.go:91-96`）。

端到端复现夹具（临时测试，已清理）观测：OSV `GO-SCRATCH-0002` 符号 `ChainOuter`/`ChainInner`，用户代码 `main` 只调 `vuln.ChainOuter()`，库内 `ChainOuter(){ ChainInner() }`。真实管线 JSON 解码出的 call finding 只有：

```
CALL FINDING GO-SCRATCH-0002 trace(sink->entry):
    example.com/vulnlib/vuln.ChainOuter @ vuln.go:27     (sink 声明)
    example.com/app/main.main          @ main/main.go:17 (调用 ChainOuter)
```

`-count=8` 重复运行中 `ChainInner`（`vuln.go:30`）出现 **0 次**，`ChainOuter` 栈 8/8 稳定；SARIF 中 `GO-SCRATCH-0002` 结果也只有 `ChainOuter` 的一个 stack 和一个 codeFlow。合成图级探针 `TestScratchSkipStarvation` 直接断言了同一结论并打印 `CONFIRMED: vuln S1 ... gets nil witness due to sibling-skip pruning`。

下游后果按格式放大：

- **文本**：`TextHandler.allVulns` 按 OSV 分组，只要组内任一 finding 的 `Trace[0].Function != ""` 就归类为 called（`template.go:97-104`、`text.go:197-221`）。本例靠 `ChainOuter` 的栈，整个 OSV 仍进 "Symbol Results"，但用户看到的修复线索止于 `ChainOuter`，**看不到 `Outer → Inner` 这条同样命中漏洞库的调用关系**；若某 OSV 的所有 sink 都选栈失败，则组内只剩 package 级 finding，symbol 默认视图不打印 Package Results（`text.go:223` 要求 package 级别或 verbose），只在汇总句里说 "This scan also found N vulnerabilities in packages you import ... but your code doesn't appear to call these vulnerabilities."（`text.go:457-480`）——这与可达性事实直接矛盾。
- **SARIF**：`moreSpecific`（`handler.go:61-87`）在有 call finding 时保留全部 call finding、丢弃 module/package finding；若全 OSV 无 call finding，则保留 package 级 finding，`level()` 降为 `warning`（symbol 扫描下 `handler.go:264-268`），消息变为 "imports N vulnerable package(s) ... but doesn't appear to call any of the vulnerable symbols."（`handler.go:235-237`）。
- **退出码**：文本 `Flush` 仅当 `isCalled(h.findings)` 且扫描级别为 symbol 时返回 `errVulnerabilitiesFound`（code 3，`text.go:80-85`、`errors.go:13-17`）。`isCalled` 同样以"存在带 Function 的 finding"为准——即 **CI 退出信号间接由 witness 选择是否产出栈决定**，而不是由 `Result.Vulns` 的可达性集合决定。JSON/SARIF/OpenVEX 按 `cmd/govulncheck/doc.go:77-80` 始终退出 0，由消费方解析流。

实践中"每个 OSV 至少有最靠近入口的那个 sink 能拿到栈"，所以全灭概率不高；但 `Inner` 这类被兄弟遮蔽的符号证据丢失是确定性的，且恰好发生在"漏洞调用链穿过另一个被 DB 点名的函数"这种常见于同一包内多个受影响符号的场景。

### 3.2 误导：平局选择与定位价值脱钩（已实证）

如 2.4 所述，等长等权时当前规则系统性偏向发现顺序最后的候选。它不会给出语法错误的栈（每条边都在裁剪后的可达图中），但会影响修复定位：

- 同一漏洞可能有多条等长路径，其中一条的用户侧调用点更靠近实际输入处理入口、或位于用户自己的包而非依赖 wrapper；
- 当前排名没有"用户模块帧邻近度""是否 `main.main`""调用点是否在生成/测试文件"等定位维度；
- 结果还依赖 `sort.SliceStable` 对非法比较器的具体置换行为，Go 版本/排序实现变化可能改变选中项（虽然同版本内稳定）。

### 3.3 误导：动态边可信度不可见 + 保守图过近似

- 输出中无动态标注（协议 `Frame` 无字段），文本 verbose 与 SARIF frame message 都只显示符号名和坐标（`text.go:395-403`、`sarif/handler.go:303-320`）。用户把一条含接口派发的栈当作确定的运行时路径，可能在接口的其他实现上做无效修复。
- CHA 初始图对接口的所有实现建边，VTA 两轮精化后仍可能保留多个候选目标（VTA 是类型传播而非上下文敏感的数据流）；witness  BFS 沿图中边选路时，`CallSite.Resolved` 只反映 SSA 句法，不反映"这条动态边最终解析到几个目标、VTA 是否收敛"。
- 反过来，`weight` 对"VTA 已唯一确定的动态边"和"CHA 多目标边"一视同仁地惩罚，可能在等长候选中偏好一条经过更多静态 wrapper、但与真实输入路径更远的栈。

### 3.4 不完整：只展示一条代表栈 + 剪枝不枚举

- 每个 `*Vuln` 一条栈；`callsites` 每调用者保留一个最小位置站点、`seen` 每函数只扩展一次（`witness.go:120-122, 172-194`）。多入口/多调用点（如 multientry 的 A/B/E/F 与 C）中未选中的合法最短/次短路径不展示。
- 默认文本的 `traces.Compact`（`internal/traces/traces.go:16-46`）再做一层按模块边界的裁剪：从 sink 侧找第一个与入口帧同模块的帧（即用户模块中最靠近 sink 的帧，compact 的锚点），保留 sink、锚点前两帧、锚点，最多 4 帧。黄金 `GO-2021-0054` 的 6 帧栈（`source_call_text.ct:59-65`：`main → Result.Get → Get → execModifier → modPretty → Result.ForEach`）在默认摘要中只剩 `main … Result.Get, which eventually calls Result.ForEach`（`source_call_text.ct:25`），中间 `Get/execModifier/modPretty` 三帧不可见；散文渲染（`template.go:202-234`）甚至不点名 compact 中的 `Get`（只写 "eventually"）。
- 二进制模式根本没有调用图：`binaryCallstacks` 只为每个去重后的符号造单帧、无位置（`witness.go:396-408`），文本最多列 5 个符号并提示 `-show traces`（`text.go:361-380`），SARIF 不写 physicalLocation（`handler.go:308-319, 382-393`）。这是设计使然（`doc.go:55-56, 92-94`），但意味着二进制报告的"栈"只是符号名，不能用于路径定位。

### 3.5 位置层面的轻微噪声

- init 链的坐标是重建的 import/package 语句位置（`witness.go:320-373`），可能落在 import 规格的起始列而非真实调用；编辑器点击后看不到调用语句。
- 路径相对化依赖 `pkg.Module.Dir`；若模块信息缺失会返回空文件名（`emit.go:134-151`），此时帧仍有符号名但无坐标。

### 3.6 文本与 SARIF 是否表达同样的证据：同源、不同投影

**内核完全相同**：三种格式都来自 `emitCallFindings` 发出的同一个 `Finding`（其 `Trace` 就是 `sourceCallstack` 选中的那条 `CallStack` 反转结果）。不存在"文本选一条、SARIF 另选一条"的情况——我的端到端夹具中，同一次管线分别用三个 handler 跑，JSON trace、文本 full 帧序、SARIF `stacks` 帧的符号与坐标逐一对应（如 tie 场景三者都是 `main@main.go:10:12 → PathB@vuln.go:8:24 → VulnFunc@vuln.go:4:6`）。

但**默认呈现的证据量与锚点不同**：

| 证据维度 | JSON（`-format json`） | 文本默认 | 文本 `-show traces` | SARIF `stacks` | SARIF `codeFlows` |
|---|---|---|---|---|---|
| 完整选中栈全部帧 | ✅ 逐帧（sink→entry） | ❌ 仅 Compact 散文 | ✅ 逐帧（root→sink，带 `module/file:l:c`） | ✅ 逐帧（root→sink，带物理位置/uriBaseId） | ❌ `traces.Compact` 的 ≤4 帧 |
| Compact 中间帧的坐标 | （完整 trace 里有） | 散文只显示锚点 1 个坐标，且最多点名 3 符号 | — | — | ✅ 每个 compact 帧都有 location（黄金中 4 帧全有坐标） |
| 动态边标注 | ❌ 无字段 | ❌ | ❌ | ❌（message 仅符号名） | ❌ |
| 同 OSV 多符号 | 多条 Finding 消息（顺序随机） | 按 OSV/模块分组，按 sink 短符号排序编号 | 同左但展开全帧 | 一个 Result 内多个 stack/flow，按 message（sink 全符号）排序 | 按 sink Frame 分组 CodeFlow，组内多 threadFlow |
| 结果锚点 | 无（消费方自便） | 摘要行首=用户模块边界调用点坐标 | 每帧坐标 | Result `locations`=`go.mod:1`；栈/流帧带真实坐标 | 同左 |
| 级别/分类信号 | 靠 `trace[0]` 有无 function/package 自行推断 |  Symbol/Package/Module 三段 + 汇总 + 退出码 3 | 同左 | `level`：call=error / package=warning / module=note（`handler.go:253-272`） | 同 Result |
| 确定性排序 | 协议不保证消息序 | 符号排序（同键时 SliceStable 保留到达序） | 同左 | stack/flow 按 message 排序（同符号多栈时 message 相同，靠累积序） | CodeFlow 按 message 排序；threadFlow 保留 Finding 累积序 |
| 开关限制 | — | `-show` 可用 | 同左 | `-show` 与 SARIF 互斥（`flags.go:106-109`），故 SARIF 永远同时给全栈+compact | 同左 |

两个值得注意的口径不一致：

1. SARIF `threadFlows` 用的是 `traces.Compact`，而 `handler.go:369-370` 留有未解决的 TODO："should we, similar to govulncheck text output, only mention three elements of the compact trace?"——当前 SARIF codeFlow 渲染 compact 的全部帧（比文本散文多一个中间帧坐标），但二者都没有完整栈（完整栈在 SARIF `stacks` 里）。
2. SARIF 把 Result 主位置放在 `go.mod` 第一行（`handler.go:180-192`，注释说明 source 模式如此、二进制无此位置），真正的修复坐标只在 stack/flow 帧里；而文本默认行直接以用户边界调用点坐标开头。依赖 SARIF `result.locations[0]` 做代码扫描锚定的集成（如代码扫描平台）可能把告警定位到 `go.mod` 而非调用行。

结论：**文本（默认）与 SARIF 没有表达互相矛盾的证据，它们是同一选择结果的不同裁剪；但"用户实际看到的证据"不等价**——默认文本信息量最少且丢失中间帧，SARIF 信息最全（全栈+compact）但主锚点在 go.mod，且两者都丢失了动态性与备选路径信息。JSON 是唯一无损的规范投影。

---

## 4. 修正规则（稳定结果 × 定位价值）

以下规则按"最小修复 → 体系化改进"排序，均可在现有架构内落地；核心约束是**选择层只影响展示，不触碰 `Result.Vulns` 可达性集合**。

### R1. 用显式全序排名替换非法平局比较器（稳定性底座）

把候选排序从"length 由收集阶段保证 + weight + `return true`"改为一个严格弱序的确定性键。候选仍只收集最短长度（保留 2.2 的 BFS 结构），排序键建议为：

```go
// rankKey 越小越优先；所有字段均可从现有 CallStack/帧/图节点取得
type witnessRank struct {
    DynamicEdges int     // 1) weight：!Call.Resolved 的边数（现状，保留）
    DynamicFanout int    // 2) 新增：动态边的解析目标数代价（见 R2，拿不到可先置 0）
    RootKind     int     // 3) 入口类型：main 包的 main/init=0；顶层包导出函数=1；其他=2
    BoundaryHops int     // 4) 用户模块边界帧到 sink 之间的（依赖模块）帧数，越小越靠近修复点
    AnchorPos    posKey  // 5) 边界调用点位置（File,Line,Column）升序，提供确定的位置序
    Signature    string  // 6) 整条栈的规范签名（pkg/receiver/name/pos 拼接），最终全序兜底
}
```

要点：

- 比较器对所有键逐级比较，**删除 `witness.go:160` 的 `return true`**；`funcLess`/`csLess` 的 nil-Pos 分支同步改成 nil 安全的全序（nil 排在非 nil 前/后并以 String 兜底），并修正 `csLess` 中 `cs2.Name` 误用（`witness.go:241,252`）。
- 选择 `rank[0]` 而非依赖 `SliceStable` 的相等置换；这样同一输入在任何 Go 版本、任何 map 迭代序下结果一致，且平局偏向"入口更典型、用户边界更靠近 sink、坐标更靠前、签名更小"的栈——在本次夹具上会把 tie 从偶然的 `PathB`（后发现）改为可解释的 `PathA`（位置/签名更小的最早路径）。
- 位置键只作确定性 tiebreak，不要用"行号越小越好"表达质量；真正的定位价值由 `RootKind/BoundaryHops` 表达。
- 为选择结果加一个**算法版本/排名摘要**（如 `Config` 或 Finding 上的 `witness_version`/`rank`），便于下游识别输出变化；黄金文件更新应只影响真正的平局场景（multientry 的 `Parse` 有唯一最短路径，不受影响）。

### R2. 让动态调用的可信度进入排名并对用户可见

- 在 `CallSite`（`vulncheck.go:97-112`）上补充分析期信息，例如 `Dynamic bool`（等价现有 `!Resolved` 的明确化）与 `CalleeCount int`（该调用站点在最终 CG 中的出边目标数；VTA 收敛后为 1 最可信，CHA 多实现时 >1）。这些在 `vulnCallGraph` 构造 `CallSite` 时可从对应 `callgraph.Edge.Site` 的出边统计（注意同一 `Site` 会为每个 callee 各建一个 `CallSite`，应按 `Site` 去重统计或把属性挂在站点级）。
- `weight` 细化为分级代价：静态边 0；动态且单目标 1；动态多目标/仅 CHA  2（或保留计数但排序键用 `(dynamicCount, fanoutSum)`）。这与"越少动态站点越易懂"的初衷一致，同时避免把高置信接口调用与过近似 fan-out 等同。
- 协议与渲染暴露该信息：在 `govulncheck.Frame` 增加可选的边标注（线序中 `Trace[k]` 的 `Position` 对应它到 `Trace[k-1]` 的调用边，可加 `Call *CallInfo{Kind:"static"|"dynamic", Resolved bool, Targets int}`）；文本 verbose 在对应帧后追加 ` [dynamic dispatch, N targets]`，默认 compact 可在符号后加轻量标记；SARIF 在 `Stack.Frame`/`ThreadFlowLocation` 的 `propertyBag` 写 `govulncheck:dynamicEdge=true` 等（SARIF 结构无需改 schema，`sarif.go` 的结构体加 `Properties map[string]any` 即可）。这直接回应"动态调用可信度如何影响展示"——让影响排名的因素对用户可见、可审计。

### R3. 消除 nil witness：软化兄弟 sink 剪枝 + 兜底

推荐两步走：

- **最小兜底（低风险）**：把 `sourceCallstack` 的候选收集抽成 `collectCandidates(vuln, res, skipSiblings bool)`；第一遍维持现有 `skipSymbols` 行为（保留 `TestSourceUniqueCallStack` 锁定的"唯一栈"偏好）；若候选为空，用 `skipSiblings=false` 重跑一遍，保证每个 `CallSink != nil` 的可达 vuln 都能返回栈（可能穿过兄弟 sink）。同时在 `emitCallFindings` 对仍为 nil 的情况防御性发出**单帧 sink trace**（`CallStack{{Function: vuln.CallSink}}`，带符号声明位置，与 binary 单帧同形但有坐标），并可在 Finding 上标注 `witness_incomplete=true`。
- **原则性改进**：把 `skipSymbols` 从"硬剪枝"改为排名惩罚——允许穿过兄弟 sink 的栈进入候选，但在 R1 的 rank 中加 `SiblingSinkHops` 代价（每穿过一个同 OSV 兄弟 sink 加分），使"不重复经过兄弟漏洞符号"成为软偏好而非证据黑洞。这样 `ChainInner` 这类符号会拿到 `main → ChainOuter → ChainInner` 的完整栈（正是修复定位最需要的链），而 `TestSourceUniqueCallStack` 的预期会相应更新为"首选仍是不穿兄弟的短栈；无替代时返回穿兄弟的栈"。
- 分类与退出信号改为以可达性集合为准：文本 `Flush` 的 code-3 判定、SARIF `level()`/`resultMessage` 应基于 `Result.Vulns`（或 Finding 中带 `witness` 状态的 call-level 事实），而不是"是否恰好存在一条选中栈"。最低限度也要保证 R3 兜底后每个可达 vuln 都有 call-level Finding，使现有判定不再落空。

### R4. 输出 Top-K 候选栈，而不是只给一条

协议与各 handler 已预留多 trace 能力（`govulncheck.go:129-131`；SARIF `CodeFlow.ThreadFlows` 天然是集合，`handler.go:337-343` 按 sink Frame 分组 append；文本 `traces()` 本就遍历多个 compact 并编号）。建议：

- `sourceCallstacks` 改为返回 `map[*Vuln][]CallStack`（或在 `CallStack` 选择器内返回排名后的 Top-K，K 可配置，默认 3），候选去重键为规范化边签名；`emitCallFindings` 为每条栈发一个 Finding（可加 `TraceRank`/`TraceCount` 或在 OSV 分组中表达"共 N 条示例"）。
- 格式侧补全同符号多栈的确定性排序：文本 `traces` 的排序键从仅 sink 短符号改为 `(sinkSymbol, 完整栈签名)`；SARIF `stacks` 排序 message 相同时以帧签名兜底，`codeFlows` 已按 sink Frame 分组、组内 threadFlow 按排名序；JSON 维持流序不保证但建议按 `(OSV, sink, rank)` 顺序发射以利于流式消费。
- 默认文本可只展示排名第一的 compact，追加 `(另有 K-1 条示例路径，-show traces 查看全部)`；`-show traces` 展开 Top-K 全帧。这样既保持默认输出简洁，又不丢失替代定位路径。

### R5. 统一文本与 SARIF 的证据口径与锚点

- 共用一个"展示投影"函数：让文本 compact 散文与 SARIF codeFlow 都基于同一个 `traces.Compact` 结果和同一套帧渲染策略；要么文本散文也输出 compact 的全部帧坐标（至少在 `-show traces` 下与 SARIF `stacks` 等价），要么删除/落实 `sarif/handler.go:369-370` 的 TODO 并在文档中写明 codeFlow 是 compact 全集、文本一行摘要进一步折叠。
- SARIF 增加定位锚点：把用户模块边界调用点（compact 末帧/锚点帧的 `Position`，即文本摘要行首坐标）设为 `Result.PrimaryLocation` 或加入 `Result.RelatedLocations`；保留 `go.mod:1` 作为 `Locations[0]` 的模块级归属。这样代码扫描平台在不解析 stack 的情况下也能把告警锚到可修复行。
- 为跨格式等价性加**契约测试**：用同一内存 DB + packagestest 夹具跑一次 `Source`，分别收集 JSON Finding、文本 `-show traces` 输出、SARIF `stacks[].frames`/`codeFlows`，断言：(a) JSON 每条 call Finding 的 Trace 帧序列 == 文本 full 渲染的帧序列 == SARIF 对应 stack 帧（符号、文件、行、列、顺序反转关系）；(b) SARIF codeFlow 帧序列 == `traces.Compact(JSON Trace)`；(c) 三种格式对同一夹具选中的栈签名一致。本次排查的三个场景（等长 tie、动态派发、兄弟链）可直接固化为该测试的夹具。

### R6. 锁定稳定性的回归与工程约束

- 新增 witness 选择单测：合成等长等权多路径（带完整 `token.Position`）断言 R1 排名结果；`-count=100` 重复 `sourceCallstacks` 断言选中签名不变；构造兄弟链断言 R3 兜底非空且内层符号有 Finding；对新排名比较器做严格弱序性质检查（或直接断言"排序结果等于按规范键排序"）。
- 保持"map 迭代不影响选择"的边界：选择算法内部只用 map 做成员/去重，排序全部走位置/签名键；`emitCallFindings` 的 map 范围只影响流顺序，所有落盘格式必须自行全键排序。
- 本次运行的既有测试基线：`go test ./internal/vulncheck/ ./internal/traces/ ./internal/sarif/ ./internal/scan/` 全部通过（含 `TestSourceCallstacks`、`TestSourceUniqueCallStack`、`TestInits`、`TestCompact`、SARIF/文本 golden）；任何 R1/R3 改动后需更新 `cmd/govulncheck/testdata` 中受平局/兄弟剪枝影响的 `.ct` golden，并跑 `go test ./cmd/govulncheck/...` 集成测试。

### 落地顺序建议

1. **先做 R3 兜底 + R1 全序比较器 + R6 测试**：改动集中在 `witness.go`，风险小、直接消除"证据缺失"和"偶然平局"，输出变化可由 golden 显式审查。
2. **再做 R2 动态标注与 R5 格式对齐**：涉及 `govulncheck.Frame` 协议与三个 handler，需要兼容旧消费方（新字段 omitempty，不破坏 `ProtocolVersion`）。
3. **最后做 R4 Top-K**：协议与 handler 已预留，主要是选择器返回结构与各格式排序/编号的联动。

---

## 5. 本次排查的验证记录（实验设计与观测）

为避免只凭代码推断，排查中在 `internal/vulncheck` 下临时加入两个 `_test.go` 探针（验证后已删除，工作区恢复为仅新增本文档）：

1. **排序语义探针**：复现 witness 比较器在全等权输入上的 `SliceStable` 行为（n=2/3/5/21 均完全反序）；在合成双路径图上 200 次调用 `sourceCallstack`，平局选择分布 `map[ExportedEntry->B->S:200]`。
2. **剪枝饥饿探针**：合成 `entry → S2(同 OSV 兄弟 sink) → S1` 图，`sourceCallstacks` 返回 `stacks[S1]==nil`，打印 `CONFIRMED`。
3. **端到端夹具探针**：用 `packagestest.Modules` 生成 `example.com/app`（主程序）与 `example.com/vulnlib@v1.0.0`（本地 file proxy + 真实 go list/SSA/VTA 管线），用 `client.NewInMemoryClient` 注入两个 OSV（`GO-SCRATCH-0001`：符号 `VulnFunc`、`VulnDoer.Do`；`GO-SCRATCH-0002`：符号 `ChainOuter`、`ChainInner`），分别接 `govulncheck.NewJSONHandler`、`scan.NewTextHandler`（默认与 `-show traces` 两种）、`sarif.NewHandler` 跑真实 `vulncheck.Source`，产物写入 `.probe-out/` 并解析。

关键观测（`go test -count=8` 重复，24 条 call finding 日志 = 每轮 3 条）：

| 场景 | 期望/机制 | 实际选中（8/8 稳定） |
|---|---|---|
| 等长静态 tie：`main` 第 9 行 `PathA()`、第 10 行 `PathB()`，二者均直接调 `VulnFunc` | 长度=3、weight=0 相等；旧比较器反转 → 后发现的 PathB | `main@main.go:10:12 → PathB@vuln.go:8:24 → VulnFunc@vuln.go:4:6`；`PathA` 0 次 |
| 动态接口：`main` 传 `VulnDoer{}` 给 `Run(d Doer)`，`Run` 内 `d.Do()` | VTA 解析到 `VulnDoer.Do`；该边 `Resolved=false`，weight=1；输出无动态标记 | `main@main.go:14:10 → Run@vuln.go:23:24 → VulnDoer.Do@vuln.go:20:17`，JSON/文本/SARIF 均无 dynamic 标注 |
| 兄弟链：`main → ChainOuter → ChainInner`，两符号同 OSV/包 | Inner 选栈被 skipSymbols 剪枝 → nil；Outer 正常 | 仅 `main@main.go:17:17 → ChainOuter@vuln.go:27:6`（GO-SCRATCH-0002 每轮 1 条 call finding）；`ChainInner` 0 次、无任何格式 trace |
| 格式一致性 | 同一 Trace 三投影 | JSON trace 帧 == 文本 full 帧 == SARIF `stacks` 帧；SARIF codeFlow 为对应 `Compact`（动态/tie 均为 3 帧全保留；兄弟链 2 帧）；SARIF Result 锚点均为 `go.mod:1` |

既有测试基线（探针存在期间与删除后均验证）：`go test ./internal/vulncheck/ ./internal/traces/ ./internal/sarif/ ./internal/scan/` 全部 `ok`；`TestSourceCallstacks`、`TestSourceUniqueCallStack`、`TestInits`、`TestCompact`、scan/sarif golden 相关测试通过。

---

## 6. 关键代码位置索引

| 主题 | 位置 |
|---|---|
| 代表栈入口与并发 | `internal/vulncheck/witness.go:47-68` |
| 选栈主算法（BFS/候选/排序/weight） | `internal/vulncheck/witness.go:73-223` |
| 兄弟 sink 去重 | `internal/vulncheck/witness.go:101-107, 124-126` |
| 非全序平局比较器 | `internal/vulncheck/witness.go:150-161` |
| 调用点/函数确定性排序（含 csLess 笔误） | `internal/vulncheck/witness.go:168-297` |
| init 位置修补 | `internal/vulncheck/witness.go:299-393` |
| 二进制单帧栈与符号去重 | `internal/vulncheck/witness.go:396-449` |
| 调用图构建（CHA+VTA×2） | `internal/vulncheck/utils.go:63-89` |
| `Resolved` 定义（StaticCallee） | `internal/vulncheck/utils.go:200-205` |
| 入口点定义 | `internal/vulncheck/entries.go:19-56` |
| 可达性双向切片交集 | `internal/vulncheck/source.go:151-183` |
| FuncNode/CallSite 图转换 | `internal/vulncheck/source.go:225-276` |
| Finding 发射与 nil 跳过 | `internal/vulncheck/emit.go:61-82` |
| Trace 反转与位置语义 | `internal/vulncheck/emit.go:87-151` |
| 协议 Frame/Finding 契约 | `internal/govulncheck/govulncheck.go:124-198` |
| 文本 trace 渲染与压缩分支 | `internal/scan/text.go:341-406` |
| 文本 compact 散文 | `internal/scan/template.go:195-234` |
| Compact 模块边界裁剪 | `internal/traces/traces.go:16-46` |
| 文本分类与退出码 3 | `internal/scan/template.go:79-104`；`internal/scan/text.go:66-88`；`internal/scan/errors.go:13-17` |
| SARIF 聚合/分级 | `internal/sarif/handler.go:61-108, 208-272` |
| SARIF stacks（全栈） | `internal/sarif/handler.go:274-327` |
| SARIF codeFlows/threadFlows（Compact + TODO） | `internal/sarif/handler.go:329-399` |
| SARIF go.mod 锚点与 URI 基址 | `internal/sarif/handler.go:176-206, 401-409` |
| `-show` 仅文本限制 | `internal/scan/flags.go:106-109` |
| 官方限制声明（保守动态分析/reflect/二进制） | `cmd/govulncheck/doc.go:75-100` |
| 最短路径黄金证据 | `cmd/govulncheck/testdata/common/testfiles/source-call/source_multientry_text.ct:15-57`；`source_call_text.ct:13-65`；`source_call_sarif.ct:152-353` |
