# Source 扫描完整性：govulncheck 失败传播排查报告

> 范围：`golang.org/x/vuln`（本仓库，module `golang.org/x/vuln`，构建于 go1.26）。
> 关注点：**source 模式下"扫描未完成"与"扫描完成且无漏洞"必须可严格区分**。
> 结论基于源码走查与本机实测（`go build` 出的 govulncheck + 仓库自带本地漏洞库
> `cmd/govulncheck/testdata/common/vulndb-v1`），关键现象均附复现命令与代码位置。

---

## 0. 结论摘要（TL;DR）

1. govulncheck 的**退出码是区分"未完成"与"干净"的唯一可靠信号**：JSON 协议本身
   没有任何"扫描状态/完整性"字段，失败时 stdout 仍可能留下一段**结构合法、但只含
   `config`（或 `config`+`SBOM`+`progress`）而无 `finding` 的流**——与"真干净"的流
   形态几乎相同。只解析 stdout、不检查进程退出码/`Wait()` error 的自动化审计会把
   失败误判为"无漏洞"。
2. 发现一个**会产生虚假干净结论甚至直接崩溃的真实缺陷**：symbol 层级 SSA/调用图
   构建失败时，`internal/vulncheck/source.go:104-107` 把 `buildErr` 丢弃，返回
   `(nil, nil)`。经实测，这会导致
   - 库 API 调用方拿到 **nil result + nil error**，symbol 级发现被静默吞掉（假干净）；
   - 经公开入口 `vulncheck.Source` 继续执行时在 `witness.go:53` **nil 指针 panic**，
     整个进程以退出码 2 崩溃（已用 `scan.Command` + 超时 context 端到端复现）。
3. 建议的核心原则：**失败必须 fail-closed**。任何阶段报错都不得产出"干净"语义；
   已经流式发出的 module/package 级发现可作为**降级证据保留**，但必须同时给出
   非成功退出码/错误，并把结论标注为"不完整"。下文给出兼容现有退出码与 JSON
   协议 v1.0.0 的具体改法。

---

## 1. 背景：两种"无漏洞"的语义与判定信号

### 1.1 退出码契约（`internal/scan/errors.go`、`cmd/govulncheck/main.go`）

| 退出码 | 含义 | 产生位置 |
|---|---|---|
| 0 | 成功完成，且 text 模式下无命中；help；**json/sarif/openvex 模式下即使有漏洞也为 0** | `main.go:39`，doc.go「Exit codes」 |
| 1 | 运行期失败（加载、取库、解析、I/O 等普通 error，未实现 `ExitCode()`） | `main.go:42` 兜底 |
| 2 | 用法/参数错误（`errUsage`、`errNoPatterns`、`errNoPackagesMatched` 等） | `errors.go:26-38` |
| 3 | text 模式发现漏洞（`errVulnerabilitiesFound`，仅 `TextHandler.Flush` 返回） | `errors.go:17`、`text.go:80-85` |

要点：

- `main.go:28-40` 用 `errors.As(err, &e)` 提取 `ExitCode()`。`fmt.Errorf("...: %w", err)`
  包装不破坏该接口（实测 `errNoGoMod` 经 `derrors.Wrap` 包装后仍退出 1 之外的正确码，
  用法类错误仍为 2）。
- **JSON/SARIF/OpenVEX 模式下"有漏洞"不体现为退出码 3**（doc.go 明确，实测 json 命中时
  退出 0）。因此对这些格式，消费方**不能**用退出码判断有无漏洞，只能解析流内容；
  但**必须**用退出码判断扫描是否完整。
- `scan.Command`（`scan/scan.go:103-109`）的 `Wait()` 返回同一错误对象，库调用方
  与 CLI 看到的语义一致。

### 1.2 JSON 协议没有"完整性"字段

`internal/govulncheck/govulncheck.go` 的 `Message` 只有五类：
`config / progress / SBOM / osv / finding`。没有任何 `status`、`error`、`done`、
`summary` 之类的终结消息。`Progress` 文档明确"informational only"，可被整体忽略
（`govulncheck.go:112-122`）。因此：

- 一条流是否"正常跑完"，**协议层无法自证**；
- "真干净"= 完整流中没有 `finding`；"失败"= 进程非零退出 + stderr 文本。两者在
  stdout 上可能字节数不同但消息类型同构。

实测对比（同一本地库）：

| 场景 | stdout 中的消息 | 退出码 |
|---|---|---|
| 真干净模块 `novuln` | `config` + `SBOM` + 2×`progress`，无 finding | 0 |
| 包加载失败（非法 pattern） | 仅 `config` | 1 |
| 取库失败（损坏的 modules 索引） | `config` + `SBOM` + `progress` | 1 |
| query 模式取库失败 | `config` + `progress` | 1 |
| 命中漏洞 | 上述 + 14×`osv` + 9×`finding` | text=3 / json=0 |

> 复现：
> ```
> DB=file://$PWD/cmd/govulncheck/testdata/common/vulndb-v1
> MOD=$PWD/cmd/govulncheck/testdata/common/modules/vuln
> go build -o /tmp/gvc ./cmd/govulncheck
> /tmp/gvc -db "$DB" -format json -C "$MOD" blah          # 加载失败：只有 config，exit 1
> cp -r "$DB" /tmp/baddb && echo 'not-json{' > /tmp/baddb/index/modules.json
> /tmp/gvc -db file:///tmp/baddb -format json -C "$MOD" ./...   # 取库失败：config+SBOM+progress，exit 1
> ```

### 1.3 三种输出 handler 的失败可见性不同

- **JSON（流式，`jsonhandler.go`）**：每条消息立即 `Encode`。失败时已写出的部分留在
  stdout，错误只走 stderr + 退出码。无 `Flush`，不会补任何终结标记。
- **Text（缓冲，`text.go`）**：`Finding` 先累积，结尾 `Flush()` 才统一打印。任何阶段
  返回 error 时 `RunGovulncheck` 直接 `return err`（`run.go:78-80`），**不会调用
  Flush**，因此 text 模式失败时 stdout 通常为空、只有 stderr——天然不易被误读为干净。
  "No vulnerabilities found." 仅在 `Flush` 成功且 `len(findings)==0` 时打印
  （`text.go:70-71`）。
- **SARIF / OpenVEX（非流式，`sarif/handler.go`、`openvex/handler.go`）**：只在
  `Flush()` 一次性序列化。失败发生在 Flush 之前 → **stdout 0 字节**（实测两种格式在
  加载/取库失败时均无输出，exit 1）。这是最安全的形态：不会产生半成品"干净报告"。

---

## 2. source 模式失败传播全链路排查

调用链：
`main → scan.RunGovulncheck(internal/scan/run.go) → runSource(internal/scan/source.go)
→ PackageGraph.LoadPackagesAndMods(internal/vulncheck/packages.go)
→ vulncheck.Source → source(internal/vulncheck/source.go)
→ FetchVulnerabilities / buildSSA / callGraph → emit*Findings(handler)`

### 2.1 阶段 A：构建配置与前置校验（在任何输出之前/之后）

| 失败点 | 代码位置 | 错误形态 / 退出码 | 已产生的有效证据 |
|---|---|---|---|
| flag 解析、`-scan/-mode/-format` 非法、模式间冲突 | `flags.go:66-83`、`validateConfig` | `errUsage`，**2** | 无（Config 尚未发出） |
| 漏洞库 client 创建失败（URL scheme 不支持、HTTP HEAD 探活失败、本地目录不存在、schema 无法识别） | `run.go:33-36`、`client.go:46-106` | 普通 error，**1**，包装为 `creating client: ...` | 无（Config 尚未发出）。实测坏 URL 返回 `unrecognized vulndb format`，exit 1 |
| source 模式无 pattern 且层级需要包 | `source.go:26-28` | `errNoPatterns`，**2** | 无 |
| 无 `go.mod`（`go env GOMOD` 为空或 `/dev/null`） | `source.go:29-31`、`util.go:52-60` | `errNoGoMod`，**1** | 无（实测 json 下 stdout 0 字节） |
| `-version` 提前返回 | `run.go:57-61` | 0，正常 | 只有 Config |

注意 `prepareConfig`（`run.go:84-106`）里两处失败被**静默吞掉**，但只影响信息字段、
不影响完整性判定：

- `go env GOVERSION` 失败 → `cfg.GoVersion` 留空（stdlib 模块版本退化，可能漏报 stdlib 漏洞）；
- `client.LastModifiedTime` 失败 → `DBLastModified` 为 nil（JSON 中 `db_last_modified` 省略）。

这两处不返回错误，消费方无法从输出得知 Go 版本/库时间戳缺失，属于**静默的精度降级**，
应在报告中提示。

### 2.2 阶段 B：包加载 `LoadPackagesAndMods`（`packages.go:199-227`）

两类错误：

1. `packages.Load` 自身返回 error（go 命令无法启动等）→ 直接返回；
2. 加载成功但某些包带 `packages.Package.Errors`（语法错、缺失依赖、build tag 不匹配、
   版本不兼容等）→ 聚合成 `packageError`（`packages.go:240-254`）。

**关键行为（`packages.go:210-226`）：即使 `perrs` 非空，代码仍执行 `g.AddPackages(pkgs...)`
把（可能不完整的）包图加入 graph，然后才返回 error。** 但 `runSource` 收到 error 后
立即 `return fmt.Errorf("loading packages: %w", err)`（`source.go:38-43`），**不会进入
vulncheck.Source**，所以这些部分包图不会变成 finding。Go 版本不匹配时改包装为
`errGoVersionMismatch`（`source.go:39-41`、`errors.go:42-44,74-79`）。

实测：

- 非法 pattern → exit 1，JSON 流仅含 `config`；
- 模块内一个包语法错误 → 整个 `./...` 扫描 exit 1，**同模块内其他健康包也不会被分析**
  （fail-closed，但粒度是"全有或全无"，没有按包降级）；
- pattern 匹配不到任何包 → 在加载之后由 `source.go:45-47` 转成 `errNoPackagesMatched`，
  **exit 2**（归类为用法错误而非运行失败）。

**此阶段任何 finding 都尚未发出，失败结论安全（不会假干净）**；但 JSON 消费方若忽略
退出码，仅看到"一段没有 finding 的合法流"，仍会误判。

### 2.3 阶段 C：漏洞库查询 `FetchVulnerabilities`（`fetch.go`、`client/client.go`）

- `Client.ByModules` 先拉 `index/modules.json`（`moduleMetas`），再用 errgroup（并发上限
  10）逐模块拉 OSV。**任一请求失败 → 整体返回 error**（`client.go:199-201`），
  `FetchVulnerabilities` 包装为 `fetching vulnerabilities: ...`（`fetch.go:28-30`）。
- 失败时机决定已输出内容：`source()` 先 `handler.SBOM`、再 `Progress(fetching...)`，
  然后才 fetch（`vulncheck/source.go:60-71`）。因此 fetch 失败时 stdout **已有
  config+SBOM+progress**（实测损坏索引库即如此），但还没有任何 `osv`/`finding`。
- HTTP source 对非 200 直接报错、无重试、无离线缓存回退（`client/source.go:59-61`）。
- 该 error 一路冒泡到 `run.go:78` 返回，exit 1。**无假干净风险，但有"部分流误读"风险。**
- `query` 模式同理（`query.go:33-36`），实测坏库时 stdout 有 config+progress，exit 1。

### 2.4 阶段 D：漏洞过滤与分级发射（`vulncheck.go`、`emit.go`、`source.go:73-102`）

成功取库后，`source()` 按层级**由粗到细**流式发射，且每一步都可能提前返回：

1. `emitOSVs`：原始 OSV（未按版本过滤）；
2. `affectingVulnerabilities`：按模块版本/平台/withdrawn 过滤；`affected()` 对版本为
   `""` 或 `"(devel)"` 的模块**返回 false**（`vulncheck.go:194-204`）——即无版本信息的
   依赖**静默不报**（有意为之，防误报，但审计侧应知道这是"未知=不报"而非"确认无漏洞"）；
3. `emitModuleFindings`：module 级（required）发现；
   - 若层级是 module（`!WantPackages()`）或无受影响漏洞 → 立即 `return &Result{}, nil`
     （`source.go:87-89`）；
4. `emitPackageFindings`：package 级（imported）发现；
   - 若非 symbol 层级或无 imported 漏洞 → `return &Result{Vulns: impVulns}, nil`
     （`source.go:100-102`）；
5. 仅 symbol 层级且存在 imported 漏洞时，才 `wg.Wait()` 等待 SSA/调用图，计算 called 符号。

含义：**module/package 级发现先于、且独立于 symbol 级分析落盘**。这构成了"symbol 分析
失败时保留粗粒度证据"的事实基础（见第 4 节建议）。

### 2.5 阶段 E：SSA / 调用图构建 —— 发现真实缺陷（`source.go:43-58, 104-110`）

symbol 层级时，SSA 与调用图在后台 goroutine 中构建，主流程并行取库：

```go
var (
    wg       sync.WaitGroup // guards entries, cg, and buildErr
    entries  []*ssa.Function
    cg       *callgraph.Graph
    buildErr error
)
if cfg.ScanLevel.WantSymbols() {
    ...
    go func() {
        defer wg.Done()
        prog, ssaPkgs := buildSSA(graph.TopPkgs(), fset)
        entries = entryPoints(ssaPkgs)
        cg, buildErr = callGraph(ctx, prog, entries)   // 仅 ctx 取消会返回 error
    }()
}
```

`callGraph`（`utils.go:63-89`）只在三处 `ctx.Err()` 检查处返回非空错误（context 取消/
超时）；`buildSSA` 本身不返回 error（类型检查问题理论上已在阶段 B 拦截）。

缺陷代码：

```go
wg.Wait() // wait for build to finish
if buildErr != nil {
    return nil, err          // BUG：此处的 err 是外层命名返回值，来自第 68 行 FetchVulnerabilities，
}                            // 走到这里时它必然为 nil；buildErr 被丢弃
```

实测（在 `internal/vulncheck` 内加临时测试，用预取消/在 SBOM 处取消的 context 触发，
测后已删除）：

- `source()` 返回 **`result=<nil>, err=<nil>`**，而此时 mock handler 已收到
  **3 条 module/package 级 finding** —— symbol（call）级发现被静默吞掉，函数却报告成功；
- 公开包装 `Source`（`source.go:20-30`）拿到 nil `vr` 后调用
  `emitCallFindings(handler, sourceCallstacks(vr))`，`sourceCallstacks(nil)` 在
  `witness.go:53` 解引用 `res.Vulns` → **nil pointer dereference panic**。

端到端复现（库 API，`scan.Command` + `context.WithTimeout`）：进程打印 SIGSEGV 堆栈、
**以退出码 2 崩溃**；由于 panic 发生在 `Cmd.scan` goroutine 且输出在内存 buffer，
`Wait()` 根本来不及返回，部分 JSON 也随之丢失。CLI 二进制被外部 `timeout` 杀时则是
SIGTERM、退出 124，留下不含 finding 的部分流。

> 触发条件现实存在：自动化审计常见的整体超时、上层请求取消、对大型模块做 SSA/VTA
> （x/tools/go/ssa 内存消耗大，见 `main_test.go:100-112` 注释）时 OOM 被调度器杀掉等。
> 这不是纯理论路径。

附带问题：`source.go:50` `graph.TopPkgs()[0]` 在顶层包为空时也会 panic，不过
`runSource:45-47` 的 `errNoPackagesMatched` 已在前面拦截，正常 CLI 路径到不了；库直接
调用 `vulncheck.Source` 则无此保护。

### 2.6 阶段 F：输出与终结

- 所有 handler 方法返回的 error（例如 stdout 管道 EPIPE、`validateFindings` 协议校验
  失败，`util.go:17-40`）都会中断扫描并冒泡为 exit 1。实测向已关闭管道输出 text 时
  退出 141（SIGPIPE，shell 层面）。
- `convert` 模式（`run.go:75-76` → `HandleJSON`）：输入流 JSON 截断/非法时返回 error，
  exit 1，但 stdout 已写出被成功解码的前若干消息（实测截断输入下 stdout 有 288 字节
  config）。**convert 同样依赖退出码区分"转换完整"与"输入残缺"。**
- binary 模式的对比（`vulncheck/binary.go`）：剥离符号的二进制不会报错，而是**显式
  降级**到 module 级精度（`binary.go:107-111`，doc.go「Limitations」）；GOOS/GOARCH
  缺失、go1.18 前老二进制都发 `Progress` 警告。这是仓库内"降级但不假装完整"的正面范例，
  source 模式的 symbol 失败处理应向其看齐。

---

## 3. 问题一：错误发生时，哪些结果仍可作为有效证据？

按"证据产生阶段是否已成功完成"划分，而不是按最终退出码一刀切。

### 3.1 证据有效性矩阵（source 模式）

| 失败阶段 | 已发出的消息 | 可保留的有效证据 | 必须否决/存疑的结论 |
|---|---|---|---|
| A 配置/校验/client 创建 | 无（或仅 Config） | 无扫描证据；Config 可证明"尝试过的参数" | 任何干净/有漏洞结论 |
| B 包加载 | 仅 Config（JSON） | Config；**SBOM 尚未发出**，模块清单不可信 | 全部结论（部分包图未参与分析） |
| C 取库 | Config + SBOM + Progress | **SBOM 可信**：它由已加载的包图生成（`packages.go:256-311`），可作为"本次实际纳入分析的模块/根包/Go 版本"清单 | 漏洞有无结论（OSV 未取全，未知≠无） |
| D 过滤/发射途中 | 上述 + 部分 `osv`/module/package `finding` | **已发出的每条 finding 自身有效**：module 级只依赖模块版本与 OSV，package 级只依赖导入图，均不依赖 SSA | 仅能否决 symbol 级（called）结论；不得声称"无 called 漏洞" |
| E SSA/调用图（当前实现） | 上述 + module/package finding，**无 call finding** | module/package 级发现有效（实测已在 handler 中）；SBOM 有效 | **symbol 级"无漏洞"结论**（当前实现反而返回 nil/崩溃，最危险） |
| F 输出/convert | 任意前缀 | 已落盘且协议合法的消息逐条有效 | 流的完备性（有无遗漏消息不可知） |

### 3.2 扫描层级与工具链选择如何改变可保留范围

层级决定"需要哪条工具链管道"，管道越重，失败面越大、可保留的上游证据越多：

- **module 级（`-scan module`）**：只需 `packages.Load` 的 module 元数据
  （`addLoadMode` 不加 NeedSyntax/NeedTypes/NeedTypesInfo，`packages.go:229-238`）+
  取库。不构建 SSA、不做调用图。失败面最小；只要到了 `emitModuleFindings`，结论完整。
  适合作为高噪声环境（大型仓库、工具链不稳）下的**兜底层级**。
- **package 级（`-scan package`）**：需要导入图（NeedDeps/NeedImports），不需要类型
  检查与 SSA。能保留"imported 但未证明 called"的发现；语义上本就是"may be affected"
  （`text.go:418`），天然是保守结论。
- **symbol 级（默认）**：额外需要完整类型检查 + `buildSSA` + CHA/VTA 调用图
  （`utils.go:30-89`），最重、最慢、最吃内存，也是唯一会触发 2.5 缺陷的层级。
  它的否定结论（"没有 called 漏洞"）证据强度最高，因此**最不能容忍静默失败**。
- **工具链耦合点**：source 模式多次直接 `exec.Command("go", ...)`（`util.go:53`
  GOMOD、`packages.go:37` GOROOT、`run.go:95` GOVERSION）。PATH 上 go 缺失/版本错配会
  在不同阶段报错；Go 版本错配有专门提示（`errGoVersionMismatch`），但 `go env` 静默
  失败只造成字段空缺（见 2.1）。binary 模式完全不依赖 go 工具链，只解析二进制内的
  buildinfo/符号表，因此"工具链不可用但产物可拿到"时，binary 模式是可行的替代证据来源
  （精度更低，且剥离二进制只到 module 级）。

**判定准则**：一条发现只要其依赖的上游阶段全部成功，就是有效证据；一个"无漏洞"结论
只有在其声明层级所需的**全部**阶段成功时才成立。symbol 级的干净结论不能建立在
module/package 级成功之上。

---

## 4. 问题二：保留有效发现、杜绝虚假干净的处理建议

分三层：**立即修复的缺陷**、**协议/退出码兼容的增强**、**自动化审计侧的防御规则**。

### 4.1 立即修复：不得丢弃 `buildErr`（fail-closed，最小改动）

`internal/vulncheck/source.go:104-107` 改为返回真实错误，消除 `(nil,nil)` 与下游 panic：

```go
wg.Wait() // wait for build to finish
if buildErr != nil {
    return nil, fmt.Errorf("building call graph: %w", buildErr)
}
```

效果与兼容性：

- 错误经 `vulncheck.Source → runSource（derrors.Wrap 前缀 govulncheck:）→ RunGovulncheck
  → main` 冒泡，成为普通 error → **退出码 1**。不新增退出码、不动 `ExitCode()` 契约，
  既有按 0/非 0 或按 1/2/3 分支的调用方行为保持一致（原来崩溃是 2、假干净是 0，修复后
  统一为"运行失败 1"，语义更正确）。
- 修复前已通过 handler 发出的 module/package 级消息**仍在流中**（JSON 已落盘、
  text 因缓冲未落盘——见 4.3），消费方可作为降级证据读取，但退出码 1 明确告知"不完整"。
- 建议同时防御性处理 `Source` 对 nil result 的解引用，并对 `TopPkgs()[0]` 加空检查，
  避免库直调路径的 panic。
- 应补回归测试：用可取消 context 驱动 `source()`/`Source()`，断言
  `err != nil` 且已发射的 module/package finding 仍被保留（本文的临时复现测试可直接
  转为正式用例，放入 `internal/vulncheck/source_test.go`）。

### 4.2 保留粗粒度发现：symbol 失败时显式降级，而非全损

在修复 4.1 的基础上，可选地把"symbol 分析失败"做成与 binary 剥离场景一致的**显式降级**：

- 方案 A（推荐，改动小）：保持 fail-closed 返回错误，但确保错误发生前
  `emitModuleFindings`/`emitPackageFindings` 已完成（当前代码顺序已满足），并通过
  `handler.Progress` 发一条明确的降级告警，例如
  `"warning: symbol-level call graph analysis failed (%v); module/package findings remain valid but call-level coverage is incomplete"`。
  Progress 是协议已有消息，**不破坏 v1.0.0 协议**；老消费方忽略它也不受影响，新消费方可
  据此标注"部分覆盖"。
- 方案 B（更彻底，需协议演进）：在 JSON 协议新增可选的终结消息（如
  `Message.Status{level: "complete"|"degraded"|"failed", reason, completed_stages}`）。
  因字段 `omitempty` 且为新增消息，旧解析器会忽略未知消息，**向后兼容**；新解析器获得
  不依赖进程退出码的完整性自描述能力（弥补 1.2 的根本缺口）。这需要同步升级
  `ProtocolVersion`（次版本）并在 doc.go 说明，适合作为中期改进，不阻塞 4.1。
- 不建议的做法：自动把 symbol 级偷偷改成 package 级重试并返回退出码 0——这会改变用户
  请求的扫描层级、静默改变结论语义。任何降级都必须可见（告警/状态/非零退出）。

### 4.3 让 text 模式的部分证据也可见（可选增强）

当前 text 模式失败时 `Flush` 不执行，已发现的漏洞全部不显示（只有 stderr）。这很安全但
丢失了 4.2 想保留的粗粒度证据。可考虑在错误路径上增加一个"失败前摘要"输出（明确冠以
`Incomplete scan — partial results:` 前缀），并维持非零退出码。优先级低于 4.1/4.2，
因为 JSON 才是自动化审计的主格式。

### 4.4 退出码与协议兼容边界（不要破坏的东西）

- 维持现有 0/1/2/3 语义与 `ExitCode()` 接口；`fmt.Errorf("%w")` 包装已被 `errors.As`
  正确穿透，新增错误信息文本即可，不要新造退出码（3 仅 text 命中、JSON 命中仍为 0 的
  规则也不要动，doc.go 已承诺）。
- JSON/SARIF/OpenVEX 命中漏洞退出 0 的行为保留；完整性一律由"非 0 即不完整"表达。
- SARIF/OpenVEX 当前"失败即 0 字节"的行为应**保持**（最不容易被误读），不要在失败时
  强行写出一份空 results 的报告——空 results 的 SARIF 在很多平台语义就是"通过"。
- 任何新增 JSON 字段/消息坚持 `omitempty` + 可选，保证旧版 govulncheck 产出能被新消费方
  读、新版产出能被旧消费方安全忽略。

### 4.5 自动化审计编排侧的防御规则（在工具升级前后都应落地）

1. **退出码/`Wait()` error 是完整性的唯一硬信号，必须检查。** 解析 JSON 流的同时记录
   进程退出码：只有退出 0 才允许得出"无漏洞"结论；非 0 一律标记 `inconclusive/failed`，
   无论 stdout 里有没有 finding。使用 `scan.Command` 的库调用方必须处理 `Wait()` 返回的
   error，且要防御 panic（当前版本 symbol 超时会 panic，建议外层 recover 并按失败处理）。
2. **不要用"流中没有 finding"推断干净。** 用消息类型做完整性侧证：
   - 仅 `config` → 大概率死在加载/建库阶段；
   - 有 `SBOM` 但无 `osv` → 大概率死在取库阶段，SBOM 仍可留作资产清单证据；
   - 有 `finding` 但进程非 0 → 这些 finding 有效，但结论是"至少有这些问题"，不是完整结果。
3. **按层级解释否定结论**：module 级干净只覆盖"依赖版本"；package 级干净仍可能漏 called
   漏洞；只有 symbol 级**完整成功**（退出 0）才能声称"易受攻击符号不可达"。审计策略里
   把"扫描层级 + 完整性状态"作为结论记录的必填字段。
4. **超时/取消要 fail-closed**：给 govulncheck 设超时时，超时杀掉进程后必须把任务判为
   失败/待重试，禁止把部分输出当结果；大型仓库优先用 `-scan module`/`package` 做高频
   兜底、symbol 级做低频深扫，降低 SSA/VTA 管道的失败概率。
5. **环境前置校验**：固定 PATH 上的 go 版本并与构建 govulncheck 的版本对齐（注意
   `errGoVersionMismatch`）；记录 JSON `config.go_version` 与 `db_last_modified`，字段
   缺失即视为精度存疑（对应 2.1 的两处静默吞错）；对 `(devel)`/空版本依赖的"无漏洞"
   结论保持警惕（`affected()` 对未知版本直接不报）。
6. **格式选择**：机器消费优先 JSON（流式、证据分阶段可见）；需要直接喂给 SARIF 平台时
   保留"非 0 退出则拒收该报告"的闸门，因为失败时根本不会产生 SARIF 文档。

---

## 5. 实测证据索引

| 编号 | 现象 | 命令/手段 | 结果 |
|---|---|---|---|
| E1 | text 命中漏洞退出 3，json 命中退出 0 | `/tmp/gvc -db $DB [-format json] -C $MOD ./...` | 3 / 0 |
| E2 | 加载失败：JSON 仅 config，exit 1；stderr 有详情 | 同上加非法 pattern `blah` | stdout 仅 config，exit 1 |
| E3 | 取库失败：JSON 有 config+SBOM+progress，exit 1 | 损坏 `/tmp/baddb/index/modules.json` | 部分流 + exit 1 |
| E4 | client 创建失败早于 Config，stdout 空 | 坏 URL / 不存在的 file 库 | exit 1，0 字节 |
| E5 | 无 go.mod / SARIF、OpenVEX 失败均 0 字节 stdout | 对应模式实测 | exit 1，无半成品报告 |
| E6 | 真干净模块流 = config+SBOM+progress 无 finding | `novuln` 模块 | 与 E3 流形态同构，仅退出码可区分 |
| E7 | **buildErr 被吞**：`source()` 返回 (nil,nil)，已发 3 条粗粒度 finding | 包内测试 + 取消 context（临时，已删除） | 缺陷确认 |
| E8 | **`Source` 端到端 panic**，`scan.Command` 进程 exit 2 | `/tmp/exp/apitest`（超时 context） | SIGSEGV，witness.go:53 |
| E9 | 外部超时杀进程留部分流，exit 124 | `timeout 1 /tmp/gvc ...` | 部分 JSON + 124 |
| E10 | 无匹配 pattern 归用法错误 exit 2；query/convert 失败 exit 1 且带部分 stdout | 对应命令实测 | 与 errors.go 契约一致 |

## 6. 关键代码位置速查

- 退出码定义：`internal/scan/errors.go:13-69`；CLI 映射：`cmd/govulncheck/main.go:27-43`
- 协议消息（无状态字段）：`internal/govulncheck/govulncheck.go:39-50,112-122`
- source 入口与加载失败处理：`internal/scan/source.go:23-49`
- 包加载错误聚合（部分包图仍入图）：`internal/vulncheck/packages.go:199-227,240-254`
- 取库与错误包装：`internal/vulncheck/fetch.go:16-42`、`internal/client/client.go:173-204`
- 分级发射与提前返回：`internal/vulncheck/source.go:60-110`
- **buildErr 缺陷**：`internal/vulncheck/source.go:104-107`；panic 点：`internal/vulncheck/witness.go:47-53`
- 未知版本静默不报：`internal/vulncheck/vulncheck.go:194-204`
- text 缓冲/Flush 与 3 号退出码：`internal/scan/text.go:66-88`；非流式 handler：`internal/sarif/handler.go:112-120`、`internal/openvex/handler.go:132-140`
- binary 模式显式降级范例：`internal/vulncheck/binary.go:107-111`
