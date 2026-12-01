# govulncheck 二进制模式符号证据链分析报告

本文分析 govulncheck 二进制扫描模式中"内联恢复 → 符号身份解释 → 漏洞匹配"的证据链，
解释二进制结论与源码可达结论为何会偏离，并给出各级结论的可信范围与输出建议。

全文贯穿一个核心立场：**"代码被保留"、"符号可辨认"、"实际调用"是三个互相独立的事实**，
govulncheck 二进制模式只能直接观察前两个，第三个是推断出来的，且推断方向是保守的（宁多勿漏）。

---

## 1. 三个事实的分离

| 事实 | 含义 | govulncheck 中的观察点 | 证据强度 |
|---|---|---|---|
| A. 代码被保留 | 函数体（或其内联副本）存在于二进制中，即通过了编译与链接器死代码消除 | pclntab 函数表 + 内联树（`ExtractPackagesAndSymbols`，internal/buildinfo/additions_scan.go:53） | 强：直接来自二进制结构 |
| B. 符号可辨认 | 符号表/pclntab 存在且函数名能解析为漏洞数据库的命名规范 | `parseName`（additions_scan.go:142）、`FuncSymName`（internal/gosym/additions.go:25） | 中：依赖未被 strip、命名约定匹配 |
| C. 实际调用 | 运行时存在从入口到该函数的可达调用路径 | **二进制模式不观察**。源码模式用 cha 调用图（internal/vulncheck/source.go:151 `calledVulnSymbols`） | 二进制模式下为推断，弱 |

证据链的关键设计是：**二进制模式把"符号出现"当作"可能被调用"的代理（proxy）**。
`vulncheck.Binary` 的注释明确写道 "It does not compute call graphs"（internal/vulncheck/binary.go:46-48），
输出的"调用栈"是由 `binaryCallstacks` 伪造的单帧栈（internal/vulncheck/witness.go:395-408）——
栈里只有漏洞符号本身一帧，不含任何真实调用路径。

---

## 2. 代码被保留：符号提取与内联恢复

### 2.1 提取流程

`ExtractPackagesAndSymbols`（additions_scan.go:53）的证据采集顺序：

1. 读 `debug.BuildInfo`：模块列表、版本、Go 版本、GOOS/GOARCH。失败则按"远古二进制"（<go1.18）处理，
   只保留 GoVersion，**只能查标准库漏洞**（additions_scan.go:60-73；警告见 internal/vulncheck/binary.go:83-88）。
2. 按 Go 版本选择函数符号名：`go.func.*`（≤1.19）或 `go:func.*`（≥1.20）（gosym/additions.go:16-36）。
   版本不可读时**乐观假设为新版**——这是一个有意的偏差方向选择。
3. 定位 pclntab：优先 `.gopclntab` section；被部分 strip 时退到 `.data.rel.ro` 内**按魔数启发式扫描**
   （additions_buildinfo.go:73-125，步长 16 字节，代码内 TODO 自述"可能只是运气好"）。
   找不到 pclntab 则降级为模块级精度（additions_scan.go:94-99）。
4. 遍历 pclntab 函数表，每个函数经 `parseName` 解析为 `{包路径, 符号名}` 加入符号集合。

### 2.2 内联恢复

被内联的函数在 pclntab 函数表中**没有自己的条目**（没有独立代码段），若不恢复内联树，
"漏洞函数只以被内联形式存在"这一常见情形将完全不可见——这是优化编译造成信息缺失最直接的一环。

恢复机制（gosym/additions.go:44-88）：

- 每个函数的 `_func` 结构记录内联树偏移（相对 `go.func.*`/`go:func.*` 符号值）与条目数
  （条目数由 pcdata 表最大索引值推得，`maxInlineTreeIndexValue`，gosym/additions.go:164-179，
  注释承认这是"唯一办法"，因为树本身没有定界）。
- 按版本解析两种编码：`rawInlinedCall112`（1.12–1.19）与 `rawInlinedCall120`（1.20+），
  取出被内联函数名，同样经 `parseName` 加入符号集合（additions_scan.go:120-131）。

**内联证据的语义需要小心**：符号 S 出现在函数 F 的内联树中，说明"S 的函数体被实例化进了 F 的代码"，
即事实 A 成立（且比"F 被保留"更强——S 的代码确实物理存在于二进制中）。
但它仍然不等于事实 C：F 本身可能在运行时不可达。同时注意：

- 内联树只记录**被内联的调用点**，非内联的普通调用不会在受害函数名下留下任何记录——
  二进制模式从不分析调用边，"谁调用了漏洞符号"这一信息完全缺失。
- 被 strip 的二进制没有符号表，`SymbolInfo` 返回 `ErrNoSymbols`，内联恢复整体跳过
  （additions_scan.go:85-92；代码注释引用 issue #57764："We currently cannot detect inlined
  symbols for stripped binaries"，internal/vulncheck/binary.go:107-111）。

---

## 3. 符号身份解释：从二进制名到数据库名

符号匹配是**纯字符串相等**（`contains`，internal/vulncheck/vulncheck.go:329-336），
因此"身份解释"——把链接器符号名翻译成漏洞数据库的规范名——是匹配的咽喉要道。

### 3.1 二进制侧：`parseName`（additions_scan.go:142）

- `PackageName()`：取最后一个 `/` 之后的第一个 `.` 之前部分；go1.20+ 的 `go:`/`type:`、
  ≤1.18 的 `go.`/`type.` 前缀被判定为编译器生成符号，**不属于任何包**（gosym/symtab.go:57-82）。
- `ReceiverName()`：包名后有两个点才认为有接收者；`(*T)` 形式的指针接收者被剥去星号
  （additions_scan.go:144-148），与数据库不编码指针性的约定一致。
- `BaseName()`：去包名、接收者名后的裸名。
- 泛型实例化名（`foo[int]`）由 `nameWithoutInst` 剥去方括号内容（gosym/symtab.go:42-53），
  与源码侧 `dbFuncName` 省略类型参数的约定对齐（internal/vulncheck/utils.go:106-119）。
- 包名做 URL 反转义；`main` 包展开为完整主包路径（internal/vulncheck/binary.go:136-143）。

### 3.2 数据库侧

OSV 条目的 `EcosystemSpecific.Packages[].Symbols` 用的是源码级规范名
（`A.foo`、`foo`、`C.do`，见 utils.go:113-118 的示例）。源码模式用 SSA 的 `dbFuncName` 生成同名规范，
二进制模式用 `parseName` 逼近同一规范。**两套独立实现约定一致，但边缘情形会漂移**：

- 匿名函数：源码侧命名为 `""`，二进制侧是 `pkg.foo.func1` 这类编译器命名——身份不可对齐。
- 泛型实例化的剥离是字符串级启发式，遇到畸形名（缺右括号）原样返回。
- 编译器生成的 bound method / thunk：源码侧 `dbFuncName` 有专门识别（utils.go:120-140），
  二进制侧没有对应逻辑，依赖链接器符号名恰好形如 `pkg.Type.method`。
- 同名不同实体的函数（不同包的同名函数、方法值包装）只能靠包路径区分，
  而包路径本身来自符号名解析而非构建元数据。

### 3.3 版本身份与符号身份是分离的

漏洞匹配的两个维度来源不同：**模块版本来自 buildinfo**（构建时写入，可信），
**符号→包的归属来自名称解析**（启发式）。`ForPackage`/`ForSymbol` 在模块未知时
（二进制模式恒传 `UnknownModulePath`）按"最长前缀"猜模块
（internal/vulncheck/vulncheck.go:229-258，代码内 TODO 承认应按路径分量匹配）——
`example.com/foo` 与 `example.com/foobar` 这类前缀碰撞会错配。

---

## 4. 漏洞匹配：三级精度与降级链

`vulncheck.binary`（internal/vulncheck/binary.go:49-131）按证据可用性逐级降级：

| 级别 | 触发条件 | 结论内容 | 对应 Finding |
|---|---|---|---|
| 模块级 | 总是（只要有 buildinfo） | 依赖版本落在受影响区间，且 GOOS/GOARCH 匹配 | `emitModuleFindings`（emit.go:30） |
| 包级 | `WantPackages` 且有符号信息 | 二进制中出现了受影响包的任一符号 | `emitPackageFindings`（emit.go:46） |
| 符号级 | `WantSymbols` 且符号表可用 | 二进制中出现了数据库列出的具体符号 | `emitCallFindings`（emit.go:61） |
| go.mod 级（降级） | 二进制被 strip（`PkgSymbols` 为空） | 假定受影响包的**所有已知漏洞符号都在场** | 同上，但精度退回模块级 |

关键代码事实：

- **strip 降级方向是"全报"**：`allKnownVulnerableSymbols`（binary.go:180-207）把受影响包的
  所有已知漏洞符号当作在场；包内无符号信息时用占位符 `<pkg>/*`。
  即信息缺失被转换为**假阳性而非假阴性**——这是明确的安全取向。
- **GOOS/GOARCH 过滤**（`affectingVulnerabilities`，vulncheck.go:125-189）：
  平台从 buildinfo 的 settings 提取；提取失败时 `matchesPlatformComponent` 对空串返回 true
  （vulncheck.go:213-215），即"未知平台 = 全平台匹配"，同样是宁多勿漏。
- **版本未知 = 不报**：`affected` 对空版本和 `(devel)` 直接返回 false（vulncheck.go:194-204），
  这是唯一一处"宁漏勿报"——因为此时连模块级证据都不成立。
- 输出层 `uniqueVulns`（witness.go:410-437）做去冗余：同一 `<漏洞, 包, 模块>` 下若有导出符号命中，
  未导出符号不再报告——**这是输出压缩，不改变检测结论**，但会让用户看到的符号集合小于实际命中集合。

---

## 5. 二进制结论与源码可达结论为何偏离

源码模式的符号级结论是"**从入口点在 cha 调用图上可达**的漏洞符号"
（source.go:151-183：反向切片 ∩ 正向可达）。二进制模式的符号级结论是"**符号出现在二进制中**"。
两者都是运行时真实执行的上近似，但近似的轴不同，因此双向偏离：

### 5.1 二进制报、源码不报（二进制假阳性，相对源码结论）

1. **保留 ≠ 可达**：链接器以"被引用"为保留标准，方法值、接口方法表、反射可见方法、
   仅被另一个不可达函数引用的函数都会被保留并出现在 pclntab 中。
   源码调用图（尤其从入口点出发的切片）会剪掉其中一部分。
2. **内联恢复放大符号集合**：被内联进某个保留函数的漏洞符号会被计入，
   即使该内联调用点所在的源码路径在源码模式的调用图中被判不可达。
3. **strip 降级**：整包所有已知漏洞符号全报，必然超出源码可达集合。
4. **分析对象不同**：二进制只含实际链接进去的包；但若用户用源码模式扫整个模块
   （含多个 main、其他构建标签下的文件），源码侧也可能报出二进制中根本不存在的东西——
   此时偏离方向相反。

### 5.2 源码报、二进制不报（二进制假阴性）

1. **strip 且pclntab 也丢失**：只剩模块级结论，符号级证据归零
   （additions_buildinfo.go 的魔数扫描是尽力而为，承认可能失败）。
2. **符号身份解释失败**：匿名函数、泛型边缘情形、编译器生成符号的命名漂移，
   使在场符号无法对齐数据库名（见 §3.2）。
3. **远古二进制（<go1.18）**：无 buildinfo，只查标准库，第三方依赖漏洞整体不可见。
4. **版本未知（`(devel)`、空版本）**：模块级匹配直接放弃（vulncheck.go:196-202），
   本地 replace 且不写版本信息的构建会整体漏报。
5. **内联树解析失败**：`InlineTree` 出错会导致整个提取报错（additions_scan.go:121-124），
   而非部分降级——一个损坏的内联树条目可能让符号级分析整体缺席。

### 5.3 两种模式共同的上近似本质

即使结论一致，也不等于"运行时真的会执行到漏洞代码"：
cha 调用图对动态派发保守，符号在场对调用上下文保守。
**两种模式都不回答事实 C，只是源码模式的代理比二进制模式更接近 C。**

---

## 6. 各类结论的可信范围

| 结论 | 证据基础 | 可信范围 | 主要风险 |
|---|---|---|---|
| "模块 M@v 受影响"（模块级） | buildinfo 依赖列表 + 版本区间匹配 | **高**。构建元数据由工具链写入，难被优化破坏；前提是版本非空非 `(devel)` | 版本未知时整体漏报 |
| "包 P 的代码在二进制中"（包级） | pclntab 符号解析 | **较高**。链接器保留即在场；strip 时此结论不可用 | 前缀碰撞错配模块；strip 时退化为"假定在场" |
| "符号 S 在二进制中"（符号级） | pclntab + 内联树 + 名称规范化 | **中**。非内联函数的在场结论可靠；内联函数依赖内联树解析成功；名称对齐有边缘情形 | 假阳性：在场但不可达；假阴性：命名漂移、strip |
| "S 被实际调用"（调用级） | 二进制模式**无此证据**，单帧栈是合成的 | **低**。应读作"S 在场，可能被调用" | 把输出误读为可达性证明 |
| "二进制不含漏洞 X"（阴性结论） | 上述全部 | **受限**。仅在"未 strip + 版本已知 + 符号命名规范"时，符号级阴性较可信；strip/远古二进制下阴性几乎无信息量 | 把降级输出误读为安全证明 |

---

## 7. 输出建议

1. **在输出中显式标注证据级别**。模块级、包级、符号级 finding 应携带产生它的证据类型
   （buildinfo / pclntab / 内联树 / strip 降级假定），而不是统一呈现为"发现漏洞"。
   当前 JSON 输出中 strip 降级产生的符号级 finding 与真实符号命中无法区分。
2. **strip 降级必须显著告警**。`allKnownVulnerableSymbols` 的"全报"语义应在文本输出中
   以警告形式出现（目前只在注释和进度消息中间接体现），否则用户会把保守上近似当成精确结论。
3. **不要把单帧调用栈渲染成"调用路径"**。`binaryCallstacks` 的合成栈在文本模板中
   应标注"符号存在于二进制中，调用关系未知"，避免与源码模式的真实调用栈混淆。
4. **阴性结论附条件陈述**。报告"未发现漏洞"时应同时报告证据完备性：
   是否 strip、Go 版本是否 ≥1.18、模块版本是否已知、内联树是否解析成功。
   建议输出一个"分析覆盖度"摘要（符号表可用 / 部分可用 / 不可用）。
5. **符号身份问题可诊断化**。对解析失败或无法对齐数据库命名的符号（匿名函数、
   编译器生成符号）计数并可在 verbose 模式列出，让假阴性可被审计而非静默。
6. **交叉验证建议**。对安全敏感场景，二进制结论应与源码可达结论对照使用：
   二进制符号级命中而源码不可达的，通常是可降级的噪声；
   源码可达而二进制符号缺失的，是符号身份解释或 strip 导致的盲区，应人工复核。

---

## 附：关键源码位置索引

| 主题 | 位置 |
|---|---|
| 二进制入口与 blob 解析 | internal/scan/binary.go:23-99 |
| 符号与内联提取主流程 | internal/buildinfo/additions_scan.go:53-140 |
| pclntab 定位（含 strip 启发式） | internal/buildinfo/additions_buildinfo.go:73-125 |
| 内联树解析（两种版本编码） | internal/gosym/additions.go:44-117 |
| 符号名分解（包/接收者/基名/泛型） | internal/gosym/symtab.go:42-128 |
| 数据库规范名生成（源码侧） | internal/vulncheck/utils.go:106-154 |
| 三级匹配与 strip 降级 | internal/vulncheck/binary.go:49-207 |
| 版本/平台过滤 | internal/vulncheck/vulncheck.go:125-224 |
| 合成调用栈与输出去重 | internal/vulncheck/witness.go:395-437 |
| 源码可达性分析（对照） | internal/vulncheck/source.go:145-289 |
