# govulncheck 二进制提取摘要（blob）信任边界分析

> 范围：本报告分析当前代码库中 `-mode=extract` 产出的 blob 从生成、落盘、传输到 `-mode=binary` 再扫描的完整链路，界定 blob 作为"程序证据"能够支撑的安全承诺，并在**不破坏现有 blob 格式**（两行 JSON、header + body）的前提下，提出分层的校验与来源策略。
>
> 关键代码版本锚点：`extractModeID = "govulncheck-extract"`、`extractModeVersion = "0.1.0"`（`internal/scan/extract.go:19-20`）。

---

## 1. 代码链路：从提取到再扫描

### 1.1 提取链路（binary → blob）

| 步骤 | 位置 | 行为 |
| --- | --- | --- |
| 入口分派 | `internal/scan/run.go:71-72` | `-mode=extract` 直接调用 `runExtract`，绕过 handler/Config 输出 |
| 打开并识别二进制 | `internal/scan/binary.go:38-62`（`createBin`）→ `internal/buildinfo/additions_scan.go:53`（`ExtractPackagesAndSymbols`） | `debug/buildinfo.Read` 读取 ELF/PE/Mach-O 中的 Go build info；老版本（<go1.18）走 `goversion.ReadExe` 降级，仅得到 Go 版本与主模块路径，无符号（`additions_scan.go:62-73`） |
| 符号提取 | `additions_scan.go:75-139` | 按 Go 版本选择 runtime 函数符号名（`gosym.FuncSymName`，仅支持 go1.18+，否则报错）；解析 PCLNTAB，遍历 `tab.Funcs` 与内联树 `InlineTree`，得到去重后的 `(pkg, symbol)` 集合 |
| 剥离/无符号降级 | `additions_scan.go:86-99` | `ErrNoSymbols`（stripped）或无 PCLNTAB 时，只返回模块列表，`PkgSymbols` 为空 |
| 组装 `Bin` | `internal/scan/binary.go:46-61` | 仅保留 7 个字段（见 §2.1）；`bi.Settings` 中**只取 GOOS/GOARCH**（`binary.go:103-110`），`vcs.*`、`-buildmode`、CGO 等设置全部丢弃 |
| 排序与编码 | `internal/scan/extract.go:39-53` | `sortBin` 对 `PkgSymbols` 做稳定排序；向输出流依次 `Encode` header 与 body 两个独立 JSON 对象（每行一个） |

### 1.2 再扫描链路（blob → 漏洞结论）

| 步骤 | 位置 | 行为 |
| --- | --- | --- |
| 入口分派 | `internal/scan/run.go:69-70` | `-mode=binary` 调用 `runBinary`，再次走 `createBin` |
| 先尝试当二进制解析 | `internal/scan/binary.go:43-62` | `ExtractPackagesAndSymbols` 失败后才回退 blob 解析；即 blob 与真实二进制在入口处无任何标记区分 |
| blob 结构解析 | `internal/scan/binary.go:75-99`（`parseBlob`） | `json.Decoder` 解 header，校验 `name/version` 两个字符串；再解 body；`dec.More()` 拒绝第三条消息。**无字段级校验、无大小上限、无摘要/签名、无未知字段拒绝**（Go `encoding/json` 默认静默忽略未知字段） |
| 建图与 SBOM | `internal/vulncheck/binary.go:49-61`、`209-237` | 由 body 中的模块构造 `PackageGraph`，追加人工 stdlib 模块（版本取 `bin.GoVersion`）；对外发出的 SBOM 与真实二进制扫描产出的 SBOM 不可区分 |
| 拉取漏洞数据 | `internal/vulncheck/fetch.go:16-42` | **只用模块 path 发请求**，版本不带出本机（隐私设计），OSV 条目本地匹配 |
| 版本/平台过滤 | `internal/vulncheck/vulncheck.go:125-224` | `affected`：模块版本为 `""` 或 `"(devel)"` 时直接判定不受影响（`vulncheck.go:194-204`）；`matchesPlatform`：GOOS/GOARCH 为空字符串时视为"匹配一切平台"（`vulncheck.go:213-224`） |
| 模块级发现 | `binary.go:96-99` → `emit.go:30-43` | 只要版本落入 affected range，模块级 finding 必然输出 |
| 包/符号级发现 | `binary.go:106-130` | `PkgSymbols` 为空（剥离或被清空）→ `allKnownVulnerableSymbols` 按 go.mod 粒度**保守过报**（`binary.go:180-207`）；非空则用 body 中的符号名做 `ForPackage`/`ForSymbol` 字符串匹配（`vulncheck.go:265-327`），**只证明符号存在于二进制，不证明可达**（`doc.go:92-94` 已声明该限制） |
| 调用栈合成 | `internal/vulncheck/witness.go:395-408` | 二进制模式只有单帧、无位置信息的合成栈；blob 与真实二进制路径完全一致 |

### 1.3 信任边界图示

```
 ┌──────────────┐  ① 解析 build info/PCLNTAB   ┌──────────────┐
 │  Go 二进制   │ ───────────────────────────▶ │  Bin 结构体  │
 │（可信实物，   │   仅保留 7 个字段，丢弃       └──────┬───────┘
 │  可自行校验） │   代码体/哈希/vcs 等                 │ ② JSON 编码，无签名无摘要
 └──────────────┘                                      ▼
                                              ┌──────────────┐
                                              │  blob 文件    │ ← 离线环境中可被任意复制/篡改/
                                              │（纯数据证据） │   手工构造；header 仅自报协议名
                                              └──────┬───────┘
                                       ③ 传输/存档/跨信任域 │
                                                      ▼
 ┌──────────────┐  ⑤ OSV 字符串匹配            ┌──────────────┐
 │ 漏洞结论/SBOM │ ◀───────────────────────────  │ parseBlob    │ ④ 只校验两个 header 字符串
 └──────────────┘                              └──────────────┘
```

**边界结论**：govulncheck 的安全分析逻辑只对 `Bin` 结构体内的字段负责；从 `Bin` 到 blob 再回到 `Bin` 的环节没有任何完整性或来源保护。再扫描阶段无法区分"govulncheck 从真实二进制提取的 blob"与"任何人用文本编辑器编写的同形 JSON"。

---

## 2. 问题一：摘要保留了什么，缺失/来源不明时承诺如何变化

### 2.1 blob 保留的信息及其对漏洞结论的支撑作用

body 即 `vulncheck.Bin` 的 JSON 序列化（`internal/vulncheck/binary.go:21-31`）：

| 字段 | 来源 | 支撑的结论环节 |
| --- | --- | --- |
| `path` | build info 中主包路径 | `main` 包符号还原为完整包路径（`binary.go:138-139`）；SBOM roots |
| `main` | build info 的 Main 模块（path/version） | 主模块自身漏洞查询（仅版本精确可知时，见 `doc.go:54-56`） |
| `modules[]` | build info 的 Deps（path、version、replace） | 决定向 DB 查询哪些模块、`semver.Affects` 版本区间判定、Replace 重写包路径（`vulncheck.go:130-133, 271-274`） |
| `pkgSymbols[]` | PCLNTAB 函数表 + 内联树，去重排序后的 `(pkg,name)` | 符号级/包级发现的**唯一**依据；包含内联符号 |
| `goVersion` | build info | stdlib 人工模块版本（`binary.go:231-234`）；<go1.18 降级警告（`binary.go:83-88`）；符号表格式选择仅在提取期使用 |
| `goos` / `goarch` | build info settings | OSV 平台条件过滤 |

**充分性**：对于 govulncheck 二进制模式的设计目标（模块/包/符号三级、不含可达性分析），上述字段在提取完整时是**自足的输入**——再扫描不需要原二进制，这也是离线扫描可以只存 blob 的原因。

### 2.2 blob 明确丢弃的信息（证据盲区）

1. **二进制本身的任何身份信息**：文件哈希、build info 之外的节区、代码段。无法证明 blob 与某个具体制品对应。
2. **VCS 溯源**：`vcs.revision`、`vcs.time`、`vcs.modified` 等 settings 全部丢弃（`binary.go:103-110` 只挑两个 key）。无法定位源码提交。
3. **完整构建配置**：`-buildmode`、`CGO_ENABLED`、`-tags`、编译器版本细节等。
4. **可达性/调用图**：符号只是"存在集合"，不包含函数间调用关系；二进制模式的单帧栈是合成的（`witness.go:395-408`）。
5. **符号与代码的绑定**：没有函数地址、大小或代码哈希，无法验证符号名确实对应某段机器码。
6. **提取器身份与时间**：blob 不记录由哪个版本的 govulncheck、何时、在哪台机器上生成。
7. **模块的 sum/校验信息**：build info 本身不含 go.sum 哈希，blob 也无法传递依赖完整性。

### 2.3 来源不明或内容不完整时，安全承诺的降级矩阵

| 情形 | 代码中的实际行为 | 可支撑的承诺 | 不可再声称的承诺 |
| --- | --- | --- | --- |
| **完整 blob，来源可信且未被篡改**（见 §3 的 C 级保证） | 完整三级分析 | "该 blob 所描述构建的二进制中**存在**这些易受攻击模块/包/符号"；仍受二进制模式固有限制：存在≠可达，可能过报（`doc.go:92-94`） | 可达性、调用栈、源码级根因 |
| **`pkgSymbols` 缺失/为空**（stripped、无 PCLNTAB，或被人清空） | `allKnownVulnerableSymbols` 走 go.mod 级保守过报（`binary.go:107-111`） | "依赖中存在受影响模块"（模块级仍可靠，前提是 modules 可信） | 符号级精度；此时符号结果是**假设性占位符**（`pkg/*`），不能表述为"二进制调用了易受攻击函数" |
| **模块版本为 `""` 或 `"(devel)"`** | `affected()` 直接返回 false（`vulncheck.go:194-204`），该模块**不产生任何发现** | 无误报 | **漏报（false negative）无界**：攻击者把版本改成 `"(devel)"` 即可让对应模块的所有漏洞静默消失；fixture 中 main 模块就是 `(devel)`（`testfiles/extract/vuln.blob`） |
| **`goos`/`goarch` 为空或被改** | 空字符串匹配一切平台（`vulncheck.go:213-224`），仅发一条 warning 进度消息（`binary.go:90-95`） | 空值时为跨平台保守过报 | 平台精确性；warning 走 Progress 通道，结构化消费方若忽略进度消息则无感知 |
| **`goVersion` 被改/无效** | 无效版本不触发 <1.18 警告（`semver.Valid` 失败，`binary.go:83`）；stdlib 模块以该字符串为版本参与区间匹配 | — | stdlib 漏洞结论可被任意操纵（改高版本号可使 stdlib finding 消失） |
| **符号集合被增删** | 增符号→过报；删符号→**静默漏报**，无任何告警，因为没有"应存在符号"的基线 | — | 符号级结论的完整性 |
| **模块条目被增删/替换 path** | 新增模块→过报；删除模块→该模块漏洞整体消失；`Replace` 字段改变包路径重写（`vulncheck.go:271-274`） | — | 模块清单完整性；DB 查询只按 path，无法发现缺失 |
| **blob 来源不明（当前默认状态）** | `parseBlob` 与真实二进制提取结果走同一管线，输出 `scan_mode=binary`，SBOM 同形 | 仅能表述为"**对该 JSON 文档内容的漏洞匹配结果**" | 不能表述为"对某二进制制品的扫描结论"；这是输入数据即主张（claims-are-data）问题：结论强度完全继承文档可信度 |
| **header 被改成未知 name/version** | `parseBlob` 返回 nil → `createBin` 报 `unrecognized binary format`（`binary.go:70, 87-89`） | 协议外文档被拒绝（现有唯一的强校验点） | — |
| **畸形 JSON / 第三条消息 / 无 body** | 返回 nil，同上拒绝（`binary.go:85-97`，fixtures 覆盖 8 种失败形态） | 基础语法鲁棒性 | — |
| **超大海量字段/深层嵌套** | 无 `MaxBytes`、无 `DisallowUnknownFields`，解码资源无上限 | — | 资源耗尽防护（DoS 面） |

**总括**：blob 的安全承诺 = 字符串级别的"自报清单 × OSV 数据库"匹配。它不携带任何自证可信的材料；清单完整时结论精确到符号存在性，清单残缺时代码选择"过报"（符号缺失、平台缺失）或"静默不报"（devel/空版本、条目删除）两种方向相反的降级，且降级信号大多走非结构化的 Progress 通道，离线流水线很容易丢失。

---

## 3. 问题二：不破坏现有格式的校验与来源策略

### 3.1 设计约束与兼容性原则

现有格式是两个顺序 JSON 对象：header（固定 2 字段）+ body（`Bin` 的 7 字段），且文档明确"用户不应依赖 blob 的内容与表示"（`cmd/govulncheck/doc.go:58-61`）。因此：

- **旧 govulncheck 读新 blob 必须仍可工作**：Go `encoding/json` 默认忽略未知字段，故向 header/body 增加可选字段对旧解析器天然兼容；
- **新 govulncheck 读旧 blob 必须仍可工作**：所有新校验在字段缺失时回退到当前行为（advisory 模式），不改变退出码语义；
- 不改变"恰好两条消息"的帧结构，现有 `dec.More()` 检查与全部失败 fixture 继续成立。

按保证强度分三层，**结构合法（A）⊂ 内容一致（B）⊂ 来源可信（C）**，三层解决的问题互不替代。

### 3.2 A 级：结构合法（well-formed）——文档形状与协议版本

目标：确认输入是一份协议版本可识别、字段类型正确、资源受控的 govulncheck blob。当前只做了 A 级的极小子集。

建议（纯解析期加固，不新增字段）：

1. **Decoder 加固**：在 `parseBlob` 中使用 `dec.DisallowUnknownFields()` 的*等价白名单方案*——由于未来要靠新增字段演进，不能直接拒绝未知字段；改为显式拒绝已知字段的类型错误与重复 key（可用 `json.Decoder` 的 `Token()` 预扫描或引入严格子结构），并以 `io.LimitReader` 设置 blob 大小上限（建议可配置，默认按符号规模给一个宽松上界，如 256 MiB），消除无界内存占用。
2. **header 语义校验**：`name` 必须精确等于 `govulncheck-extract`；`version` 按 semver 解析，允许同 major 兼容（当前 `0.1.0` 为 0.x，建议同 minor 兼容），不识别版本给出明确错误而非统一的 `unrecognized binary format`，便于流水线排障。
3. **body 必填字段校验**（缺失即拒绝，不进入扫描）：
   - `modules[]` 每项 `path` 非空；`version` 若非空必须符合 Go 模块版本语法（可复用 `internal/semver`）；
   - `pkgSymbols[]` 每项 `pkg`、`name` 非空；`pkg` 须是合法导入路径；
   - `goVersion` 非空且可被 `semver.Valid` 接受；
   - `goos`/`goarch` 取值属于已知 GOOS/GOARCH 枚举（空值允许，但标记为"平台未知"，见 B 级告警）；
   - `main` 存在时其 `path` 应与 `path` 字段一致（自洽性）。
4. **重复与归一化检查**：模块 path+version 去重、`(pkg,name)` 去重（提取端本已去重，再扫描端复验可发现手工拼接的 blob）。
5. **拒绝混入消息**：保留 `dec.More()` 拒绝第三条消息的现有行为。

A 级通过只说明"这是一份形状正确的协议文档"，**不提供任何内容真实性保证**——手工构造的同形 JSON 可以轻松通过。

### 3.3 B 级：内容一致（content-consistent）——文档未被篡改、内部自洽

目标：确认 blob 自生成后字节未被改动，且字段间逻辑自洽。通过**新增可选 header 字段**实现，旧解析器自动忽略。

#### B1. 自摘要（完整性，防篡改）

扩展 header（示意，字段名仅作设计建议）：

```json
{
  "name": "govulncheck-extract",
  "version": "0.1.0",
  "digest": {
    "alg": "sha256",
    "value": "<hex>",
    "covered": "body"
  }
}
```

- 计算方式：提取端在 `runExtract` 中先编码 body 到缓冲，对** body 的原始字节**计算 SHA-256，再写 header；解析端读取两条消息的原始字节区间后先验摘要、再反序列化。对 body 原始字节取摘要（而非对重新序列化结果）可避免不同 JSON 序列化器的字段顺序/空格差异问题；现有提取端已做 `sortBin` 稳定排序（`extract.go:56-60`），天然有利于确定性。
- 校验失败处置：默认 fail-closed（拒绝扫描并返回明确错误）。这是对"文档自身"的校验，不依赖任何外部信任根，因此没有兼容性损失——无 `digest` 字段的旧 blob 按 A 级处理并标注"完整性未证实"。
- 安全语义：B1 只能检测**意外损坏与离线篡改**，不能阻止"恶意提取者重新生成一份带合法摘要的假 blob"。后者属于 C 级问题，必须在输出与文档中明确区分，避免把完整性当真实性宣传。

#### B2. 语义自洽性检查（纯逻辑，无需新字段）

- `pkgSymbols` 中每个 `pkg` 必须能归属到 `modules[]`/`main`/stdlib 三者之一，否则说明符号与模块清单被独立篡改；
- `main` 包符号（`pkg=="main"`）只应在 `path` 非空时出现（对应 `binary.go:138-139` 的还原逻辑）；
- 检测 §2.3 中的危险降级并**结构化上报**，而不是只发 Progress 文本：
  - 任一模块版本为 `""`/`"(devel)"` → 标记 `version-unknown`，明确提示该模块漏洞**未被评估**（当前是静默跳过）；
  - `goos`/`goarch` 为空 → 标记 `platform-unknown: cross-platform over-reporting`；
  - `pkgSymbols` 为空 → 标记 `symbols-unavailable: module-precision-only`；
  - `goVersion` 无法解析 → 标记 `goversion-invalid`。
- 建议在输出协议中新增一个可选的证据质量消息（或复用 SBOM 的扩展字段），让 SARIF/JSON 消费方能机器读取这些降级标记；不新增消息类型时，最低限度应在现有 Progress 文案上稳定关键词，供流水线匹配。

### 3.4 C 级：来源可信（provenance-authentic）——blob 由声称的提取者生成

目标：把 blob 绑定到**具体二进制制品**与**授权提取者**，使离线扫描结论可以追溯到实物。仍通过可选 header 字段实现，旧解析器忽略未知字段，旧 blob 缺失这些字段时按"来源未证实"处理。

#### C1. 源制品绑定（provenance，非密码学强度）

```json
"source": {
  "filename": "vuln_dont_run_me",
  "sha256": "<原二进制哈希>",
  "size": 1234567,
  "extractor": "govulncheck@v1.0.x",
  "created": "<RFC3339 UTC>"
}
```

- 提取端在 `createBin` 前对输入文件流式算哈希；离线流水线若同时归档了原二进制（或制品库中可查），即可比对哈希，证明"blob 描述的就是这个制品"。
- 单独的 `source.sha256` 只是自报主张，须与 C2 签名结合才具备密码学意义；未签名时它的价值是运维溯源与防错拿错放，不是抗恶意篡改。

#### C2. 提取者签名（真实性，抗伪造）

```json
"signature": {
  "alg": "ed25519",
  "keyid": "<密钥标识，对应流水线密钥管理系统中的公钥>",
  "value": "<base64: 对 header(digest+source 规范化后) 与 body 摘要的签名>"
}
```

要点与策略：

1. **信任根外置，不进 blob**：公钥/信任锚通过 `-provenance-keyring` 之类的 flag 或环境配置提供，绝不随 blob 分发；签名私钥只存在于受控提取环境（CI 制品管线）。
2. **签名覆盖范围**：签名输入 = body 摘要（B1）+ `source` 块的规范化编码，一次同时保证内容完整性、制品绑定与提取者身份，避免"签名只盖 header 不盖 body"的经典缺口。
3. **三态策略而非二元开关**，建议用 flag 控制默认行为：
   - `trusted`（验签通过）：结论可表述为"对制品 X（哈希 …）的二进制证据扫描"；
   - `unsigned`（旧 blob 或字段缺失，默认）：保持当前行为，但输出强制带 `provenance-unverified` 标记，结论限定为"对输入文档的匹配"；
   - `invalid`（有签名但验签失败/哈希不符）：默认拒绝；提供显式 `--insecure-accept-invalid-provenance` 逃生阀并在输出中大字号告警，防止安全管线被静默绕过。
4. **密钥轮换与多签名**：`keyid` 支持轮换；结构上允许 `signature` 为数组，便于提取器升级期的交叉签名。
5. **防重放**：`created` 时间戳纳入签名；制品库场景可用 `source.sha256` 做去重索引，同一制品的旧 blob 仍可验证但会被识别为重放物。

### 3.5 三层策略与输出侧的配套改动

| 层级 | 回答的问题 | 机制 | 失败时默认动作 | 是否需要新字段 |
| --- | --- | --- | --- | --- |
| A 结构合法 | 这是 govulncheck blob 吗？形状对吗？ | 严格解析、上限、枚举/语法校验（§3.2） | 拒绝（fail-closed） | 否 |
| B 内容一致 | 字节改过吗？字段自洽吗？降级可感知吗？ | body 自摘要 + 语义检查 + 结构化质量标记（§3.3） | 摘要不符拒绝；降级项显式标注 | header 加 `digest`（可选） |
| C 来源可信 | 谁、对哪个二进制、何时生成的？ | 源哈希 + 提取者签名 + 外置信任根（§3.4） | 三态：trusted / unsigned / invalid | header 加 `source`、`signature`（可选） |

输出侧两个必要配套（同样向后兼容）：

1. **区分证据来源**：当前 blob 再扫描与实物二进制扫描对外都是 `scan_mode: "binary"`、SBOM 同形（`run.go:69-70`、`binary.go:209-237`）。建议在 Config/SBOM 的可选字段中增加 `evidence: "blob"|"binary"` 以及上述 provenance 状态，使离线漏洞平台能在报告上正确标注证据强度；未知字段对旧消费方不可见。
2. **承诺措辞分级**：文档/帮助文本应明确——只有 C 级 trusted 的报告可称"制品扫描结论"；B 级仅能称"未被篡改的提取摘要之匹配结果"；A 级或 unsigned 仅能称"输入文档的漏洞匹配"。这与 `doc.go:58-61` 已声明的"用户不应依赖 blob 内容表示"相一致，只是把该警告从文档约定升级为机器可执行的策略。

### 3.6 落地顺序建议

1. 先做 A 级（解析加固 + 字段校验 + 降级结构化标记），零格式影响、风险最低，立即堵住畸形输入与静默降级；
2. 再做 B1 自摘要，提取端与解析端同版本发布，旧 blob 走 unsigned 通道；
3. 最后在受控离线流水线引入 C 级签名，配合密钥管理系统部署；消费端按三态策略逐步收紧，最终把 `invalid` 拒绝作为管线默认。

---

## 4. 附：关键代码索引

| 主题 | 位置 |
| --- | --- |
| 提取入口与 blob 编码 | `internal/scan/extract.go:32-60` |
| 二进制/blob 统一入口、blob 解析 | `internal/scan/binary.go:38-99` |
| build info + PCLNTAB 符号提取、剥离降级 | `internal/buildinfo/additions_scan.go:53-140` |
| `Bin` 结构定义与三级匹配、SBOM 生成 | `internal/vulncheck/binary.go:21-237` |
| 版本/平台过滤（devel 静默跳过、空平台匹配一切） | `internal/vulncheck/vulncheck.go:125-224` |
| 模块 DB 查询（仅按 path） | `internal/vulncheck/fetch.go:16-42` |
| 二进制合成调用栈（单帧、无位置） | `internal/vulncheck/witness.go:395-408` |
| 模式 flag 与 extract 约束 | `internal/scan/flags.go:132-147` |
| blob 失败形态 fixtures | `cmd/govulncheck/testdata/common/testfiles/failures/*.blob` |
| 官方限制声明（存在≠可达、剥离降级、<1.18） | `cmd/govulncheck/doc.go:82-101` |
