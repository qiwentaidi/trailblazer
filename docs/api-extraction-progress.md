# 接口提取改造进度与验收记录

更新时间：2026-11-27

## 目标

Trailblazer 的接口提取以运行时网络捕获为主，以完整 JavaScript 资源采集和静态请求蓝图为补充，并为带参数接口保留参数来源和原始请求重放能力。目标是覆盖网站真实调用接口，同时避免通过全量 JavaScript 深度分析造成长时间 CPU 占用。

## 已完成

| 阶段 | 状态 | 代码范围 | 验证 |
| --- | --- | --- | --- |
| JS 资源补充采集 | 已完成 | `pkg/sdk/apiasset.go` | 支持 `./`、`../`、根路径和同源绝对 `.js` 引用；跨源资源仍过滤 |
| 统一运行时请求结构 | 已完成 | `pkg/core/crawl/handless.go` | `NetworkRecord` 增加 request id、页面 URL、请求/响应元数据、发起者和参数来源 |
| 请求捕获增强 | 已完成 | `pkg/core/crawl/handless.go` | 请求头、请求体、响应头、响应体和网络发起信息统一保存，并限制响应体大小和并发读取 |
| 原始请求浏览器重放 | 已完成 | `pkg/core/crawl/browser_replay.go` | 保留方法、URL、请求头和请求体，通过带 Cookie 的浏览器上下文执行 fetch；过滤浏览器不应伪造的 Cookie/Host 等头 |
| 参数来源追踪数据结构 | 已完成 | `pkg/core/crawl/parameter_provenance.go` | 支持 DOM 输入、localStorage/sessionStorage、前序响应字段、未知来源；值哈希和预览受限 |
| 来源追踪接入动态捕获 | 部分完成 | `pkg/core/crawl/capture_provenance.go`, `handless.go` | 已接入响应字段和页面快照；单元测试通过，响应字段端到端测试通过 |
| 大 bundle API 路径兜底 | 已完成 | `pkg/core/crawl/request_blueprint_literals.go` | 对 128KB 以上 bundle 扫描 `/api`、`/rest`、`/graphql` 等字符串路径；Juice Shop OperationSpec 1→44，方法低置信推断 |
| SPA 路由发现与运行时调用栈 | 已完成 | `pkg/core/crawl/spa_discovery.go`, `runtime_capture.go`, `handless.go` | history/DOM/Vue Router 路由发现；fetch/XHR 调用栈回填；Juice Shop 8 路由/15 接口、Vue 3 history 6 路由/4 接口、React Router fiber 路由表 |
| 阶段测试 | 已完成 | `*_test.go` | `go test ./pkg/core/crawl ./pkg/sdk` 通过 |

## 当前已知待优化项

### 已解决：DOM 输入和 storage 的真实端到端关联（2026-11-27）

根因是 `capturePageProvenance` 在监听 goroutine 中直接调用 `chromedp.Evaluate(...).Do(ctx)`，该 context 没有 executor 包装，求值一直返回 `invalid context`，DOM/storage 事件从未被读入；改为 `chromedp.Run(ctx, chromedp.Evaluate(...))` 后恢复。

同时把浏览器求值移出采集互斥锁，避免阻塞后续网络事件和响应体 worker。浏览器 e2e 现在强制要求 `dom-input`、`local-storage`、`previous-response` 三类来源同时出现。

补充：页面事件读取已加游标，并且队列上限 1000 条；每次请求只消费新增事件，避免重复观察和长页面内存增长。

### P1：重放上下文

当前重放会创建新的浏览器上下文，因此能验证 Cookie/同源请求格式，但不能继承原采集页面的内存状态、Service Worker、页面临时变量或同一连接状态。后续阶段需要提供“捕获会话内重放”接口，并保留当前独立上下文重放作为降级路径。

### P1：静态分析预算和取消边界

请求蓝图分析现在同时具备单资源 15 秒预算和全局 45 秒预算；超出资源预算时保留候选锚点，超出全局预算时停止继续深挖，避免资源数量放大总耗时。仍需在真实大型 bundle 上验证 CPU 峰值和取消传播。验收必须记录：总耗时、峰值 CPU、JS 资源数量、分析字节数、预算耗尽数量和最终接口数量。

### P2：参数结构覆盖

当前 JSON 参数绑定覆盖顶层字段；后续应补充嵌套对象、数组路径、FormData、URLSearchParams 和 multipart 参数，并为每个参数保留 location/path。

### P2：接口结果去重与排序

需要统一运行时记录、静态蓝图和协议轨迹的去重键，输出来源优先级和置信度，避免同一路径因不同发现渠道重复展示。

## 阶段性实施计划

- **阶段一（已完成）**：统一数据结构、增强请求捕获、原始请求重放、基础单元测试。
- **阶段二（基础完成）**：参数来源追踪已接入动态捕获，DOM/storage/前序响应端到端关联通过；后续补长期稳定性。
- **阶段三（待实施）**：捕获浏览器会话内动态重放；加入重放结果、响应体和失败原因的结构化输出。
- **阶段四（待实施）**：静态分析总预算、并发上限、取消传播和大 bundle 性能基准；以预算内完成为验收条件。
- **阶段五（待实施）**：Nebula 等真实目标回归，比较运行时接口、静态接口和 SDK 最终输出，确认不存在明显漏采和长时间高 CPU。

## CPU 定位结果（2026-10-20）

使用 `runtime/pprof` 对 14 个已下载 JS 资源单独分析，静态分析耗时从修改前约 3.56s 降至约 0.36s。CPU 火焰图显示热点集中在 `extractGenericHTTPMethodWrapperEndpoints` → `parseRequestPathWithContent` → `resolveStaticIdentifierRootsDepth`，不是参数来源追踪，也不是浏览器重放。原实现对每个符号使用 `FindAllStringSubmatch` 扫描整个 bundle，并在有限深度递归中反复扫描；这会把局部参数解析放大成全量 bundle 的重复正则匹配。

本次修复改为每种赋值模式只取首个词法定义，保留有界跨标识符解析，同时把单资源静态分析输入限制为 512KB，并保留单资源 15 秒、全局 45 秒预算。profiling 后正则匹配仍是主要成本，但总量已显著下降；后续若真实大型 bundle 仍超预算，应继续把解析上下文切成锚点邻域，而不是扩大跨文件搜索。

补充：对超过 128KB 的 bundle 增加了字符串字面量兜底扫描，只提取 `/api`、`/rest`、`/graphql`、`/v1` 等路径，方法只在紧邻 `.post(`/`.get(` 或 `method:"..."` 时推断，否则默认 GET，置信度固定 low。Juice Shop 5 个 JS 资源的 OperationSpec 从 1 条提升到 44 条，`whoami`/`memories` 仍为 GET，`login`/`reset-password` 为 POST，`apply` 为 PUT。

## Nebula 回归记录（2026-10-20）

使用 `audit_tmp.go` 对 `https://www.nebulaigc.cn/` 进行采集：

| 配置 | 结果 |
| --- | --- |
| `MaxJSResources=5` | real 14.06s，user CPU 6.22s，sys 1.55s；采集 5 个 JS，3 个静态请求蓝图，运行时接口 0 条 |
| `MaxJSResources=6` | real 26.82s，user CPU 18.73s，sys 1.93s；采集 6 个 JS，6 个静态请求蓝图，运行时接口 0 条；第 6 个资源为约 493KB 的懒加载 chunk |
| `MaxJSResources=20/512` | 在 109.69s、user CPU 100.92s 时手动终止，未形成完整结果 |
| `MaxJSResources=20`（优化后） | real 14.58s，user CPU 5.98s，sys 1.43s；采集 20 个 JS，13 个静态请求蓝图，运行时接口 0 条 |

优化后 20 个 JS 资源可以在约 15 秒内完成，CPU 已从之前的 100 秒级降至约 6 秒；第 6 个资源已经能恢复截图中的 3 个真实 POST 接口，扩展到 20 个资源后得到 13 个静态请求蓝图。运行时接口为 0 条，是因为本次页面未触发需要用户操作的生成接口，不能据此判断运行时采集缺失。

## 当前验收命令

```bash
go test ./pkg/core/crawl ./pkg/sdk
```

真实目标回归时应额外记录：

- JS 资源 URL 数量和资源总字节数；
- 运行时请求数量、API 请求数量和前端路由数量；
- 静态蓝图数量、候选锚点数量和 `analysisBudgetExceeded` 数量；
- 参数来源按 `dom-input`、`local-storage`、`previous-response`、`unknown` 分组的数量；
- 总耗时和 CPU 峰值；
- 对每个接口是否能够生成原始请求重放结果。

文档状态：阶段一完成；阶段二基础关联已验收，长期稳定性待补；阶段三至五待继续推进。

## SPA 路由发现回归（2026-11-27）

使用本地 OWASP Juice Shop（Angular hash router）作为真实 SPA 目标，对比路由遍历开关：

| 场景 | 耗时 | 前端路由 | 运行时接口 | 调用栈回填 |
| --- | --- | --- | --- | --- |
| 关闭路由遍历 | 14.0s | 7 | 11 | 11 |
| 开启路由遍历（8 条） | 42.7s | 8 | 15 | 15 |
| 完整 SDK 管线（MaxJSResources=50） | 38.1s | — | 15 | 15 |
| Vue 3 history fixture（6 条路由） | 28.6s | 6 | 4 | 4 |
| React Router fixture（6 条路由） | 19.6s | 6 | 4 | 4 |

开启路由遍历后新增的有效接口包括 `/api/Feedbacks/`、`/rest/captcha/`、`/rest/memories/`、`/rest/user/whoami`。外部域记录为 0。

已处理的误报/外跳：

- 同源 `redirect?to=https://...` 和 `window.open` 外部地址被阻止；
- 任意带 `href` 的元素（包括 `mat-list-item` 这类自定义元素）都会做同源/绝对 URL 检查；
- 直接 `location.href = "https://..."` 的顶层 Document 跳转由 CDP Fetch 拦截，并 302 回目标域；
- `.md`、`.json` 等静态文件和带绝对 URL 的 query 不再作为页面路由。

补充本地 React Router 7 + `createBrowserRouter` 验证：fiber 中的 `router.routes` 发现 6 条路由，未出现在 DOM 的 `/hidden` 被遍历并抓到 `/api/hidden`；`/orders/:id` 只记录不导航。页面级 fiber 扫描限制在 4096 步/8 层深度。

补充本地 Vue 3 + `createWebHistory` 验证：router 表发现 6 条路由，其中未出现在 DOM 的 `/hidden` 被遍历并抓到 `/api/hidden`；`/orders/:id` 只记录不按字面导航。SDK `APIAssetResult.FrontendRoutes` 已按路径去重，并优先保留 router 来源。

点击策略已改为跳过会改变路由的普通导航链接，避免提前离开当前路由导致接口漏采；Juice Shop 复测为 50.5s、10 条路由、12 个 REST 接口，仍覆盖 Feedbacks/memories/whoami。

已知限制：React 路由提取依赖 fiber 中可访问的 RouterProvider/Route props，未挂载的懒加载路由仍可能漏；子 frame/Service Worker/下载类外跳不在当前拦截范围；CDP Fetch 拦截会给自定义顶层导航带来少量延迟；路由遍历成本约为关闭时的 3 倍；路由探索已按剩余时间收紧预算，SDK 默认 35 秒 RuntimeTimeout 下仍建议按目标调整 `MaxExploreRoutes`/`RouteInteractionWait`。`APICrawlOptions` 已提供 `DisableRouteExploration`、`MaxExploreRoutes`、`MaxRouteClicks`、`RouteInteractionWait` 供按目标调优。

## OpenAPI 导出

本次 Nebula 回归的 OpenAPI 3.1 文件：`docs/nebula-openapi.json`。本次导出包含 9 个路径、10 个操作，其中 3 个核心 AI POST 接口来自静态 JS 蓝图，并保留 JSON 请求体参数及 `requiresRuntime` 参数提示。

> 口径说明：本次 `MaxJSResources=20` 中的 20 指 JS 资源文件数量，不是接口数量。当前导出为 13 个静态蓝图，经路径和方法合并后为 9 个路径、10 个 OpenAPI 操作；其中 3 个高置信 AI POST 接口是主要业务接口，其余 6 个路径为中置信静态候选，需要在具体页面操作或同源请求中进一步确认。
