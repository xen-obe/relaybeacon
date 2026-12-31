# Relay Beacon 设计说明

版本 1.0.0

本文描述 Beacon 监控、Manager 回环网关、面板和用量账本的当前设计与安全边界。

## 1. 产品定位

Relay Beacon 面向个人自用、低并发、单机运行。核心定位是实验证伪，从不验真：只有事先限定的声明和反证规则，不证明模型身份。实验只用 `FALSIFIED`、`NOT_FALSIFIED`、`INCONCLUSIVE`、`NOT_RUN`；报告另保留 `verdict_at_time`，复核不覆盖原判。验证受阻不等于造假。

项目包含两个程序入口。

| 程序入口 | 职责 |
|---|---|
| `relay_beacon` | 实验目录、只读离线复核和汇总；监控、目录快照、差异及告警 |
| `relay_manager` | 相同只读实验入口；授权和选站、回环 Responses SSE 网关、只读面板及用量汇总 |

Manager 读取 Beacon 站点配置和独立的转发配置，并可读取 Beacon 快照。两个程序入口通过全局参数 `--policy PATH` 共享出站策略。主动监控权限、转发授权和实验判定分别判断，见[共享出站策略](guide.md#共享出站策略)。`experiments` 在加载配置、策略和数据库前分流，只读本地报告；面板也已接入固定报告集合，没有接入实验采集。接口、规则和离线示例见[证伪实验](falsification.md)。

## 2. 模块分工

| 模块 | 职责 |
|---|---|
| `relay_beacon/__main__.py` | 监控 CLI 参数、运行调度、输出、退出码 |
| `relay_beacon/config.py` | JSON 解析、配置校验、地址规范化、站点策略、环境变量名称 |
| `relay_beacon/policy.py`、`send_permit.py` | 共享策略判定、发布与发送许可、代次校验和暂停标记 |
| `relay_beacon/authorization.py` | 转发授权修订解析、有效期与授权历史发布 |
| `relay_beacon/probe.py` | 探测请求、超时预算、重试、响应解析、错误分类 |
| `relay_beacon/state.py` | 敏感数据检查、历史记录验证、目录差异、健康状态、告警 |
| `relay_beacon/store.py` | 监控 SQLite 连接、迁移、事务、POST 额度、历史清理 |
| `relay_manager/__main__.py` | Manager CLI、profile 生成、启动网关与面板、查询用量 |
| `relay_manager/registry.py` | 合并站点与授权配置、有效映射、按监控快照推荐 |
| `relay_manager/gateway.py`、`runtime.py` | 回环 HTTP、候选选站、HTTPS 转发、错误归类、并发和熔断 |
| `relay_manager/events.py`、`large_json.py` | SSE 结束事件、错误和用量观察、大事件增量解析 |
| `relay_manager/ledger.py`、`panel.py` | 请求占位、用量入账与补写、聚合查询、只读 HTML 与 JSON |
| `relay_beacon/experiment.py`、`experiments_*.py` | 原报告骨架、规则复核及五类实验模块，不提供生产实验发送器 |
| `relay_beacon/experiments_cli.py` | 两个 CLI 和面板共用的实验目录、文件读取、原版复核与四态计数，不发送请求 |
| `relay_manager/reconcile.py`、`report.py` | 只读离线账单对账、JSON 交换及独立报告 CLI |
| `relay_manager/risk.py` | 单次实验风险投影和旧接口兼容，尚未接入运行路径 |

Manager 复用 Beacon 的配置、敏感数据检查和监控库读取接口。Beacon 无需 Manager 配置即可检查或查询本地记录。

实验记录的 11 个字段严格为 `claim`、`experiment_id`、`protocol`、`conditions`、`request_hash`、`response_hash`、`observed_result`、`verdict`、`limitations`、`timestamp`、`rule_version`。报告只另加 `verdict_at_time`；复核结果和规则版本独立保存。桌面 `ExperimentStore` 只是接口，没有统一实验数据库实现；Android 已有独立实验和复核表。各模块的摘要覆盖范围和导入门槛不同，不能把相同字段形状视为无条件互通。监控库、用量库和网关终态都不是实验身份结论。

协议和 Token 规则复核已绑定原声明。报告导入不读取环境、不脱敏、不重判，输出才过滤已知值；JSON 导出在过滤前后检查决定性判定所需的摘要和实际观察，元数据不能用占位符改写。骨架直接构造、声明脱敏和部分跨层兼容仍有缺口，见[当前限制](falsification.md#当前限制与复现范围)。这些门槛只检查留存关系，不认证报告来源，也不补造证据。

## 3. 检查流程

```text
读取配置
    |
严格 JSON 解析
    |
校验站点配置和显式指定的共享策略文件
    |
    +-- 未获目录授权
    |       |
    |       +-- skipped，报告 probe_none 或 policy_denied，不发请求或保存记录
    |
    +-- models 且匹配有效 A 规则并允许目录 GET
            |
            +-- SQLite 结构预检
            |
            +-- 基线与最近检查记录校验
            |
            +-- 环境变量检查
            |
            +-- GET /v1/models
            |
            +-- 可选 POST
            |       |
            |       +-- 检查 POST 授权、目录中的目标模型和变更条件
            |       +-- 写事务申请额度
            |       +-- 提交额度
            |       +-- 复核策略与凭据，获准后发起一次 POST
            |
            +-- 写事务读取当前基线
            |
            +-- 计算 diff、健康状态和通知标志
            |
            +-- 结构化敏感数据检查
            |
            +-- 保存检查记录与清理过期历史
            |
            +-- 提交事务
            |
            +-- 输出报告
```

网络请求期间不持有 SQLite 写锁，各站点独立提交。某个站点遇到程序级错误时，先前已经提交的数据仍保留。

## 4. 站点策略

`probe` 只接受两个值。

| 值 | 行为 |
|---|---|
| `none` | 禁止主动 GET 和 POST |
| `models` | 仅在共享策略授予目录权限时允许 GET，POST 仍需单独授权 |

缺省值为 `none`。

`policy` 支持以下值。

| 值 | 行为 |
|---|---|
| `standard` | 根据显式 probe 配置和共享出站策略执行 |
| `interactive_only` | 禁止脚本主动探测 |
| `pirten` | 禁止脚本主动探测 |

名称、环境变量名或主机名中包含 `pirten` 时，也会触发保护。

同一份站点配置中，受保护主机的其他站点别名同样禁止主动探测与转发。主机匹配忽略端口并归一化等价 IPv6 写法。Beacon 拒绝冲突探测配置，Manager 在配置有效时清空受保护主机的映射。

配置匹配无法识别所有域名别名、独立品牌或背后的实际服务提供商。

未提供 `--policy` 时两端禁止出站。共享策略中，A 规则只对匹配站点名、规范化端点和 Key 环境变量名，且处于 UTC 授权时段的站点生效。GET、指定模型的 POST 及转发模型映射分别判定。B 规则禁止同主机出站，优先于 A。本地 `interactive_only` 等保护仍生效。

`monitor_only` 表示没有有效转发映射。`check --no-save` 可以发送已获授权的目录 GET，不会发送 POST。该选项不保存监控库变更，仍可能写入策略旁的锁文件、代次状态或暂停标记。

### 4.1 撤权何时生效

撤权协调的前提是所有同机参与方使用同一受信的本地策略路径和同一套锁协议。`OutboundPolicy.publish()` 发布完整策略，`publish_grant()` 更新单项转发授权。两者分别在独占锁内提交，多项变更没有联合事务。授权修订只影响 Manager 转发。`OutboundPolicy.pause()` 按主机暂停两个程序的出站动作，匹配时忽略端口。

入口锁 `.gate.lock` 和发送许可锁 `.lock` 分工如下。

1. 最外层读者独占入口锁，取得 `.lock` 的共享许可，再放开入口锁。共享许可覆盖最终复核和相应的传输调用。同一线程在持锁段内嵌套复核时沿用已有许可。
2. 写者独占入口锁并等到取得 `.lock` 的独占锁，此后由独占锁保护操作。写者取得入口后，新读者不能补进共享许可队列。在途许可退出后可以完成独占操作，因此连续流量不会以交叠持有共享锁的方式阻止这次写入。入口锁自身没有公平或固定时限保证。在途网络操作及本地 I/O 也会影响耗时。
3. `pause()` 先登记当前实例的内存暂停，再原子持久化 `.paused/` 下的主机标记，随后走写者路径取得独占屏障。持久标记可见后，随后检查该标记的进程会拒绝该主机，即使屏障尚未完成。已通过最终复核的持锁调用可以继续。成功返回意味着标记已持久化并已排空屏障之前的许可。若调用报错，当前实例仍保留内存暂停，其他实例可能已看到标记，调用方不能确认全局暂停已完成。

| 路径 | 与发布的先后关系 |
|---|---|
| Manager 建连 | `send_permit()` 持共享锁，覆盖转发授权、凭据和熔断票据复核以及 `conn.connect()`。锁释放后可发生撤权，已建连仍需再次获准。 |
| Manager 发送 | 在发送前的持久占位提交后重新取得共享锁，复核并调用 `conn.request()`。确认拒发时结清原占位，无新增用量条目。 |
| Manager 等待响应和转发 SSE | 已释放发送锁。发布完成后，旧请求仍可能收到响应、继续交付或产生费用。 |
| Beacon 探测 | `check` 的预检只筛选站点。每次目录 GET（包括重试）及 Chat 或 Responses POST 在 `once()` 中持共享许可完成动作、凭据和剩余时间的最终复核并调用 `opener.open()`。`open()` 包含响应头等待，响应正文在许可释放后读取。已提交的 POST 额度不退回。 |

暂停屏障通过或撤权提交后，后续共享许可中的最终复核会拒绝对应动作，拿不到许可也会拒发。授权时段按复核时采样的 UTC 时间判断，复核后到进入传输前也可能跨过到期点。到期不会中断已获准的传输，已发出的请求无法撤回。

确认 `client_not_allowed` 会触发主机暂停。Beacon 保留已确认的分类，退出网络计时和共享许可后执行暂停。持久化或屏障阶段的文件错误由 CLI 报为 `E303 file`，Manager 则记录 `policy_pause_write_failed`。直接改写、替换或删除文件、配置重载、不同策略路径和旧版实例不受这套提交顺序保证。需要确定全局停发时间时，按 [指南的停发流程](guide.md#撤权生效范围)停止相关进程后再发布、核对和重启。

### 4.2 代次防回滚

`check_generation()` 在规则校验通过后，以 `.generation.lock` 串行比较和更新 `.generation` 中的最高正整数代次与 SHA-256 摘要。摘要取自整份解析后的 JSON，按对象键排序并紧凑序列化，保留数组顺序。无编号旧策略只在没有代次记录时兼容。已有记录时，即使新进程首次读取，也拒绝缺号、较低代次和同代不同摘要。相同快照可重复读取，较高代次推进记录。

`publish()` 要求有编号，先持久化代次记录，再原子替换策略文件。两步间中断可能使旧文件无法使用，可重新发布同代同摘要的完整快照或更高代次。代次记录损坏，或 `.generation.lock` 已标记而 `.generation` 缺失时，校验失败。应保留并核对可信状态。锁和摘要依赖受信本地目录，不能防止整组文件被还原，也不跨独立路径同步。

## 5. 有效快照

| `models` | 含义 |
| --- | --- |
| `null` | 未获得有效模型目录 |
| `[]` | 已确认目录为空 |
| 非空数组 | 已获得有效模型目录 |

有效目录须为 HTTP 200、完整的 UTF-8 JSON 对象，没有重复键，顶层 `error` 缺省或为 `null`，`data` 为数组且每项有合法字符串 `id`。未处理的分页标记、回显当前完整 Key、超出大小限制或正文与 Content-Length 不符时，不保留为有效目录。

失败记录仍可保存，但不参与有效目录差异计算。目录本身有效也可能处于 `degraded` 或 `down`，例如缺少必需模型；监控健康不等于实验判定。

## 6. 差异计算

快照按 `(site, endpoint)` 标识，更换规范化地址后独立建立基线。模型 ID 排序、去重；新增项为当前集合减历史集合，移除项为历史集合减当前集合，分别排序保存。

首次有效快照的 `baseline=true`，两种差异均为 `null`。已有基线且目录不变时，两者均为 `[]`；读取失败时为 `null`。`--no-save` 可计算差异，但不建立新基线。

## 7. SQLite 数据模型

监控数据库使用 `user_version=2`。下列 SQL 是当前表和索引的定义，执行 DDL 不等于完成程序的结构校验或迁移。

### 7.1 checks

```sql
CREATE TABLE checks (
    id INTEGER PRIMARY KEY,
    site TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    stamp TEXT NOT NULL,
    valid INTEGER NOT NULL,
    payload TEXT NOT NULL
);
```

```sql
CREATE INDEX recent_checks
ON checks(site, endpoint, id);

CREATE INDEX snapshots
ON checks(site, endpoint, id)
WHERE valid = 1;
```

`valid` 表示目录是否有效，`payload` 保存检查结果、差异、健康和通知状态。

### 7.2 post_slots

```sql
CREATE TABLE post_slots (
    site TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    stamp REAL NOT NULL,
    base TEXT
);
```

```sql
CREATE INDEX slots_by_site
ON post_slots(site, endpoint, stamp);
```

`stamp` 使用 Unix UTC 时间戳；`base` 是仅目录变化模式使用的历史基线时间。

### 7.3 迁移与识别

程序接受空的版本 0 数据库、仅有兼容 `runs` 表的版本 0/1 数据库，以及包含兼容 `checks` 表的版本 2 数据库。允许保留旧 `runs` 和当前 `post_slots`；额外业务表、视图、触发器、不兼容的唯一索引及未知版本会被拒绝。

表名、列名、类型、主键、非空属性和索引定义都须匹配。设置 WAL 前先查结构，取得写锁后再查一次；已有版本 2 首次写入时可补建 `post_slots`。旧 `runs` 无法可靠关联 endpoint，保留历史数据，但不参与当前基线。结构检查用于减少误操作，不能隔离任意恶意 SQLite 文件。

### 7.4 事务与时间

写事务使用 `BEGIN IMMEDIATE`，持久化时间在取得写锁后生成。历史与快照查询在同一读事务中保持一致。网络检查可能乱序完成，数据库只能保证提交与比较过程的一致性；调度时仍应避免重叠。

### 7.5 数据保留

默认保留 90 天，每次保存检查时清理过期数据。已有有效快照的每个站点和地址组合，额外保留最近有效目录和最近一次检查；两者可能不同，以保留 `stale` 状态。从未获得有效目录的站点，过期失败记录可清理。旧 `runs` 不自动清理，此策略也不作用于独立的用量账本。

## 8. POST 成本控制

POST 默认关闭。发起前须有 Beacon 的 `post` 配置、`models` 探测模式、目录中的目标 ID，以及对应接口和模型的共享策略授权。

| 滚动窗口 | 默认上限 |
| --- | ---: |
| 3600 秒 | 1 次 |
| 86400 秒 | 6 次 |

额度按 `(site, endpoint)` 在同一持久数据库内计算。每次尝试前，在独立的 `BEGIN IMMEDIATE` 事务中重读有效基线、检查变更条件、清理超过 24 小时的额度，再检查小时/日上限和同一变更是否已申请，最后插入额度并提交。之后才取得[发送许可](#41-撤权何时生效)，复核策略和凭据。

失败、超时、发送前复核拒绝或进程中断均不退额度。`--no-save` 不发 POST；预检确认目录和 POST 均获授权时，保存检查拒绝 `:memory:` 数据库。仅目录变化模式的首次基线不发 POST；额度耗尽时仍可保存变更，但没有新变化时不自动补发。

不同数据库、站点名、endpoint 或机器不共享额度；计算依赖可信系统时钟。这是请求次数限制，不是金额上限。

## 9. 告警去重

告警比较 `health`、`category`、`missing`、有效目录差异和最近一次相同接口/模型的 POST 结果。首次检查、首次有效基线、状态变化、模型变化和故障恢复产生通知事件；连续相同故障默认只通知一次。正数 `alert_cooldown_seconds` 允许持续故障到达间隔后再次提醒。

JSON 的 `notify` 表示当时是否应通知。人类模式 `check --quiet` 只输出应通知的已保存检查，退出码仍反映健康状态。跳过 POST 时保留同接口、同模型的最近结果，上次失败不会因本轮跳过而恢复。程序只保存通知判定，没有外部送达确认、消息队列或重发机制。

## 10. Beacon 探测网络规则

只允许 HTTPS，禁用环境代理和自动重定向，以 unredirected Authorization 头发送鉴权。每站共用 30 秒预算；GET 对超时、部分连接/DNS 错误和 HTTP 5xx 最多尝试 3 次，退避 250、500 毫秒。POST、429、凭据/权限错误和超大响应不自动重试。成功及错误正文的读取上限均为 2 MiB。

完整 HTTP 403 正文中明确的 `error.code` 或 `error.type` 可触发 `client_not_allowed`；只有文案或 HTML 时仅给低置信提示，截断正文不作强分类。这是原监控分类，独立证伪实验的条件与错误规程另见[实验说明](falsification.md)。

## 11. Beacon 密钥与敏感信息

配置只存站点地址、环境变量名及非敏感参数，Key 值只由进程环境提供，不写配置、代码、仓库、命令参数、样本或日志。获准请求会将鉴权发给指定服务；“本地保存变量名”不表示 Key 从不离开机器。

Beacon 对配置中的站点名/地址/模型 ID、响应目录 ID、历史 payload、差异、数据库写入前的结构化与序列化记录，以及最终输出，检查是否含当前完整 Key。结构检查在 JSON 序列化前进行，覆盖引号、反斜杠等转义情形。历史含当前完整 Key 时返回 `E302`，不会自动删除历史中的敏感内容。

部分回显、编码变体、已轮换且当前不可见的 Key 不在完整匹配保证内。实验采集应只留下必要的公开观察；不能以输出过滤代替采集端保密。

## 12. Manager 网关、面板与账本

### 网关决策与转发

Manager 要求 `providers` 中的站点名都存在于 Beacon 配置中。可转发映射来自三者的交集。Manager 设置须允许 Responses 并匹配规范化 endpoint、模型白名单和映射，最新的 `authorization` 修订须绑定站点、endpoint 和 Key 环境变量且批准该映射，共享策略也须有匹配的 A 规则和精确 `forward` 映射。保护规则优先。整段授权历史必须有效，暂停、撤销或过期时不回退到旧版。旧顶层 `policy_source` 和 `verified_at` 不授予权限。

Manager 在启动时解析本地授权历史，判定时检查有效期并重读共享策略。`status` 用自己的配置计算站点模式，不查询网关进程。编辑配置不会发布授权或更新已加载的映射。

`publish_grant()` 接收单个 `grant_id` 的完整修订序列，将最新修订号、状态和包含全部前序修订的摘要写入策略旁的 `.grants.sqlite3`。已有历史只允许相同内容或按原历史续接，`revoked` 后不可续接。启用授权库后，每次转发判定要求本地修订与库中对应记录完全匹配。发布暂停、撤销或新修订可阻止旧修订继续通过复核，新映射仍要重新加载配置。

仅一份授权库文件存在，或授权库必需却缺失、读取失败时，转发复核返回 `policy_unavailable`。缺少对应授权头或授权头不匹配属于普通拒绝。默认模式下两份文件都缺失仍可只使用配置里的授权历史。设置 `RELAY_AUTHORIZATION_POLICY` 与 `--policy` 的绝对路径一致可强制要求授权库。仅配置的修订历史只在本次配置内校验，不受共享策略 `generation` 保护。

`recommend` 在有映射且有有效 Key 的站点中参考最近 15 分钟的监控记录，过期或缺失记录视为未知。`profiles` 使用有效映射生成固定站点配置，无需健康排序。网关按配置顺序和实时限制处理候选，无需读取快照或调用推荐。

网关固定监听 IPv4 回环地址，默认端口为 8765。它校验 Host、拒绝 Origin，并可要求独立的本地 Bearer token。网关仅接受带明确长度的流式 `POST /v1/responses` 请求，校验 JSON 后只改写顶层模型值，使用站点环境变量中的 Key 重建上游请求头。有状态请求必须固定站点。

全局和每站并发限制及熔断状态保存在网关进程内。未固定站点时，尚未开始发送且连接失败才可有限切换，证书校验失败会停止该请求。候选选站、建连及发送前复核当前授权。建立连接和发送前也检查凭据绑定及熔断许可。复核拒绝会结束当前请求。未获授权返回 403 `policy_denied`，相关策略不可用时返回 503 `policy_unavailable`。开始发送后禁止自动重放。上游 socket 超时按操作计时。非成功 HTTP 错误体用于分类，验证通过的 HTTP 200 SSE 按原字节转发，观察器使用同一 JSON 解析器处理大小事件，并对大事件增量解析，只提取结果、错误和用量。异常终止或事件结果冲突可能记为 `UNKNOWN`，不补造结束事件。

### 下游响应结算

完整流的结算在下游 HTTP 分块结束块之前进行。上游 SSE 事件仍按原字节逐块转发。看到 SSE 终态事件不代表上游 HTTP 正文已经完整，也不代表本地已经结算。

1. 读到上游 HTTP 正文边界，验证传输完整性并确定 SSE 结果。
2. 调用 `circuit.leave()` 释放站点票据和并发名额，并更新熔断状态。保存幂等终态和用量，或在写失败时按原请求编号尝试保留待补事件。记录结果日志。
3. 路由返回后释放全局并发名额，再对可正常结束的下游流发送 HTTP 零长度结束块。传输截断、SSE 终态无法确认或客户端提前断开时，不补发正常结束块。异常路径仍须释放名额并按可确认的结果结算。仅结束块写失败时记录 `downstream_end_failed`，保留已结算的上游结果。

客户端正常读到 HTTP 结束后，旧请求已不再占用站点和全局名额。旧请求的幂等终态若已持久化，同键同指纹重试就会看到终态。并发中的其他请求、限流及熔断仍独立生效。结束块表示结算已尝试，不能证明 SQLite 写入成功。进程中断、账本不可写与终态已保存但用量待补是不同状态。

### 请求幂等

单次入站请求一旦进入 `conn.request()` 就不再换站重放。跨提交防重只适用于携带单个有效 `Idempotency-Key` 的流式 Responses 请求。该头不传给上游，Beacon 探活也不使用这套机制。

1. 网关在本地校验请求后、选站前查询原记录。本地主体为 `env:<local_token_env 变量名>`，未启用认证时为 `local`。同一账本中的 `(subject_hash, key_hash)` 唯一，两个值分别取 SHA-256。指纹对原始请求体字节计算 SHA-256，指定 `X-Relay-Site` 时在计算前追加一个零字节和该头的值。自动选中的站点及改写后的模型不参与比较。
2. 预查未命中仍需在建连后、发送前调用 `Ledger.begin_request()`。它在 `BEGIN IMMEDIATE` 事务中重新检查并占位，仅 `new` 可以继续复核发送。并发请求可能已建连，但无法凭相同主体和键重复取得新占位。查询或登记失败返回 503 `ledger_unavailable`。
3. 指纹不同返回 409 `idempotency_conflict`。指纹相同按下表拒绝重复发送。网关只保存摘要及结果元数据，不保存可回放的 SSE。

| 账本状态 | 含义 | 同键同指纹的响应 |
|---|---|---|
| `pending` | 已占位，未持久化终态。可能尚未发送，也可能已经发送 | 409 `idempotency_in_progress` |
| `completed` | 已有确定分类，包括失败和 `not_sent` | 409 `idempotency_duplicate` |
| `unknown` | 分类为 `UNKNOWN` 或 `client_gone` | 409 `idempotency_unknown` |

`serve` 对无键请求也会登记，键摘要为 `NULL`，不同提交之间不去重。嵌入式网关没有 `Ledger` 实例时，带键请求返回 503 `ledger_unavailable`。占位与最终发送复核分开。由当前请求的处理方在已有 `request_id` 且 `sending` 仍为 `False` 时，调用 `Ledger.mark_not_sent(request_id)` 结清确认未发送的占位，例如最终复核拒绝。保存后状态为 `completed`、`status=0`、`result=not_sent`、`recorded=1`，不会新增 `usage` 条目或待补事件。原拒绝响应保持不变，有键记录仍消耗原键且不可重发。`sending` 在调用 `conn.request()` 前置为 `True`，此后的异常不能作为未发送的证据。

若进程中断或确认的终态无法持久化，占位仍可能留在 `pending`。恢复过程不能仅凭记录超时或请求进程已退出就推断 `not_sent`。没有按时间自动释放的机制。重启后仍依赖同一账本中的记录。换主体、换键、丢失或回退账本都可能重复执行。该机制无法保证上游执行或扣费恰好一次。

### 面板和用量账本

面板在独立的 IPv4 回环端口提供 GET/HEAD，默认端口为 8766，检查 Host 并拒绝 Origin，不使用网关的 Bearer 认证。HTML 与 JSON 读取监控、账本以及 `--experiment-report` 固定指定的本地报告，展示四态、独立复核和实验目录；网页不能传入文件路径、修改配置或运行实验，不显示 Key、报告原始观察或另一个进程的实时熔断。未指定报告时计数全为 0，不生成实验记录。坏报告隔离于独立站点和用量资源；具体路由见[指南](guide.md#本地只读面板)。

账本默认使用 `relay_usage.sqlite3`。`Ledger` 初始化可创建新库，也可升级兼容的版本 0 和 1。版本 0 的 `usage` 表保留，并增加 `requests` 表和待入账索引。两种升级均新增 `ledger_identity`，设置 `user_version=2`。运行中的实例核对文件设备号、inode 和库内标识，拒绝继续使用检测到的替换库。这无法防止整库回退。面板和 `usage` 命令只读汇总已入账的尝试，不迁移或补写。连接失败后换站成功可有两条记录，本地拒绝不计。

查询按 UTC 日或映射后的上游模型分组，未知用量与零分开。多份终止用量快照只保留一致字段。若有有效输入及输出，缺失总量可用两者之和推算，明确总量不一致时记为未知。账本不适合作为结算依据。

### 账本写入与恢复

保存终态和写入用量分开提交。`queue_event()` 先持久化结果、UTC 时间、站点、模型、HTTP 状态和已知用量。已有占位时更新同一 `request_id`，未占位的尝试（例如连接失败）单独建立事件。`Ledger.record()` 将已保存的事件插入 `usage`，在同一事务中将事件标为 `recorded=1`。确认记录保留以支持按 ID 重试，无幂等键的事件入账时清除主体及请求体摘要。中断时已提交的事件可以留待补写。

发送前的幂等查询或持久占位写失败分别记录 `ledger_lookup_failed` 或 `ledger_reservation_failed`，返回 503 `ledger_unavailable`，不发送上游推理请求。确认未发送但不能结清占位时记录 `ledger_not_sent_write_failed`，不走用量补写路径。保存发送结果或用量失败时网关记录 `usage_write_failed`，不改变已交付的响应，也不重放请求。有请求编号时尝试用原编号再次保存事件，失败记录 `usage_queue_failed`。存储持续不可用或进程中断时，可能只剩占位，未占位的尝试也可能完全缺失。

`pending_events()` 列出有终态且 `recorded=0` 的事件。`reconcile(limit=100)` 在一个写事务内按时间取一批补账并确认，返回本批新增条数。某条事件无法入账时整批回滚，异常附带该事件 ID，可按 `request_id` 单独补写已核对的其他事件。重复执行不会再次计入同一已确认事件。`unknown` 可原样入账，补写不会推算未观察到的结果。`pending_requests()` 只列出无终态的占位，须结合上游证据核查。恢复接口不发送网络请求，也不清除幂等键。操作示例见 [指南的账本恢复](guide.md#账本恢复)。

### 实验风险边界

`assess_experiment()` 只校验并投影一次实验的公开判定，不重判观测，不证明身份或授予出站权。`FALSIFIED` 对应高风险，`NOT_FALSIFIED` 对应低风险，其余对应未知；这些风险仍限于各自声明。需要归档时用 `experiment_for_archive()` 提取 12 个字段，不把展示字段混入观察。旧 `assess_provider()` 返回值已移除身份标签与同名布尔出口，但仍接受禁用的 `confirmed_fake` 入参；其内层 `report` 也含额外展示和策略字段，不能直接交给报告 CLI。旧信号、指纹与准入标志不是实验结果，缺失的时间和摘要不能补造。

实验风险尚未接入探测、推荐、网关或面板。Android 已迁移四态实验、报告和复核，旧评分只读且不映射新判定，但仍把 Keystore 密文存入 SQLite，违反只记录环境变量名、不落文件的要求。应用版本、实验规则版本、数据库版本和授权格式分别管理，不能随文档升级一起改写历史。

## 13. 验证范围

测试覆盖两个程序入口。

| 测试类 | 验证范围 |
|---|---|
| BeaconTests | 模拟 HTTP、共享内存 SQLite、配置、状态、差异、额度、告警 |
| ProcessTests | 真实 Python 子进程、退出码、关闭 stdout 管道 |
| DiskTests | 临时磁盘数据库、WAL、只读连接、迁移、锁竞争和跨进程额度 |
| Revisions、AuthorizationRegistry | 授权历史、时间窗和模型映射 |
| ChannelContract | 共享策略、保护优先、授权范围和状态变更 |
| Policy | 选站、profile 和熔断 |
| SendTicketTests、GatewayPreSendTests | 建连与发送前的授权、凭据和熔断许可 |
| Observer | SSE 结束事件、错误归类、大事件解析 |
| Integration | 本机假上游的转发、限流、断连和禁止重放 |
| RequestIdempotency | 同键冲突、跨实例防重、未知结果与账本补写 |
| LedgerPanel、ObserverLedger、GatewayLedger | 用量汇总、SSE 结束事件和模拟网关记账 |
| RiskGradingTests | 旧兼容策略边界，不作为身份结论或实验判定 |
| test_experiment、test_experiments_* | 11 字段记录、四态、历史原判、版本复核及各实验的证据门槛 |
| test_reconcile、test_report、test_risk_falsify | 离线账单可比性、报告交换与呈现、风险投影及归档边界 |
| test_experiments_cli、test_experiments_panel | 两个 CLI、固定报告集合和内存 HTTP Handler，只读且不出站 |
| test_integration_contract | 合并后的跨模块约束；当前仍有失败和旧夹具接线错误，不能称整仓通过 |

完整桌面回归命令如下，列出命令不表示当前已通过。

```bash
python3 -B -W error::ResourceWarning -m unittest discover -s tests -v
```

单元测试使用模拟响应或合成数据。集成测试在随机回环端口启动网关和假上游，需要本机 TCP 套接字，无需真实 Key 或站点。沙箱拒绝套接字时，对应集成用例未进入行为断言，不能以 mock 通过冒充真实监听通过。两个已知 `client_gone` 失败子用例保持原样；当前阻塞和本轮边界见[验收说明](packaging.md#测试与验收范围)。

## 14. 源码发布包

源码 ZIP 按[打包清单](packaging.md#源码归档)生成。解包根目录须同时提供两份示例 JSON，并保留打包脚本、测试所需 Android 源文件和文档；不携带本地授权、凭据、运行状态或内部报告。验收实际归档的解包内容和 CLI，不能只看工作区。源码 ZIP、PyInstaller 桌面包和 Python 包元数据分别维护。
