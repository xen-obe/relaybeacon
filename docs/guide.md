# 使用指南

本文对应 **1.0.0**。Relay Beacon 面向个人自用、低并发、单机运行，只做能被实验推翻的检测，从不证明模型身份。四态判定、11 字段记录和采集细节见[证伪规程](falsification.md)。本页说明当前 CLI、面板、监控与授权网关。

## 环境与路径

从源码运行需要 Python 3.11+ 及标准库 `sqlite3`，无需 pip 安装。主动出站策略依赖 POSIX 文件锁，Beacon 网络总预算还依赖 Unix 信号和主线程；Windows 可用本地只读功能和离线实验分析，不能绕过锁启用探测或转发。桌面包自带运行时，见[打包与验收](packaging.md)。

从仓库根目录查看实际参数：

```bash
python3 -B -m relay_beacon --help
python3 -B -m relay_manager --help
python3 -B -m relay_manager.report --help
```

源码默认读取当前目录的 `config.json`、`config.manager.json`，后者缺失时兼容 `config.local.json`。`--config`、`--manager` 和 `--policy` 放在子命令前；Beacon 的 `--db` 也放在子命令前，Manager 的数据库参数放在对应子命令后。显式相对路径以当前工作目录为准。

可先直接使用仓内两份示例配置；两者默认关闭出站。正式使用时只复制尚不存在的配置，保留已有文件，并把本地配置、数据库和报告放在受保护目录。配置只引用凭据环境变量名，Key 值由启动进程的环境提供，不创建 `.env` 或其他凭据文件。

## 生成与复核报告

以下 Bash 块可从源码根目录完整运行。它只分析内存中的合成用量正文，在新建临时目录写入报告和 HTML，不需要 Key，不发请求。`b'{}'` 是演示用的内存请求正文；不能在真实实验中用它补造缺失的请求摘要。

```bash
demo_dir=$(mktemp -d)
python3 -B - "$demo_dir" <<'PY'
from pathlib import Path
from sys import argv
from relay_beacon.experiments_token import Exchange, token_consistency
from relay_manager.report import export_json

samples = [
    Exchange(b'{}', b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}'),
    Exchange(b'{}', b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":12}}'),
    Exchange(b'{}', b'{"usage":{"input_tokens":7,"output_tokens":5}}'),
    None,
]
records = [token_consistency(sample).to_record_dict() for sample in samples]
folder = Path(argv[1])
(folder / 'experiments.json').write_text(export_json(records), encoding='utf-8')
(folder / 'experiment.json').write_text(export_json(records[:1]), encoding='utf-8')
PY
python3 -B -m relay_beacon experiments review "$demo_dir/experiments.json" --json
python3 -B -m relay_manager experiments summary "$demo_dir/experiments.json" --format json
python3 -B -m relay_manager.report "$demo_dir/experiment.json" --format text
python3 -B -m relay_manager.report "$demo_dir/experiment.json" --format html > "$demo_dir/experiment.html"
python3 -B -m relay_manager.report "$demo_dir/experiments.json" --format summary > "$demo_dir/summary.html"
printf '%s\n' "$demo_dir"
```

输出中四态各 1 条。第一份报告的算术反例是 7 + 5 不等于 11，只推翻用量加和声明，不说明哪一项错了，也不说明模型身份。最后一条没有实验样本，保留 `NOT_RUN` 和空摘要。

报告严格保留 `claim`、`experiment_id`、`protocol`、`conditions`、`request_hash`、`response_hash`、`observed_result`、`verdict`、`limitations`、`timestamp`、`rule_version`，另加 `verdict_at_time`。首次导出才填当时判定，离线导入要求已有该字段；复核结果另列，不修改输入文件。不要把手工改写的判定称为复核。决定性判定须有规程要求的实际观察与摘要；空记录、执行标志或环境变量名不能充当证据。

### 只读实验命令

两个模块的 `experiments` 子命令相同，无需加载站点配置、共享策略或数据库：

| 子命令 | 行为 |
| --- | --- |
| `list` | 列出 16 项实验、当前规则版本和离线复核方式 |
| `review REPORT [REPORT ...]` | 按原版入口复核或检查字段一致性，输出独立复核结果 |
| `summary REPORT [REPORT ...]` | 按报告当前 `verdict` 统计四态，不给站点或模型打总分 |

三者支持 `--json`；汇总另支持 `--format text/html/json`。报告路径可多选，合计最多 32 个普通文件、8 MiB，接受单条对象或报告数组以及 UTF-8 BOM。缺少 `verdict_at_time`、未知判定、重复键或读取中变化会拒绝整批；失败退出 3，不输出部分结果。

`--secret-env NAME` 可重复指定，只填来自报告外可信配置的变量名。它供输出过滤和目录报告变量名核对使用，不授权出站。`review` 输出含 `recorded_verdict`、`verdict_at_time`、复核 `verdict`、所用规则版本、方式和限制；这些是独立复核信息，不是另一条 11 字段实验记录。

| 实验 | 当前离线复核能力 |
| --- | --- |
| 最小 Responses | 本版完整记录规则复核 |
| 六类 Token/用量 | 按实验编号和原规则版本复核，声明须逐字匹配 |
| 目录与调用 | 原版报告内部一致性检查，可信变量名单须由报告外提供 |
| 参数、两种 SSE | 本版字段与观测一致性检查，未重放原始报文 |
| 一致性、三类随机题、离线对账 | 尚无 CLI 可用的原版离线复核入口，独立结果为 `INCONCLUSIVE`，原判保留 |

没有原版规则、留存证据被脱敏或同版结果不一致，都只表示无法充分复核，不表示造假。重新采集是另一次实验，不能覆盖旧件。

当前 `review` 的跨报告凭据处理仍有缺口：未显式列出可信变量名时，另一份报告编号中的凭据文本可能原样输出。报告原件应仅含公开元数据，不能把导入或复核成功视为已安全脱敏；现状见[限制清单](falsification.md#当前限制与复现范围)。

### 报告呈现入口

`relay_manager.report` 读取 UTF-8 报告数组。`--format text` 展示四段文本，`html` 要求恰好一条报告，`summary` 输出四态计数 HTML；可重复指定 `--secret-env NAME`。它只展示已有记录，不执行实验、重判或认证来源，读取或格式错误退出 2。

`import_json()` 返回未脱敏的内存副本；输出应经过 `export_json()` 或 `render_*()`。JSON 导出对当前或历史为 `FALSIFIED`、`NOT_FALSIFIED` 的记录检查双摘要和实际观察，证据不足就拒绝，不补摘要、不改判。编号、规程、时间、摘要或规则版本含已知凭据时拒绝输出，不用占位符改写元数据。显示历史材料成功不等于它可以重新归档；现有边界缺口见[当前限制](falsification.md#当前限制与复现范围)。

## 本地只读面板

先使用上面的报告示例生成临时文件，再在同一终端启动：

```bash
python3 -B -m relay_manager --config config.example.json --manager config.manager.example.json panel --experiment-report "$demo_dir/experiments.json"
```

本机访问 <http://127.0.0.1:8766/>，用 `Ctrl+C` 停止。`--port` 可改端口，`--db` 指定监控库，`--usage-db` 指定用量库；`--experiment-report` 可重复指定本地报告。文件路径只由启动参数决定，网页不能提交路径、修改配置、执行实验或发起转发。原文件更新后，下次读取会重新载入。

| 路径 | 内容 |
| --- | --- |
| `/` | 监控、用量、四态汇总、离线复核及实验目录 HTML |
| `/api/status` | 站点、用量和实验概览 JSON |
| `/api/sites` | 站点状态 JSON |
| `/api/usage` | 已入账用量 JSON |
| `/api/experiments` | 固定报告集合的目录、计数、独立复核和限制说明 |

只监听 `127.0.0.1`，只接受 GET、HEAD，Host 须为带当前端口的 `127.0.0.1` 或 `localhost`，任何 Origin 都被拒绝。面板没有网关的 Bearer 认证，保留本机使用。页面不加载外部资源，不返回报告路径或原始观察，没有 Key 显示和编辑功能；它读取配置声明的变量用于敏感值过滤。无监控快照时显示 `unknown`，没有报告时四态计数均为 0，不虚构实验结果。

坏报告使实验资源返回 503，独立的站点和用量资源仍可读取。面板不显示另一个网关进程的实时熔断或风险。本轮因套接字受限，仅用 mock 检查启动参数、真实 Handler 和页面输出；上述启动命令未完成真实监听、浏览器或起停验收。

## 监控命令与数据

以下命令使用关闭出站的示例配置：

```bash
python3 -B -m relay_beacon --config config.example.json --json check --no-save
python3 -B -m relay_manager --config config.example.json --manager config.manager.example.json status
```

Beacon 三站均为 `probe_disabled / probe_none`、`saved=false`；Manager 三站均为 `monitor_only`。全部探测关闭时退出 0 只说明命令正常完成，不能据此说站点健康。`status` 在新进程计算传入配置，不查询旧网关，也不证明旧进程已停发。

| Beacon 命令 | 用途 |
| --- | --- |
| `check` | 执行获准的检查；激活站点的结果逐站保存 |
| `check --no-save` | 不保存监控记录、不发 POST；仍可能发送已获授权的目录 GET |
| `check --quiet` | 终端只输出应通知的结果，退出码仍反映健康状态；JSON 不省略记录 |
| `list [site]` | 最近有效快照；最近失败时保留旧快照并标 `stale` |
| `history site --limit N` | 最近记录，N 为 1–1000，默认 10 |
| `diff site` | 最近已保存的目录差异，不重新请求 |

监控 JSON 的 `schema_version` 为 3，与应用、实验规则和数据库版本分别维护。`models=null` 表示未取得有效目录，`[]` 表示确认空目录；差异的 `null` 表示没有比较，`[]` 表示已比较且没有变化。快照按站名和规范化 endpoint 分开，失败不会制造全量下架。

| Beacon 退出码 | 含义 |
| --- | --- |
| 0 | 正常、只读查询成功或全部探测关闭 |
| 1 | 降级，例如空目录或探活失败 |
| 2 | 站点不可用或缺少必需模型 |
| 3 | 配置、数据库、文件、内部错误或所需快照不存在 |
| 64 | 参数错误 |

常见程序错误是 `E301 config`、`E302 database`、`E303 file`、`E304 internal`。这些健康状态、错误分类和退出码都不是实验证伪判定。

### 配置字段

完整默认文件见 [Beacon 示例](../config.example.json) 和 [Manager 示例](../config.manager.example.json)。配置拒绝重复键、未知字段和把密钥值写入 `api_key`、`token` 等字段的做法。

| Beacon 字段 | 约定 |
| --- | --- |
| `sites` | 非空站点数组；每项必须有唯一 `name`、HTTPS `base_url`、`api_key_env` |
| `probe` | 默认 `none`；`models` 还须有共享策略的目录授权 |
| `policy` | 默认 `standard`；`interactive_only`、`pirten` 禁止自动出站 |
| `required_models` | 业务依赖的模型 ID，缺失会影响监控健康，不推断身份 |
| `post` | 可选；`kind` 为 `responses` 或 `chat`，绑定具体 `model`，另须相同接口和模型的授权 |
| `retention_days` | 1–36500，默认 90；仅作用于监控历史 |
| `alert_cooldown_seconds` | 0–31536000，默认 0；0 为只按变化通知 |

地址只支持 HTTPS 根路径或 `/v1`，统一成 `/v1`，拒绝用户信息、查询串、片段、百分号编码和其他多层路径。环境变量名须符合 `[A-Za-z_][A-Za-z0-9_]*`。关闭探测不要求变量有值；获准出站时缺值为 `missing_env`，含空白、控制字符或非 ASCII 内容为 `bad_env`，不自动修剪后发送。

### 探测、额度与告警

Beacon 每站网络共享预算 30 秒，单次超时上限 10 秒；目录 GET 对部分连接故障和 5xx 最多尝试 3 次，退避 250、500 毫秒。POST 不重试，默认额度为每滚动小时 1 次、每滚动日 6 次；额度参数为 1–86400，可设 `on_change_only`，此时首次基线不发 POST。读取成功或错误正文上限均为 2 MiB，不自动翻页、重定向或解析 Retry-After。独立证伪实验有各自规则，不能套用这些监控采集默认值。

POST 额度在持久数据库中先提交，失败、撤权拒发或进程中断不退回；按站名、endpoint、数据库分别计算，不是金额上限。`--no-save` 不发 POST。跳过 POST 时，最近一次同接口、同模型的失败仍可影响健康，不能凭跳过恢复正常。

首次检查、目录或健康状态变化、故障恢复会产生 `notify`，连续相同状态默认不重复提醒。历史记录里的 `notify` 只是当时的判定，没有消息送达确认或重发队列。定时任务应避免重叠，凭据由调度进程环境注入；本项目不提供自动通知服务。

## 共享出站策略

**A 类**只执行已明确获准的动作；**B 类**只允许交互使用，自动化程序零出站，不探测、转发、自动选站或生成转发配置。两个运行入口使用同一个受信本地绝对 `--policy` 路径；省略时禁止主动出站。独立实验的注入适配器尚未接入这套发送许可，不能用它绕过授权。

B 站在 Beacon 中保持 `probe: none`、`policy: interactive_only`，移除 `post`；Manager 省略对应规则或保持 `monitor_only`、关闭转发，移除授权和映射，不给自动化进程注入其 Key。共享策略的 B 规则只接受站名、端点和 `channel`：

```json
{
  "version": 1,
  "generation": 1,
  "sites": [
    {"name": "relay-a", "endpoint": "https://relay-a.example.com/v1", "channel": "B"}
  ]
}
```

这是拒绝出站的本地示例，没有伪造授权。B 和本地保护规则优先于 A，按主机覆盖别名并忽略端口；程序无法识别所有别名，维护者仍须登记限制。名称、主机或变量名含 `pirten` 也会触发保护。

A 规则必须根据真实授权逐项填写，本文不提供可直接启用的虚构授权：

| 共享策略字段 | 要求 |
| --- | --- |
| `name`、`endpoint`、`api_key_env` | 精确匹配站点、规范化端点和凭据变量名 |
| `channel`、`reference` | A 类及真实人工审核依据；文件格式通过不证明授权真实 |
| `valid_from`、`expires_at` | UTC 有效期，左闭右开 |
| `allow_catalog` | 目录 GET 单独批准 |
| `post` | 探活接口及具体模型单独批准 |
| `forward` | 逻辑模型到实际模型的明确映射，禁止通配符 |
| `generation` | 发布时必需的正整数代次；改动后递增 |

顶层策略格式 `version` 为 1。策略不可用、过期或不匹配就拒绝出站。结构化 `client_not_allowed` 会暂停同主机后续主动访问，具体识别位置以各采集规程为准；普通 401、403、429 或网络错误不作身份推断。

### 撤权生效范围

共享策略通过 `OutboundPolicy.publish()` 发布，单项转发授权通过 `publish_grant()` 发布，主机暂停用 `OutboundPolicy.pause()`。它们各自完成，不是联合事务。直接改文件、换路径或删除锁不会提供同样的顺序保证。

发送许可在 POSIX 锁内覆盖最终授权与凭据复核和相应传输调用。Manager 建连和发送分别复核；已建连仍可被拒发。发布端阻止新许可进入，等待已有许可退出后提交，不能保证固定等待时限。暂停先写内存与持久标记，再等待屏障；调用报错时不能宣称全局停发已完成。细节见[设计说明](design.md#41-撤权何时生效)。

需要确定全局停发时间时：

1. 停止调度、新请求和全部相关旧进程，确认退出。
2. 根据真实权限发布新策略和授权修订，保留旁文件，核对所有实例使用同一路径。
3. 用 `status` 核对转发配置，另逐项核对 Beacon 目录和 POST 规则。不要用会出站的 `check` 检验停发；确认后再重启。

已发出的请求可能继续执行或计费，撤权不召回请求。保留策略旁的 `.gate.lock`、`.lock`、`.generation`、`.generation.lock`、`.paused/`，以及启用授权库后的 `.grants.sqlite3`、`.grants.required`；运行中不删除或替换。代次和摘要可阻止同一路径的低代次、缺号或同代不同内容，不能识别整组受信状态被回退。

## 本地反向代理

Manager 网关只监听 IPv4 回环，默认端口 8765，仅接受带唯一 Content-Length 的流式 `POST /v1/responses`，不支持 Chat 转发、非流式、WebSocket 或分块入站请求。有状态请求须用 `X-Relay-Site` 固定站点。它校验 JSON 后只改顶层模型值，重建鉴权头，不把客户端凭据、Cookie 或自定义头复制给上游。

### 站点授权

转发映射须同时属于 Manager 配置、最新有效授权修订和共享策略。Manager 的 `access_mode=proxy_enabled`、`forwarding_allowed=true`、`allowed_protocols`、`allowed_models`、`endpoint`、`model_map` 都须匹配，不能仅改布尔开关放行。

`authorization` 是每站独立、从 1 连续追加的修订历史。有效修订绑定 `grant_id`、站点、端点、变量名、`forward_responses` 动作和模型映射；`policy_source` 必须引用真实审核依据，`verified_at <= valid_from < expires_at`，核验时间不得在未来。这里的 `verified_at` 指授权审核时间，不是模型验真状态。只用最后一版，不回退旧授权；暂停追加 `suspended`，撤销追加 `revoked`，撤销后该编号终止。

仅修改配置不会发布修订，运行中的配置与映射也不会自动重载。启用共享授权库后，最终复核要求本地历史与库中头部完全匹配；可设置 `RELAY_AUTHORIZATION_POLICY` 为同一策略绝对路径来要求库始终存在，缺失或损坏时拒绝出站。

### 请求、失败与幂等

Host 须为带当前端口的回环主机且不得有 Origin。建议配置独立 `local_token_env`，值只注入网关环境，名称和值均须与上游 Key 分离。默认全局并发 8、每站 1，面向个人低并发使用；熔断、并发限制只在单进程内生效。

未固定站点时，只在尚未发送且连接失败时有限换站。证书错误、授权或凭据复核失败停止当前请求；一旦进入 HTTP 发送阶段，禁止自动重放。SSE 原始字节按上游转发，终态事件不等于 HTTP 正文结束。先确定上游正文完整性、释放并发并尝试结算，再结束下游分块；结果不明记 `UNKNOWN`，不补造完成事件。客户端断开记账仍有两个已知 `client_gone` 失败子用例，不能宣称这条路径已验收。

可选 `Idempotency-Key` 仅在同账本、同本地主体、同键内防重，不缓存 SSE。改变原始请求字节或固定站点会冲突；已有 pending、终态或未知记录均拒绝再发。换键、换主体、账本丢失或回退仍可能重复执行，不能保证上游执行或计费恰好一次。

`recommend` 只读近期监控快照推荐新会话候选，不查询网关实时熔断；`profiles` 只为已有有效映射生成受管配置，不覆盖无管理标记的文件，也不修改全局配置。二者不为 B 类站点选站或生成配置；不应把健康、低风险或实验未发现反证当成授权。

## 用量账本与恢复

只读查看一个临时空路径，避免与已有本地账本混淆：

```bash
usage_dir=$(mktemp -d)
python3 -B -m relay_manager --config config.example.json --manager config.manager.example.json usage --usage-db "$usage_dir/usage.sqlite3"
```

结果是 `day`、`model` 两个空数组，不会创建账本。实际网关默认使用 `relay_usage.sqlite3`，`serve`、`usage`、`panel` 应指定同一 `--usage-db`。按 UTC 日或实际上游模型汇总，连接失败后换站成功可计两次尝试，本地拒绝不计。

`requests` 是已入账尝试数，`successes` 是 `ok` 数，`reported` 是有总量的条数。未知与 0 分开，账本允许从完整输入、输出推算缺失总量；这与 Token 加和实验“缺项不补算”的规程不同。账本不是完整账单或金额凭据，不能从成功数推算未观察到的用量。

### 账本恢复

监控库与用量库分别维护，当前数据库版本均为 2；实验记录不自动写入其中。升级或恢复前使用 SQLite 一致性备份，不能只复制正在运行的 WAL 主文件。`Ledger` 初始化可能创建或升级库，操作前核对真实路径，不用一个空新库替代遗失账本。

| 接口或日志 | 含义与处理 |
| --- | --- |
| `pending_events()` | 已有终态但未入账的事件 |
| `Ledger.reconcile()` | 只补写已保存事件，默认每批 100，幂等、不发网络请求；不是离线账单对账实验 |
| `pending_requests()` | 只有占位、尚无终态；不能凭超时自动判未发送或释放键 |
| `ledger_lookup_failed`、`ledger_reservation_failed` | 发送前查询或占位失败，拒发 |
| `ledger_not_sent_write_failed` | 确认未发出，但结清占位失败；补账不推断结果 |
| `usage_write_failed`、`usage_queue_failed` | 结果或用量可能缺失，先修复存储并核对上游，不重新提交推理请求补账 |

人工补录须有对应请求与结果证据，保留原 `request_id` 和未知项；无法确认就保留占位。补录时间可能与上游账单日不同。完整结算与恢复边界见[设计说明](design.md#账本写入与恢复)，只读账单对账见[实验规程](falsification.md#离线账单对账)。

## 凭据、历史与当前限制

只把必要公开观察和环境变量名交给实验记录，原始收发正文在内存中计算摘要后丢弃。报告导入不保证已脱敏，过滤只识别已知值及覆盖的格式，不能保证发现未知、拆分、任意编码或已轮换凭据。不要把日志、完整请求头或输出原文交给报告层寄望于自动清理。

Android 已把手动实验迁到 Token 加和四态，原报告与复核分表保存，旧评分只读且不参与新判定或排名。但 `key_ciphertext` 仍持久化 Keystore 封装，违反本轮只写环境变量名的约定；宿主 mock 测试不能替代 APK、TLS、Keystore 或真机验收。见[安卓说明](../android/README.md)。

统一归档、脱敏和旧兼容入口仍有范围外缺口，运行时版本与包元数据均为 1.0.0。版本一致不代表本副本回归或各平台验收通过，详见[验收状态](packaging.md#未发布状态)。没有生产实验发送器、桌面实验数据库或多租户支持，不增加模型验真能力。

测试命令与本轮实测边界见[打包与验收](packaging.md#测试与验收范围)，许可证见 [MIT License](../LICENSE)。
