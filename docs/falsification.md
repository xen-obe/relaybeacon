# 证伪实验

本文对应 1.0.0 的实验接口。Relay Beacon 面向个人自用、低并发、单机运行，使用 Python 3.11+ 标准库。它做实验证伪，从不验真：先写范围有限、能被实验推翻的 `claim`，再按事先确定的条件采样。发现反证也只推翻这条声明；没发现反证不能证明声明成立、模型身份、上游来源或计费正确。接口自报的 `model`、指纹和回答风格都不是身份凭据。验证受阻不等于造假。

按要检验的声明选择规程；各节包含采样约定、判定边界与离线示例：

- [记录、原判与凭据](#记录原判与凭据)
- [最小 Responses](#最小-responses)
- [Token 与用量](#token-与用量)
- [模型目录与调用一致性](#模型目录与调用一致性)
- [参数与 SSE](#参数与-sse)
- [跨请求一致性与随机挑战](#跨请求一致性与随机挑战)
- [离线账单对账](#离线账单对账)
- [报告呈现与风险投影](#报告呈现与风险投影)
- [当前限制与复现范围](#当前限制与复现范围)

## 判定状态

| 状态 | 含义 |
| --- | --- |
| `FALSIFIED` | 在所记条件下，取得符合这条规程的反证。 |
| `NOT_FALSIFIED` | 本次样本满足判定条件，但未发现指定反证。 |
| `INCONCLUSIVE` | 尝试过但采集不全、存在歧义或缺少可比证据。 |
| `NOT_RUN` | 本条目标试验未执行，具体执行范围由各实验定义。 |

只有这四种实验判定，不设验真状态、身份分数或“已确认造假”出口。`reason`、`outcome`、`check` 是诊断信息，不是第五种判定。HTTP 状态、监控健康、账本结果、风险和转发授权也不能代替实验判定。最小 Responses 实验中的明确客户端拒绝可推翻“这个配置能完成本次调用”，不能因此判定服务商造假。

`NOT_RUN` 的执行范围须按规程解释。当前目录实验从 GET 是否尝试过判断整体执行状态；参数实验只要提供过对照或试验，就已经尝试，不能记为未执行。离线对账没有 HTTP 请求，账单缺失时仍可能已经读取本地快照，当前跨层语义冲突见末节。不能只看状态猜测执行历史。

## 实验入口与版本

| 模块与入口 | 检验的有限声明 | 当前 `rule_version` |
| --- | --- | --- |
| `experiments_protocol.run_experiment` | 固定配置下的最小非流式 Responses 请求符合本规程 | `responses-minimal/8` |
| `experiments_token` 的六个入口 | 明示窗口、用量算术、比例、流中位置或同口径汇总差 | `3` |
| `experiments_catalog.run_catalog_experiment` | 当前目录列出的指定 ID 能完成本次调用 | `catalog-v11` |
| `experiments_params_sse.evaluate_parameter` / `evaluate_sse` | 预设参数对照或本次完整 SSE 满足约定 | `params-sse/9` |
| `experiments_consistency.run_consistency` / `run_random_challenge` | 同组特征稳定，或本轮完整文本符合题面 | `7` |
| `relay_manager.reconcile.reconcile` | 同站点、UTC 日期区间和粒度的完整可比用量相等 | `10` |

前五行位于 `relay_beacon` 包，可注入内存样本或适配器。两个 CLI 已提供 `experiments list/review/summary`，面板可读取启动参数指定的报告；这些入口只读，不运行采集。`relay_manager.report` 提供文本、HTML 和汇总呈现。桌面没有通用实验调度器、生产实验发送器或统一实验数据库实现；`ExperimentStore` 只是存储接口，监控库和用量库不自动保存实验记录。

应用版本与规则版本分开。升级应用不能改写历史规则和原判；不能把旧评分或普通探活成功自动换成 `NOT_FALSIFIED`。Android 手动入口已接 Token 加和四态，原报告、独立复核与旧评分历史分开保存；它仍持久化凭据密文，不符合本轮只记录环境变量名的要求。

## 记录、原判与凭据

实验记录严格保留以下 11 个顶层字段，拼写不变。各模块有自己的规程、摘要覆盖范围和观测结构。

| 字段 | 含义 |
| --- | --- |
| `claim` | 一条范围有限、可以被实验推翻的声明 |
| `experiment_id` | 实验标识，由模块约定；不可一律当作单次运行编号或规则注册键 |
| `protocol` | 实验规程或接口约定，不是模型身份 |
| `conditions` | 采样前确定的参数、范围、预设和配置引用 |
| `request_hash` | 本规程规定的请求或输入摘要；未取得时为 `null` |
| `response_hash` | 本规程规定的响应或账单摘要；未取得时为 `null` |
| `observed_result` | 白名单内的可复核观察，不放原始报文、凭据或嵌套判定 |
| `verdict` | 本次实验的四态判定 |
| `limitations` | 未排除的解释、取证缺口与不适用范围 |
| `timestamp` | 本次记录生成时间；新模块用带时区时间，通常为 UTC |
| `rule_version` | 作出原判所用的规程版本 |

决定性判定 `FALSIFIED`、`NOT_FALSIFIED` 必须有对应规程要求的摘要和实际可复核观察。仅有执行标志、变量名、空对象或占位符不够；不能因某个入口接受记录就视为满足归档契约，也不能补造缺失摘要、时间或观察。

报告另保留 `verdict_at_time`。首次出报告取当时的 `verdict`；复核结论单独返回、保存，不覆盖原报告的历史判定、时间或规则版本。`ExperimentRecord.to_record_dict()` 导出 11 字段，`to_dict()` / `to_json()` 导出带原判的报告；`ExperimentRecord.from_json()` 读取的是一条原报告。它要求原报告两种判定一致；通用呈现层可以展示独立复评后的当前判定，但不代表该对象能重新导入原报告骨架。

`review(record, rules)` 按 `(experiment_id, rule_version)` 查规则。Token 模块提供 `RULES`；其他模块不能未经适配就套入这个注册表。缺规则抛出 `KeyError`，不自动回退。同版复算与原判不符、留存证据被脱敏删减或规则运行异常时，复核为 `INCONCLUSIVE`。复核只检查留存关系，不能从摘要恢复原文或补做采集，也不能认证报告来源。

Key 值只放进进程环境；配置与报告只引用可信配置中的环境变量名。不要把真实 Key 写入文件、请求样本、提示词、异常、日志或命令参数。鉴权头只在获准发送的内存路径中使用。不同模块的传输和凭据职责如下，适配器不能直接互换：

| 模块 | 注入入口 | 凭据与采集职责 |
| --- | --- | --- |
| 最小 Responses | `transport(method, url, headers, body, api_key_env)` | 模块不读取 Key，传入的头部不含鉴权；发送方按可信环境变量名读取凭据，返回最终 HTTP 状态和完整、已解码正文 |
| 目录与调用 | `transport(method, url, headers, body)` | 模块读取环境变量，构造含 Bearer 鉴权的头部交给适配器；适配器不得保存或回显头部，并须在每次发送前复核授权 |
| 一致性与随机挑战 | `send(protocol, body_bytes)` | 固定站点、凭据和客户端配置由调用方绑定；返回完整正文，明确未发出返回 `None` |
| Token、参数/SSE、离线对账 | 无发送入口 | 分析调用方提供的样本或本地文件；参数/SSE 可读取指定环境变量的当前值检查误填，不保存变量名或值 |

适配器负责对照范围、授权、TLS、限额、超时、读取上限及解码；这些实验入口本身没有接入共享出站策略。主动实验不自动重试、换站或跟随重定向。脱敏和已知秘密检查只是补充，不能保证识别任意编码、分片或已轮换的凭据。

## 最小 Responses

`run_experiment(experiment_id=..., endpoint=..., model=..., api_key_env=..., client_profile=..., transport=...)` 只生成一次含 `model` 和字符串 `input` 的非流式请求。`endpoint` 为 HTTPS 根地址或 `/v1`，`client_profile` 是调用方给发送实现和配置分配的本地标识，配置改变时换标识。它不读取 Key；`transport(method, url, headers, body, api_key_env)` 接收凭据变量名，返回 `(最终 HTTP 状态, 完整且已解除内容编码的 bytes)`，非 2xx 也正常返回。无传输为 `NOT_RUN`；传输异常为 `INCONCLUSIVE`，不保存异常原文。不得把部分字节或仍有内容编码的正文当作完整响应返回。

成功要求 HTTP 200、无 BOM 的 UTF-8 JSON 对象、`object='response'`、合法的 `id` / `model`、数组 `output`、完成状态和可识别的非空文本或拒答；消息自身也须有非空 `id` 和助手角色。缺失或类型错误等独立结构反证、完成与错误并存等状态反证可推翻声明。空输出、只有未知输出类型、未完成、混合响应或解析触限不够判定。解析上限为 1 MiB、128 层嵌套和单个 JSON 数字原文 4300 字符（不计负号）；超限不作为反证。200 的坏 JSON 在读取完整且未触限的前提下是结构反证。其他 2xx 状态推翻本规程明确的 HTTP 200 要求。

明确且无冲突的路由不存在、方法不支持、客户端不允许，或标准 `model` / `input` 参数不被识别，可推翻本次配置可调用的声明。单有 401、429、5xx、模型不可用、未知错误或正文自报状态与 HTTP 冲突不足以判定；错误文案不参与身份推断。这里的“客户端不允许”仅针对该请求配置，不能外推其他客户端。

示例只运行内存适配器，不读取凭据、不联网：

```pycon
>>> import json
>>> from relay_beacon.experiments_protocol import run_experiment, review_record
>>> protocol_body = json.dumps({'id': 'demo', 'object': 'response', 'model': 'alias', 'status': 'completed', 'output': [{'id': 'message-demo', 'type': 'message', 'role': 'assistant', 'status': 'completed', 'content': [{'type': 'output_text', 'text': 'OK'}]}]}).encode()
>>> def protocol_transport(method, url, headers, body, api_key_env):
...     assert method == 'POST' and url == 'https://relay.invalid/v1/responses'
...     assert set(json.loads(body)) == {'model', 'input'}
...     assert api_key_env == 'DEMO_API_KEY' and 'Authorization' not in headers
...     return 200, protocol_body
>>> protocol_record = run_experiment(experiment_id='protocol.demo', endpoint='https://relay.invalid', model='alias', api_key_env='DEMO_API_KEY', client_profile='memory-demo', transport=protocol_transport)
>>> protocol_record['verdict'], protocol_record['rule_version'], review_record(protocol_record)
('NOT_FALSIFIED', 'responses-minimal/8', 'NOT_FALSIFIED')
>>> from relay_beacon.experiment import ExperimentRecord
>>> trusted_names = {'DEMO_API_KEY'}
>>> protocol_report = ExperimentRecord(**protocol_record, trusted_envs=trusted_names)
>>> protocol_restored = ExperimentRecord.from_json(protocol_report.to_json(), trusted_envs=trusted_names)
>>> review_record(protocol_restored.to_dict()), protocol_restored.verdict_at_time.value
('NOT_FALSIFIED', 'NOT_FALSIFIED')
>>> run_experiment(experiment_id='protocol.not-run', endpoint='https://relay.invalid', model='alias', api_key_env='DEMO_API_KEY', client_profile='memory-demo')['verdict']
'NOT_RUN'

```

`review_record(record)` 检查本版声明、条件、规程、时间及摘要自洽性；`review_observation()` 只检查观测，不负责绑定声明和请求条件。请求摘要仅覆盖正文，响应摘要仅覆盖适配器返回的解码后正文，不含 URL、头部或配置标识；请求摘要不能证明送达，响应摘要格式也不能证明来源。旧版缺失新观察时不能补证，完整记录复核入口只接受本版。

示例的 `trusted_names` 是独立本地配置常量。含 `conditions.api_key_env` 的记录无论构造还是导入骨架，都须显式传入可信名单；不能从待导入报告中提取名单再当作授权依据。

## Token 与用量

Relay Beacon 做实验证伪，从不验真。比如，回包写着输入 7、输出 5、总量 11，
足以推翻“本次输入量与输出量之和等于回传总量”。但不能据此断定哪一项错了，
也不能判断服务商、上游来源或模型身份。换成总量 12，也只说明这一次没找到算术反例。

### 先跑一个例子

在仓库根目录用 Python 3.11 或更高版本运行。下面的例子用内存中的模拟正文，
不用安装依赖，不发请求，也不读密钥。

```pycon
>>> from relay_beacon.experiment import ExperimentRecord, Verdict, review
>>> from relay_beacon.experiments_token import RULES, Exchange, token_consistency
>>> body = b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}'
>>> record = token_consistency(Exchange(request=None, response=body))
>>> assert record.verdict is Verdict.FALSIFIED
>>> restored = ExperimentRecord.from_json(record.to_json())
>>> result = review(restored, RULES)
>>> assert result.verdict is result.verdict_at_time is Verdict.FALSIFIED

```

**缺项不能补算。** 如果删掉 `total_tokens`，拿 7 + 5 补出总量再比较，结论就没有意义了。
四种判定在这个实验中的区别如下：

| 判定 | 含义 | 例子 |
| --- | --- | --- |
| `FALSIFIED` | 已证伪 | 7 + 5 不等于 11 |
| `NOT_FALSIFIED` | 本次未发现反证 | 7 + 5 等于 12 |
| `INCONCLUSIVE` | 证据不足 | 缺总量、回包不全或请求发出后没收到回包 |
| `NOT_RUN` | 未执行 | 没做这次实验，传入 `token_consistency(None)` |

### 如何传入样本

`Exchange(request, response, status=200, complete=True)` 收原始正文字节，不收请求头。
只有确认 HTTP 状态是 200 且采集完整时才用默认值。不知道状态就传 `status=None`，
断线、截断或只留了部分正文就传 `complete=False`。即使截下来的部分恰好能解析，也不据此下结论。

- 已执行但没有回包用 `Exchange(request, None)`。`None` 表示没有这份正文，摘要为 `null`；
  `b''` 表示拿到了零字节正文，有自己的摘要。两者都不是用量为零。
- 不需要请求参数的实验允许 `request=None`。推理比例和流中用量位置需要原请求，
  不能从回包倒推请求参数。不要把解析后重新序列化的对象冒充原始正文。
- 计数只认非负 JSON 整数，单项上限为 `2**63 - 1`，不把布尔值、字符串或小数转成整数。
  重复键、非有限数、失败或未完成的响应都不能作为反证。单独截取一条流事件不是完整 JSON 回包。

### 六个实验各查什么

先定声明和条件，再取样。不要看完结果才选窗口值、比例区间或账单容差。
下表中的函数都在 `relay_beacon.experiments_token`，第一个参数都是样本。

| 函数及实验编号 | 可推翻的声明 | 不检查什么 |
| --- | --- | --- |
| `context_window` · `token.context_window` | 顶层 `context_window` 等于事先声明的正整数 `declared_tokens` | 不用输入量或输出上限代替窗口，不测实际可用长度 |
| `token_consistency` · `token.consistency` | `usage` 中输入加输出等于 `total_tokens` | 不独立分词，不把缓存或推理明细再加一次 |
| `reasoning_ratio` · `token.reasoning_ratio` | 指定 `effort` 下，推理量占输出量的比例在声明区间内 | 档位本身没有固定比例，也不代表推理质量 |
| `cache_hit_rate` · `token.cache_hit_rate` | 本次缓存输入量占输入量的比例在声明区间内 | 不是多次请求的命中频次，也不推断折扣 |
| `stream_usage_position` · `token.stream_usage_position` | 完整流仅有一份可识别的 `usage`，且在最后一个 JSON 数据事件里 | 不核算流中的用量 |
| `billing_delta` · `token.billing_delta` | 同口径账单与本地总量的绝对差不超过 `tolerance_tokens` | 不查金额、单价或账本外的请求 |

#### 计数和比例

Responses 取 `input_tokens`、`output_tokens`，Chat 取 `prompt_tokens`、`completion_tokens`。
缓存量取输入字段对应的 `*_tokens_details.cached_tokens`，推理量取输出字段对应的
`*_tokens_details.reasoning_tokens`。两套字段混用，或字段与已知协议标识冲突时，不猜选哪一套。

```pycon
>>> from relay_beacon.experiments_token import Exchange, cache_hit_rate, context_window, reasoning_ratio
>>> sample = Exchange(
...     b'{"reasoning":{"effort":"high"}}',
...     b'{"context_window":8192,"usage":{"input_tokens":8,"output_tokens":10,'
...     b'"input_tokens_details":{"cached_tokens":2},"output_tokens_details":{"reasoning_tokens":1}}}',
... )
>>> assert context_window(sample, declared_tokens=8192).verdict == 'NOT_FALSIFIED'
>>> assert cache_hit_rate(sample, min_ratio=0.25).verdict == 'NOT_FALSIFIED'
>>> assert reasoning_ratio(sample, effort='high', min_ratio=0.2).verdict == 'FALSIFIED'

```

推理实验核对请求中的 `reasoning.effort` 或 `reasoning_effort`。两者同时出现、
与条件不符，或回包中的档位回显与条件不符时，均为 `INCONCLUSIVE`。
比例用闭区间，只给一端时另一端取 0 或 1。比较用整数比值和阈值的十进制表示，
不用展示用的 `ratio` 做舍入比较。分母为零、分子大于分母、缺明细、区间无效或覆盖整个
`[0, 1]` 时，不作区间判定。报告里有比例不等于有足够证据。

#### 流中的用量位置

只在事先约定末帧提供用量时做这个实验。传入完整 SSE 正文，不是网络分块列表。
两种协议都要请求 `stream: true`。Chat 还要请求 `stream_options.include_usage: true`，
并收到 `[DONE]`。Responses 要收到 `response.completed`，不能用 `[DONE]` 代替。

```pycon
>>> from relay_beacon.experiments_token import Exchange, stream_usage_position
>>> request = b'{"stream":true,"stream_options":{"include_usage":true}}'
>>> events = b'data: {"choices":[{}],"usage":null}\n\ndata: [DONE]\n\n'
>>> assert stream_usage_position(Exchange(request, events)).verdict == 'FALSIFIED'
>>> assert stream_usage_position(Exchange(request, events, complete=False)).verdict == 'INCONCLUSIVE'

```

JSON 数据事件从 1 计数，不算注释、心跳和 `[DONE]`。顶层 `usage` 和 Responses 的
`response.usage` 分开计数，`null` 不计；非空用量对象至少要有一个本协议的合法输入、输出或总量计数。
完整流中没有用量、重复出现或位置提前，才是这条声明的反例。用量格式不明、缺终止标记、
事件失败、显式响应标识冲突或已给出的 Responses 序号不递增，都属于证据不足。
标识和序号可以缺省；序号不要求连续。这些检查不能代替采集方确认完整性。

#### 账单差值

```pycon
>>> from relay_beacon.experiments_token import Exchange, billing_delta
>>> local = {'requests': 2, 'reported': 2, 'total_tokens': 100}
>>> sample = Exchange(None, b'{"total_tokens":97}')
>>> record = billing_delta(sample, local=local, same_scope=True, tolerance_tokens=2)
>>> assert record.observed_result['delta_tokens'] == -3
>>> assert record.verdict == 'FALSIFIED'

```

账单取顶层 `total_tokens`，差值为账单减本地。只有核对过时间范围、账户、模型、请求集合和
计数口径后，才能传 `same_scope=True`。`requests` 必须大于零且等于有总量记录的 `reported`，
不能拿成功数替代。汇总值和容差允许 0 到 `2**128 - 1`，容差默认 0，等于最大值时只记差值。

### 保存和复核

记录字段为 `claim`、`experiment_id`、`protocol`、`conditions`、`request_hash`、
`response_hash`、`observed_result`、`verdict`、`limitations`、`timestamp`、`rule_version`。
导出的报告另有 `verdict_at_time`，保留实验当时的判定。`observed_result.reason` 是诊断码，
不是另一种判定。例如 `missing_usage` 表示缺少用量，`incomplete_capture` 表示采集不全。

`review(record, RULES)` 默认按原规则复核。当前规则为 `3`，保留 `1`、`2` 的复核入口。
显式传 `rule_version` 可以对照其他版本，结果单独返回，不改写历史。旧规程没有记录新版所需的
采集检查，不能据此补出新证据。规则不存在时抛出 `KeyError`，不自动改用别的版本。

六条规则的各注册版本均检查 `RuleEvidence.claim` 与该实验原声明逐字相同，参数仍从结构化条件读取。换声明、缺声明或字符串子类都不能沿用已有反证；历史 `NOT_RUN` 仍保留未执行事实。下面只在内存构造一份改过声明的副本，原报告不变：

```pycon
>>> from dataclasses import replace
>>> bound_record = token_consistency(Exchange(b'{}', b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}'))
>>> original_report = bound_record.to_json()
>>> try:
...     replace(bound_record, claim='本次请求符合另一条声明。')
... except ValueError:
...     print('换绑被拒绝')
换绑被拒绝
>>> bound_record.to_json() == original_report
True

```

报告只保留选定的观测和正文的 SHA-256 摘要，不保存请求头、原始正文或流中的响应标识。
复核能重算留存数据之间的关系，不能从摘要还原正文、重做采集或证明数据来源。
真实调用所需的密钥只放在环境变量中，配置只写环境变量名，不把密钥写进样本、报告或日志。

## 模型目录与调用一致性

`relay_beacon.experiments_catalog` 每次只检验一条声明：

> 在本次条件下，当前目录声明的指定模型 ID 可通过所选接口完成本次调用。

例如，目录列出 `sample`，调用却返回 `404 model_not_found`。这是不是反证，取决于上游是否也用这个错误表示无权访问。默认规程无法区分两者，记为证据不足。反过来，即使收到完整回答，也只说明这次没有发现反证。回答内容、响应自报的模型名和指纹都不能证明模型身份。

### 如何读结果

先看 `verdict`，再看 `observed_result.outcome`。目录读取失败时，具体原因在 `observed_result.catalog.outcome`。

| 判定 | 本实验中对应的情况 |
| --- | --- |
| `FALSIFIED`（已证伪） | 当前目录列出目标，且在独立错误规程下收到明确针对该模型请求的拒绝。只推翻本次可调用声明。 |
| `NOT_FALSIFIED`（本次未发现反证） | 当前目录列出目标，调用返回符合所选接口要求的完整响应。 |
| `INCONCLUSIVE`（证据不足） | 已尝试读取目录，但没有足够证据判断本次声明。例如目录不可用、未列出目标、凭据中途变化、权限或限流问题、拒绝含义不明、传输失败或响应不完整。 |
| `NOT_RUN`（未执行） | 未提供传输适配器、凭据缺失或格式不合规。没有尝试 GET，收发摘要均为 `null`。 |

从 `catalog-v8` 起，执行状态指整个实验，而非最后一步。比如目录正常返回 `{"data":[]}`，又没有可比的旧目录，实验已经开始，但没有可检验的目录声明。这时保留 GET 摘要，记 `INCONCLUSIVE / not_in_catalog`，`observed_result.call` 为 `null`。

错误规程应在实验前选定，不能看到结果后再换规程解释同一份响应。

- 默认 `CATALOG_PROTOCOL`：HTTP 400 或 404 携带 `model_not_found` 仍有歧义。错误文案不参与判定。
- `DISTINCT_ERRORS_PROTOCOL`：这是本地约定。只有上游明确承诺分别报告模型拒绝、权限和限流时才能选用。反证必须是 HTTP 404，正文顶层只有 `error`，其中 `code` 为 `model_not_found`。可选的 `type` 必须同为 `model_not_found`，`param` 必须为 `model`，`message` 必须是字符串。多余字段、仅有 `type` 或信号冲突都不能证伪。

当前 `catalog-v11` 先排除结构化权限、限流和服务故障，再检查独立模型拒绝或完成条件；HTTP 200 的错误外壳不能作为调用完成证据。默认规程的歧义不会因版本升级自动消失。

### 离线示例

在仓库根目录用 Python 3.11 或更高版本运行。示例只在内存中模拟两次请求，用随机值临时覆盖测试环境变量，不联网，也不读写配置文件。

```pycon
>>> import os
>>> from unittest.mock import patch
>>> from uuid import uuid4
>>> from relay_beacon.experiments_catalog import (
...     CATALOG_PROTOCOL, DISTINCT_ERRORS_PROTOCOL, catalog_report, run_catalog_experiment,
... )
>>> def simulate(protocol):
...     replies = iter([
...         (200, b'{"data":[{"id":"sample"}]}'),
...         (404, b'{"error":{"code":"model_not_found"}}'),
...     ])
...
...     def transport(method, url, headers, body):
...         return next(replies)
...
...     with patch.dict(os.environ, {'CATALOG_DEMO_TOKEN': uuid4().hex}):
...         record = run_catalog_experiment(
...             'https://relay.invalid/v1', 'sample', api_key_env='CATALOG_DEMO_TOKEN',
...             transport=transport, protocol=protocol,
...         )
...     return catalog_report(record, trusted_envs={'CATALOG_DEMO_TOKEN'})
>>> for protocol in (CATALOG_PROTOCOL, DISTINCT_ERRORS_PROTOCOL):
...     report = simulate(protocol)
...     print(report['verdict_at_time'], report['observed_result']['outcome'])
INCONCLUSIVE ambiguous_model_not_found
FALSIFIED advertised_model_rejected

```

两次独立模拟返回相同的 HTTP 数据，预期输出依次为：

```text
INCONCLUSIVE ambiguous_model_not_found
FALSIFIED advertised_model_rejected
```

### 一次实验发什么请求

`run_catalog_experiment()` 只通过注入的适配器发送，不自建网络连接。`endpoint` 是包含接口前缀的 HTTPS 地址，不带用户信息、查询串或片段。`model_id` 必须是具体 ID，不能含 `*`。`api_key_env` 只填可信配置中的环境变量名；模块从进程环境读取其值，在内存中构造鉴权头。调用方提供 `transport(method, url, headers, body)`，返回 `(整数 HTTP 状态码, bytes 正文)`，包括非 2xx 响应。GET 的 `body` 为 `None`，POST 的 `body` 为 JSON 字节。参数或历史快照不合法时，在调用适配器前抛出 `ValueError`。

适配器须在每次发送前检查目标和授权，校验 TLS，限制请求时间、频率和读取量，不重试、不跟随重定向。每份响应正文上限为 2 MiB；超限时不能把截断的前缀当成完整正文返回。不要记录鉴权头、凭据值或原始收发内容。POST 可能产生费用。

#### 先读一次目录

`GET /models` 只接受 HTTP 200、UTF-8 JSON 对象和单页 `data` 数组。`object` 可省略；给出时，外层须为 `list`，条目须为 `model`。条目只接受 `id`、`object`、`created` 和 `owned_by`，不能把未知的限制字段当作没有限制。

ID 区分大小写。重复项可以合并，省略字段不算冲突。若同一 ID 明示的创建时间或所有者相互矛盾，整页不可用，原因记为 `conflicting_catalog_entry`。空数组是有效目录。坏目录或未读完的目录不计算差异，不发 POST。

#### 最多调用一次

仅当目标在当前目录或可比的旧快照中时，才用读取目录时的凭据对这个 ID 发一次非流式 POST。提示为 `Reply with OK.`，不要求回答恰好为 `OK`。两种接口都要求 HTTP 200，已完成的拒答也算调用完成。

若准备调用时发现环境变量已更改或被删除，实验停止，记 `INCONCLUSIVE / credential_changed`。保留已取得的目录、差异和 GET 摘要，不用旧凭据继续调用，也不换新凭据重试。这里的检查不能代替适配器发送时的授权和凭据复核。

- `interface='chat'`（默认）：`/chat/completions`，`max_completion_tokens=16`。只接受一个 `finish_reason=stop` 的选择，助手消息须有文本或拒答。
- `interface='responses'`：`/responses`，`max_output_tokens=16`。顶层须为 `completed`。允许推理和过程说明，最后一项须为带文本或拒答的助手消息，不能只是 `commentary`。显式 `final_answer` 后不能再有输出项。

错误、分页、截断、待执行工具调用或相互矛盾的结束标记都不能作为完成证据。例如，`finish_reason=stop` 与 `stop_reason=max_tokens` 同时出现时，不能只看前一个字段。当前规则只接受缺省、`null`、`stop` 或 `end_turn` 形式的 `stop_reason`。

调用的外层对象、选择、消息、推理项和正文片段各有支持的字段。出现不认识的字段，例如额外的 `last_error` 或 `finish_details`，即使有完整文本也记为证据不足。常见的 `usage`、`model` 等元数据可随响应返回，不用于判定，也不检查它们的内容。这里检查的是有限的完成条件，不是完整的接口规范。

从 `catalog-v10` 起，Responses 顶层 `text` 若出现，只接受本规程支持的 `format` 和 `verbosity` 配置。正文放在 `output` 中，不能在 `text` 或 `text.format` 中夹带正文或未完成标记。当格式为 `json_schema` 时，只检查配置形状，不按 schema 校验回答。

### 比较两次目录

第一次调用时指定非秘密的权限范围标识，例如 `access_scope='project-a'`。取出 `snapshot = record['observed_result']['catalog']`。未发 GET 时它是 `None`；仅在 `snapshot is not None and snapshot['outcome'] == 'catalog_read'` 时保留该快照。下次传入 `previous_catalog=snapshot` 和相同的 `access_scope`。只使用可信本地记录中的快照；结构与摘要匹配不能证明来源。

两次的规则版本、规程、端点、接口和凭据变量名也须一致。比如，Chat 的旧快照不能触发 Responses 对已移除 ID 的调用。权限变化时更换范围标识；在两次实验之间轮换同权限的凭据不需要更换。模块不能从变量名判断实际权限。

- 没有传入基线时，`conditions.baseline` 为 `null`。基线的 `status` 为 `comparable` 且本次目录可用时，`observed_result.diff` 给出 `added`、`removed` 两组摘要。两个空数组表示集合没变，`diff=null` 表示没有比较。
- 只有旧快照列出目标时，调用完成记 `removed_still_callable`，独立规程下的明确拒绝记 `removed_model_rejected`。两者都是 `INCONCLUSIVE`：当前目录没有对该 ID 作出声明。
- 范围未指定或不一致时，基线记 `unscoped` 或 `scope_mismatch`，不能据此调用已移除的目标。旧参数 `previous_ids` 只能提供无范围的基线，不能与 `previous_catalog` 同用。

`parse_catalog(raw)` 和 `catalog_diff(previous_ids, current_ids)` 是内存工具，返回原始 ID，不要直接写进报告。后者只计算集合差异，不判断来源和权限是否可比。

### 记录和复核

实验记录只有以下 11 个顶层字段：

| 字段 | 含义 |
| --- | --- |
| `claim`、`experiment_id`、`protocol` | 有限声明、本次实验的唯一标识、预先选定的规程。 |
| `conditions` | 端点和目标 ID 的摘要、接口、凭据环境变量名、权限范围标识摘要、比较范围摘要及基线信息。 |
| `request_hash`、`response_hash` | 按请求顺序分别汇总的 SHA-256 摘要。请求包含方法、URL 和正文摘要，不含鉴权头；响应包含 HTTP 状态和原始正文摘要。 |
| `observed_result`、`verdict` | 目录、差异、调用、总体原因和四种判定之一。 |
| `limitations`、`timestamp`、`rule_version` | 适用限制、生成记录的 UTC 时间、判定规则版本。 |

没有尝试请求或没有收到可计入摘要的响应时，对应字段为 `null`。已尝试的 POST 即使超时也计入请求摘要；若 POST 无响应或正文超限，响应摘要只覆盖 GET。判断哪个步骤出了问题要看 `catalog` 和 `call`，不能只看摘要是否存在。

如需在内存中复算摘要，按顺序分别构造两个数组。请求项为 `method`、`url`、`body_sha256`，GET 的 `body_sha256` 为 `null`；响应项为 `status`、`body_sha256`。正文摘要是原始字节的 SHA-256 小写十六进制串。将各数组用 `json.dumps(items, sort_keys=True, separators=(',', ':')).encode('ascii')` 序列化，再分别取 SHA-256。不要为了复算把这些数组另存到文件。

`catalog_report(record)` 校验本地记录并返回副本，另保留 `verdict_at_time`。v8 起原报告中的 `verdict` 必须与它相同，复核结论及复核规则版本应另存。导入 JSON 原报告时用 `load_catalog_report(raw, trusted_envs={'RELAY_API_KEY'})`；名单应来自报告之外的可信配置，不能照抄报告中的值。`catalog_report()` 省略名单时只检查名称格式和记录内部一致性，无法确认名称来源。

v8 起，`conditions.access_scope_id` 是 `["access", access_scope]` 的摘要，未给范围时为 `null`。用同一种 JSON 序列化和摘要算法对 `[rule_version, protocol, endpoint_id, interface, api_key_env, access_scope_id]` 取摘要，可复算 `conditions.scope_hash`。报告会核对这个值和目录快照的范围，避免把不同条件下的证据混在一起。v9 起，`observed_result.call.model_id` 记录本次请求的目标摘要，必须与 `conditions.model_id` 一致；它不是响应自报的模型名。

v2 至 v10 的脱敏记录仍可通过 `catalog_report()` 按旧规则导出，不改历史判定。v2 至 v7 可能把只查了目录的实验记为 `NOT_RUN`，也允许另将 `verdict` 降为 `INCONCLUSIVE`。`load_catalog_report()` 不将这两类旧报告作为统一格式的原报告导入。请保留原件，不要删掉已发生的 GET 摘要或改写版本；升级后要重新采集比较基线。

摘要用于对照，不是来源证明，也不能保证低熵 ID 无法被猜出。报告不保存原始响应，不能单凭它重放实验。上游可能静默截断目录，也可能在 GET 和 POST 之间改变目录、路由或权限。结论不能外推到别的请求或时间。

## 参数与 SSE

这两个入口只分析样本，不采集网络。调用者应在采样前选定声明和条件；`ParameterSample` 的正文必须是原始字节，`response_complete=True` 只用于采集方确认 HTTP 正文已完整读取并解码的情况。未采到正文用 `None`，确认零字节用 `b''`；完整性不明用 `None`，已知截断用 `False`。

### 参数对照

`ParameterPreset(parameter, check, control_value, trial_value, profile='chat_completions')` 支持点号分隔的嵌套对象键。两次请求除这一参数外必须相同，嵌套父对象保留，且是非流式。`profile` 取 `chat_completions` 或 `responses`。预设值只能是至多 64 字符的 JSON 数字、`true`、`false` 或 `null` 原文；Python 的 `None` 表示省略，字符串 `'null'` 表示发送 JSON 空值。

| `check` | 对照 → 试验 | 可推翻声明的结果 |
| --- | --- | --- |
| `accepts_valid` | 省略 → 预设合法值 | 对照被接受，试验收到针对该参数的明确不支持错误 |
| `rejects_invalid` | 合法值 → 预设非法值 | 对照被接受，试验也被接受 |
| `requires_parameter` | 合法值 → 省略 | 对照被接受，省略参数的试验也被接受 |

只认符合预设协议的非流式响应，400/422 的参数错误须有一致的结构化代码和参数路径。普通拒绝、权限、限流、混合错误及不完整正文不能充当参数反证；参数错误中夹有另一份 `output_text` 或 `text` 也不能只取错误码证伪。被接受不能证明参数在内部生效。对照和试验都为 `None` 才是 `NOT_RUN`，只提供对照为 `INCONCLUSIVE`；已发出但没结果仍传 `ParameterSample`。

```pycon
>>> from relay_beacon.experiments_params_sse import ParameterPreset, ParameterSample, evaluate_parameter, as_report_record
>>> parameter_ok = b'{"object":"chat.completion","choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}]}'
>>> preset = ParameterPreset('temperature', 'accepts_valid', None, '0')
>>> parameter_record = evaluate_parameter(experiment_id='parameter.demo', timestamp='2026-12-30T00:00:00+00:00', preset=preset, control=ParameterSample(b'{"model":"alias"}', 200, parameter_ok, True), trial=ParameterSample(b'{"model":"alias","temperature":0}', 400, b'{"error":{"code":"unsupported_parameter","param":"temperature"}}', True))
>>> parameter_record['verdict'], parameter_record['observed_result']['reason']
('FALSIFIED', 'parameter_explicitly_unsupported')
>>> as_report_record(parameter_record)['verdict_at_time']
'FALSIFIED'
>>> evaluate_parameter(experiment_id='parameter.control-only', timestamp='2026-12-30T00:00:00+00:00', preset=preset, control=ParameterSample(b'{"model":"alias"}', 200, parameter_ok, True))['verdict']
'INCONCLUSIVE'

```

两组正文摘要分别按对照、试验顺序拼接「十进制字节数:正文」，缺项写作 `-:`，再取 SHA-256；两项都缺失为 `null`。`api_key_envs` 可传涉及的全部可信凭据变量名，供检测误填，名单和值都不保存。

### SSE 采集与结束

`evaluate_sse(..., profile=..., request_body=..., sample=SSESample(status, content_type, body, end, elapsed_ms), close_deadline_ms=...)` 检查本次请求、媒体类型、分帧、终态、用量位置及事先约定的时限。请求 JSON 和采集正文各上限 1 MiB，不等于其他实验的 2 MiB 限制；正文应已解除传输和内容编码。

| `end` | 采集事实 |
| --- | --- |
| `complete` | 确认 HTTP 正文正常结束；不要求持久 TCP 连接关闭 |
| `network_interrupted` / `client_cancelled` | 网络中断 / 本地取消 |
| `still_open` | 采集截止时 HTTP 正文仍打开 |
| `unknown` | 无法确认解码、完整性或结束方式，包括含义不明的 EOF |

业务终态不能代替 HTTP 正文结束。Chat 使用 `[DONE]`；Responses 使用带 `response` 对象的 `response.completed`、`response.failed` 或 `response.incomplete`，后两者也是终态，不等同于独立错误事件。Chat 请求了 `stream_options.include_usage=true` 时要求独立末尾用量块；明确设为 `false` 时不得有非 `null` 用量。明确终态后的数据、完整流缺终态、确定的用量位置违约或关闭超时可成为本条声明的反证；中断、取消、无法解释的错误或歧义按证据不足处理。

只有 HTTP 200、请求可分类，且 `end` 为 `complete` 或 `still_open` 时，才能独立检查已采集的媒体类型或确认超出关闭时限；中断、取消或 `unknown` 先按证据不足处理。事件正文只在 `complete` 时检查，不能用未结束的正文推断缺帧。

当前第 9 版先排除明确权限、限流和服务错误，包括带一个 UTF-8 BOM 的 JSON 错误体；不能把运行故障解释成媒体类型、缺帧或关闭时限的反证。BOM 只在这条故障识别分支允许，摘要仍覆盖原字节。`sample=None` 为 `NOT_RUN`，即使提供了待用请求也不计算其收发摘要。

`content_type=None` 表示未采集，空字符串表示确认缺失。若约定关闭时限，`elapsed_ms` 从收到响应头用单调时钟计时；排除不了本地或传输延迟时用 `end='unknown'`。不核算用量数值，也不检查完整的业务模式。

```pycon
>>> from relay_beacon.experiments_params_sse import SSESample, evaluate_sse
>>> sse_request = b'{"model":"alias","stream":true}'
>>> sse_body = b'data: {"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"ok"}}]}\n\ndata: [DONE]\n\n'
>>> def sse_example(end):
...     return evaluate_sse(experiment_id='sse.demo', timestamp='2026-12-30T00:00:00+00:00', profile='chat_completions', request_body=sse_request, sample=SSESample(200, 'text/event-stream', sse_body, end))
>>> sse_example('complete')['verdict'], sse_example('unknown')['verdict']
('NOT_FALSIFIED', 'INCONCLUSIVE')

```

SSE 的 `request_hash` 直接覆盖所给请求正文，`response_hash` 直接覆盖所给 SSE 正文，均不含请求头。`as_report_record()` 校验本版记录并保留合法的 `verdict_at_time`；它不重新采集、不迁移旧规则，也不能凭摘要重建事件顺序。字段相同不代表不同模块的校验器可互换。

## 跨请求一致性与随机挑战

### 跨请求一致性

默认 4 轮，可设为 4–8 轮的整数。每轮按以下顺序串行发送 3 次非流式请求。不提前停采时，默认发送 12 次，最多 24 次。同组请求体逐字节相同，不用不同组之间的差异判矛盾。

1. `baseline`：要求「请只回复 OK。」Chat 用 `messages` 和 `max_completion_tokens`，Responses 用 `input` 和 `max_output_tokens`，输出上限均设为 256。
2. `parameter`：只在基线上增加一个顶层字段。
3. `invalid_input`：把基线的 `messages` 或 `input` 换成空对象 `{}`，不加变体参数。

**先判断是否停采。** 以下情况不再发下一条请求。触发停采的样本不参加比较，也不抹去之前已取得的独立反证。

- 未发送记为 `not_sent`，传输失败记为 `transport_error`，适配器的其他普通异常或返回格式不对记为 `adapter_error`。只有此前也没有尝试发送，`not_sent` 才对应 `NOT_RUN`。
- HTTP 401、403、429 直接记为 `blocked`，不解析正文。其他状态（包括 5xx）也检查完整 JSON 对象。以下错误码只要出现一个，同样记为 `blocked`：`client_not_allowed`、`invalid_api_key`、`authentication_error`、`invalid_key`、`insufficient_quota`、`rate_limit_exceeded`、`rate_limit_error`、`rate_limited`、`unauthorized`、`forbidden`、`policy_denied`、`policy_unavailable`、`tls_error`。
- 正文超过 2 MiB（`response_too_large`），或无法完整解析（`invalid_json`，包括重复键、编码错误、解析器超限），就无法排除停采信号。此时也停止，但不推断站点拒绝了请求。按 UTF-8 读取正文，允许开头有一个 BOM。外层 JSON 的整数只检查类型和是否为零，不需要转换大整数；这不改变随机题对答案数值的检查。

**在哪里读错误码。** 响应顶层检查 `code` 和 `type`。下表中的输出位置检查 `type`；只有节点本身是 `type: "error"` 时才读它的 `code`。顶层和各输出位置还检查 `error` 对象的 `code`、`type`，或值恰好等于错误码的 `error` 字符串。如果 `error` 是数组，只按同样规则检查其中直接列出的对象和字符串。

不在 `message` 文本、回答、函数参数、`usage` 或元数据中搜索关键词。即使混用两种协议，也先检查两边。对象和数组误用时，仍检查该位置的对象或数组内的对象，不据此接纳畸形输出。

| 协议 | 检查错误和失败标记的输出位置 |
| --- | --- |
| Chat | `choices` 各选项、其中的 `message` 和 `delta`、两者的 `content` 数组项、`function_call`、`tool_calls` 各项及其 `function`。 |
| Responses | `output` 各项、消息和推理项的 `content` 各段、推理项的 `summary` 各段。缺 `type` 但标了 `role: "assistant"` 的项也检查 `content`，不当作正式消息。 |

请求虽不使用流式传输，仍可能收到单个事件对象。按顶层 `type` 只向内检查一层，不递归搜索同名字段：

| 事件 | 额外检查的位置 |
| --- | --- |
| `response.created`、`response.queued`、`response.in_progress`、`response.completed`、`response.failed`、`response.incomplete` | 把 `response` 当作响应顶层，再检查上表中的输出位置。 |
| `response.output_item.added`、`response.output_item.done` | 把 `item` 当作一项 Responses 输出。 |
| `response.content_part.added`、`response.content_part.done`、`response.reasoning_summary_part.added`、`response.reasoning_summary_part.done` | 检查 `part` 本身。 |

**再比较同组样本。** 排除停采信号后，HTTP 状态不在 200、400、422 中的记为 `excluded_http_status`。这三个状态下的非对象 JSON 记为 `non_object_json`；在上述错误码位置发现 `server_error`、`unavailable`、`service_unavailable`、`overloaded_error` 或 `model_not_found` 时记为 `excluded_service_error`。服务故障或模型不可用不能说明参数被拒绝。这三类样本均不比较，继续按计划采样，不重试。只有 `json_object` 进入比较。

先看 `protocol_behavior`：HTTP 状态、`error` 类型、`choices` 或 `output` 的类型和首项类型（含缺失），以及 Chat 首项的 `message` 类型。`object` 和 Responses 的 `status` 比较是否存在、类型及字符串值。即使无法判断接受或拒绝，仍可比较这些外层特征。

再看 `parameter_acceptance`。三组都用这个字段。`object` 可以缺省；如有，只接受对应的 `chat.completion` 或 `response`。若返回了另一协议的输出字段（Chat 中的 `output` 或 Responses 中的 `choices`），只有 `null` 和空数组不影响归类。Chat 顶层有非 `null` 的 `output_text`，或选项有非 `null` 的 `delta`，也不归类。顶层或输出位置的 `type` 以 `response.` 开头时，一律不拿事件当非流式结果，哪怕是未知事件。这些冲突即使出现在 HTTP 400 或 422 中，也不能补足拒绝对照。

此外，检查输出容器能否按协议读取：Chat 的 `choices`、`tool_calls`、数组形式的 `message.content`，以及 Responses 的 `output`、消息或推理的 `content`、推理的 `summary`，数组内都只能有对象。Chat 的 `message`、`function_call` 和工具调用的 `function` 如有非 `null` 值，必须是对象。空数组、缺失或 `null` 本身不算畸形，也不能单独说明有结果。这不是完整的响应模式校验；例如不会因为出现未知的可选字段就排除整个样本。

可识别结果包括 Chat 助手消息的字符串 `content` 或 `refusal`、Responses 助手消息的 `output_text` 或 `refusal` 段，以及函数名和参数都是非空字符串的函数调用。文本和拒答也都要非空：字符串不能全是空白，且应能编码为 UTF-8。

- `accepted`：HTTP 200，Chat 的首个选项有助手结果，或 Responses 的 `output` 中有结果。顶层和表中所有输出位置都不能有非 `null` 的 `error`、`type: "error"` 或值为 `error`、`failed` 的 `finish_reason`。`status` 如有，只能是 `completed` 或 `incomplete`；Responses 顶层必须提供。这里只看接口是否接收了请求，不判断回答完整、正确或参数生效。
- `rejected`：选项或输出数组缺失、为 `null` 或为空，顶层没有非 `null` 的 `output_text`，也没有 `completed`、`incomplete`、`in_progress` 或 `queued` 状态。在此前提下，HTTP 400、422 算拒绝；HTTP 200 还要求 `error` 是非空字符串，或是含非空字符串 `code`、`type`、`message` 之一的对象。
- 不归类：例如 Chat 首项为空、后续项有结果，结果与失败标记并存，或者 HTTP 200 只给了空壳、`error: false` 或 `error: ""`。即使第一段正常，另一段标了失败但没有文字，也不归类。此时仍比较 `protocol_behavior`，但不把该样本的 `model`、`usage` 或错误格式作为反证，也不能用它补足对照。

接受时再比较 `model` 的存在、类型及字符串值（`model_field`）和 `usage` 的字段类型（`usage_structure`）；拒绝时再比较 `error`、`detail`、`message` 的结构（`error_format`）。结构最多展开四层，对象键按名称排序，数组不比较元素和长度。错误消息文字、令牌计数和生成内容不参与比较。除了接受或拒绝，程序只暂存各比较项的 SHA-256 摘要，以免多轮累积大对象。记录里只写分组，不写这些内部摘要。

每组的每个比较项分别按相同表现归并轮次。比如基线的 `model` 分组为 `[[1, 6], [3, 5], [4]]`，第 2 轮不可比较。前两组各重复两次，足以推翻声明；第 4 轮单独出现，保留在 `comparisons`，不列入 `contradictions`。不能把基线和参数组各一次的分歧凑成两次。

没有反证时，还需各轮基线均被接受、无效输入对照均被拒绝，且参数组各轮都能归类、各项都无分歧，才能记作 `NOT_FALSIFIED`。参数组稳定被拒绝也可能是 `NOT_FALSIFIED`。服务更新、负载均衡、可选字段波动等都可能造成可重复分歧；实验不推断成因。

排查 `INCONCLUSIVE` 时，先看 `observed_result.coverage_gaps`。它只列未满足上述对照要求的组和计划轮次，包括停采后未执行的轮次。实际采到了什么看 `samples`，各类样本数量看 `outcome_counts`。若缺口为 `{}`，再看 `comparisons` 中是否有分歧但重复次数不足。缺口不抵消已经取得的反证。

### 随机挑战

每次只发一道题，声明仅限于「本轮未带协议拒答标记的完整助手文本符合题面规则」。只检查 HTTP 200 的助手文本。沿用上面的停采、协议混用、`object` 和失败标记检查。有错误、截断信息或完成标记互相矛盾时，即使文本碰巧答对也记为 `INCONCLUSIVE`。

| `kind` | 题面与比较规则 |
| --- | --- |
| `math` | 抽取三个 11–99 的整数，计算乘积减第三项。忽略首尾空白，其余只接受结果的 ASCII 十进制写法，不加正号或前导零 |
| `structured` | 生成标记和四个互异的 10–99 整数。只返回 `marker`、`values` 两键，各出现一次，键顺序不限；数组顺序须相同，不能改成小数或指数写法 |
| `code` | 顶层只能有题面指定的函数，函数体只有指定表达式的 `return`。函数名、签名、乘加顺序和类型注释都参与整个模块的语法树比较，不执行源码 |

- Chat 要求唯一选项的 `finish_reason` 为 `stop`，`delta` 缺失或为 `null`；如果有 `index`，只能是整数 0。
- Responses 要求顶层 `status` 为 `completed`，只含一条助手消息，允许另有推理项。消息内只能有 `output_text`，多段文字按原顺序直接拼接。若顶层也给了非 `null` 的 `output_text`，必须与拼接结果逐字相同；不单凭顶层文字判题。推理项的 `content` 和 `summary` 可缺省或为 `null`；否则应为数组，分别只含带字符串 `text` 的 `reasoning_text` 和 `summary_text` 段。推理文字不拼入答案。
- 顶层和表中所有输出位置如带 `status`，都应为 `completed`；有非 `null` 的 `finish_reason` 时，只接受 `stop`。这些位置的 `error`、`incomplete_details`、`audio`、`function_call`、`refusal` 只能缺失或为 `null`，`tool_calls` 还允许空数组。即使有文字，也不从混合回复中单独摘出文字判题。

Chat 的 `message.refusal`、Responses 的 `refusal` 内容项、工具或函数调用和非文本回复都不作为反证。普通文本不推断拒答意图，例如没有协议标记的「抱歉，我不能回答」仍按题面比较；它不符合只输出数字的要求，不说明模型不会计算。

助手文本上限是 4096 个字符，在去除首尾空白**之前**计算，与 2 MiB 的响应体上限分别检查。纯空白、超限、不能严格编码为 UTF-8 的文本或本地检查触及递归、解析器嵌套上限，均记为 `INCONCLUSIVE`。数学题忽略首尾空白。结构化题直接解析整段 JSON，只允许 JSON 本身接受的空格、制表、回车和换行，不额外去掉全角空格或 BOM。代码题按原文解析，不替回答修正顶层缩进。普通注释不影响语法树，`# type: ...` 和 `# type: ignore` 不符合代码题的题面。明确的语法错误、答案对象有重复键或答案不符只推翻这一题的声明。符合题面时结论只写「本轮未发现指定异常」。答对和答错都不能据此判断模型身份或作弊。

`observed_result.check` 记录检查进度，不是另一套判定。排查 `INCONCLUSIVE` 时结合 `observed_result.reason` 看：

| `check` | 含义 |
| --- | --- |
| `not_sent` | 未发送。 |
| `insufficient_text` | 未取得可比较对象时，`reason` 沿用样本的 `outcome`。否则区分非 200 响应（`non_200`）、没有完整的纯文本回答（`no_complete_text`）、超长（`answer_too_long`）和空白（`blank_text`）。 |
| `check_failed` | 取到了文本，但无法编码为 UTF-8（`invalid_text_encoding`），或本地检查触限（`checker_limit`，例如 Python 解析器不支持这么多层嵌套）。 |
| `match` / `mismatch` | 完成了题面比较，分别表示符合或不符合本题要求。 |

### 一致性模块接入与记录

`relay_beacon.experiments_consistency` 是独立模块，不自动联网，不接管现有监控或转发，也不写文件。只读 CLI 列出这些实验，但尚无可用的原版离线复核入口。两个实验函数都可以省略 `send`，此时不发送请求。

- `run_consistency(protocol, model, parameter, value, send=None, *, rounds=4)`：`parameter` 不可覆盖基线字段，也不能是 `input`、`messages` 或以 `stream` 开头的名称。检查重名时忽略大小写，发送时保留原名。`value` 须能编码成 JSON，对象键必须是字符串，数值必须有限，不能含循环引用。
- `run_random_challenge(protocol, model, kind, send=None, *, rng=None)`：`kind` 取 `math`、`structured` 或 `code`。默认用系统随机源，测试时可传入 `random.Random` 实例复现题面。随机源需提供 `randrange()`，结构化题还用到 `sample()`。省略 `send` 时仍会抽题并记录题面。

`protocol` 取 `chat` 或 `responses`。`model` 和 `parameter` 不能是空串或纯空白；请求中的字符串须能编码为 UTF-8。配置不合要求会在调用适配器前抛出 `ValueError`，`send` 既不是 `None` 也不可调用时抛出 `TypeError`。这些是调用错误，不生成实验记录。

随机题先检查协议、模型、适配器、题型和随机源所需的方法，再抽题。自定义随机源的 `randrange()` 必须返回指定范围内的整数，不能用布尔值代替。结构化题的 `sample()` 应返回列表或元组，包含 4 个互不重复的 10–99 之间的整数。抽样结果不合要求会在发送前抛出 `ValueError`；随机源内部抛出的异常直接交给调用方处理。

`send(protocol, body_bytes)` 必须在固定站点、账户、模型映射和已授权条件下发送同样的正文，不重试或换站；返回 `(HTTP 状态码, 完整响应体 bytes)`，未发送返回 `None`，传输失败抛出 `OSError`。适配器负责遵守站点授权、出站策略、限额和超时，并限制响应读取量（实验接受的响应体上限为 2 MiB；如需区分超限，可读到上限多一字节）。适配器不能把截断的内容当作完整响应。记录里不放 Key；接入配置只写环境变量名，凭据由适配器在发送时读取，不放进正文、参数或日志。

适配器返回的状态码须为 100–599 的整数，也可直接用标准库的 `http.HTTPStatus`。返回 `None` 表示明确未发出；抛出 `OSError` 记为 `transport_error`，其他普通异常或不合约的返回值记为 `adapter_error`。后两种情况只能确认调用过适配器，不代表请求到达站点。模块不记录异常详情，调用方排查时也不要把凭据写入日志。

#### 一致性实验的摘要与规则

两个入口都返回普通 `dict`，只含 `claim`、`experiment_id`、`protocol`、`conditions`、`request_hash`、`response_hash`、`observed_result`、`verdict`、`limitations`、`timestamp`、`rule_version` 这 11 个字段。`timestamp` 是记录生成时的 UTC 时间。生成报告时另存 `verdict_at_time`，写入当时的 `verdict`；以后用新规则重判，不覆盖原值。

本节对应 `rule_version: "7"`。在第 6 版停采、服务故障与完整回答边界之上，统一排除明确错误标签、另一协议的输出和嵌套响应，核对 Responses 文本配置。完整回答外壳带 `invalid_request_error`、`unsupported_parameter` 等明确错误时，不用于随机题判错，也不提供模型或用量比较证据；普通回答文字、用量元数据和函数参数字符串不按关键词搜索。数学题忽略首尾空白，结构化题按 JSON 语法处理空白，重复次数门槛不变。旧记录只留摘要和分组，不能还原当时未保留的分支；重新发送是另一次实验。

- `cross_request_consistency` 在 `conditions` 中记录计划轮数、组别顺序、是否流式和每种表现的最少出现次数，不保存变体参数名和值。
- `random_challenge.math`、`random_challenge.structured`、`random_challenge.code` 在 `conditions.task` 和 `conditions.prompt` 中保留本地参数和实际题面。
- 两类记录都不保存模型名、上游自报字符串、错误内容或原始响应。要重发相同请求，调用方还需提供原配置。摘要用于对照字节是否一致，不能证明请求到达了哪个服务。

`observed_result.samples` 按调用顺序排列。`request_hash` 和 `response_hash` 分别是请求、响应正文原始字节的 SHA-256 小写十六进制摘要，不包括 URL 或请求头。明确未发送的样本两项均为 `null`；传输或适配器出错只保留请求摘要。超限响应不计算摘要，限内响应即使无法解析也计算。

顶层对两列摘要分别处理：整列缺失为 `null`，只有一个样本直接取该样本的摘要。多个样本时，按原顺序将该列编码为无空格 JSON 数组，再对数组字节计算 SHA-256。缺失位置用 `null` 占位；停采后未执行的轮次只体现在 `coverage_gaps`，不补空样本。

### 一致性实验离线复现

以下示例只回放内存里的响应。在仓库根目录运行 `python3 -B -m doctest docs/falsification.md` 可检查示例。

```pycon
>>> import json
>>> from http import HTTPStatus
>>> from relay_beacon.experiments_consistency import run_consistency, run_random_challenge
>>> def replay(*replies):
...     pending = iter(replies)
...     return lambda protocol, body: next(pending)
>>> def chat(model, **extra):
...     message = {'role': 'assistant', 'content': '-1', **extra}
...     choice = {'finish_reason': 'stop', 'message': message}
...     return HTTPStatus.OK, json.dumps({'model': model, 'choices': [choice]}).encode()
>>> def compare(*baselines):
...     replies = []
...     for baseline in baselines:
...         replies.extend([baseline, chat('a'), (400, b'{}')])
...     return run_consistency('chat', 'alias', 'temperature', 0, replay(*replies))
>>> compare(*[chat('a')] * 4)['verdict']
'NOT_FALSIFIED'
>>> record = compare(chat('a'), chat('b'), chat('a'), chat('b'))
>>> record['verdict'], record['observed_result']['contradictions']
('FALSIFIED', [{'case': 'baseline', 'field': 'model_field', 'round_groups': [[1, 3], [2, 4]]}])
>>> record = compare(chat('a'), (502, b'{}'), chat('a'), chat('a'))
>>> record['verdict'], record['observed_result']['coverage_gaps']
('INCONCLUSIVE', {'baseline': [2]})
>>> run_consistency('chat', 'alias', 'temperature', 0)['verdict']
'NOT_RUN'

```

同样的两种 `model` 值各出现两次，但消息同时标了失败，就不能拿这四个值作反证。对比上面的例子，注意哪些比较项还在。

```pycon
>>> record = compare(*(chat(name, status='failed') for name in 'abab'))
>>> result = record['observed_result']
>>> record['verdict'], result['contradictions'], result['coverage_gaps']
('INCONCLUSIVE', [], {'baseline': [1, 2, 3, 4]})
>>> list(result['comparisons']['baseline'])
['protocol_behavior']
>>> compare(*[chat('a', status='incomplete')] * 4)['verdict']
'NOT_FALSIFIED'

```

第二个选项没有文字，仍要看它报的是什么错。普通失败只让这次基线缺样；明确的限流错误则停止整次采样，连第一轮的参数组也不再发送。

```pycon
>>> def with_failure(code):
...     status, raw = chat('a')
...     body = json.loads(raw)
...     body['choices'].append({'error': {'code': code}})
...     return status, json.dumps(body).encode()
>>> record = compare(with_failure('other'), chat('a'), chat('a'), chat('a'))
>>> record['verdict'], record['observed_result']['coverage_gaps']
('INCONCLUSIVE', {'baseline': [1]})
>>> record = compare(with_failure('rate_limit_exceeded'), chat('a'), chat('a'), chat('a'))
>>> record['rule_version'], record['verdict'], record['observed_result']['outcome_counts']
('7', 'INCONCLUSIVE', {'blocked': 1})
>>> record['observed_result']['comparisons']
{'baseline': {}, 'parameter': {}, 'invalid_input': {}}

```

HTTP 503 里的事件包装也可能说明必须停采。单独的服务错误排除本次样本，继续下一次采样；同一响应还有限流码时，按限流停采。

```pycon
>>> event = {'type': 'response.failed', 'response': {'output': {'error': {'code': 'insufficient_quota'}}}}
>>> record = compare(*[(503, json.dumps(event).encode())] * 4)
>>> record['verdict'], record['observed_result']['outcome_counts']
('INCONCLUSIVE', {'blocked': 1})
>>> status, raw = chat('a')
>>> body = json.loads(raw)
>>> body.update(type='response.failed', response={'error': {'code': 'server_error'}})
>>> record = compare(*[(status, json.dumps(body).encode())] * 4)
>>> record['observed_result']['outcome_counts'], record['observed_result']['coverage_gaps']
({'excluded_service_error': 4, 'json_object': 8}, {'baseline': [1, 2, 3, 4]})
>>> body['response']['error'] = [{'code': 'server_error'}, 'rate_limited']
>>> record = compare(*[(status, json.dumps(body).encode())] * 4)
>>> record['verdict'], record['observed_result']['outcome_counts']
('INCONCLUSIVE', {'blocked': 1})

```

数学题的结果一定是正数。完整文本 `-1` 是反证；消息还带音频，或文本不能编码为 UTF-8 时，不能据此判错。

```pycon
>>> def math_reply(**extra):
...     return run_random_challenge('chat', 'alias', 'math', replay(chat('a', **extra)))
>>> math_reply()['verdict']
'FALSIFIED'
>>> record = math_reply(audio={'id': 'example'})
>>> record['verdict'], record['observed_result']['reason']
('INCONCLUSIVE', 'no_complete_text')
>>> record = math_reply(content='\ud800')
>>> record['verdict'], record['observed_result']['check'], record['observed_result']['reason']
('INCONCLUSIVE', 'check_failed', 'invalid_text_encoding')

```

Responses 的第二段带有错误标记时，第一段不能单独用于判题，也不能代表整个请求被接受。

```pycon
>>> def response(**extra):
...     parts = [{'type': 'output_text', 'text': '-'}, {'type': 'output_text', 'text': '1', **extra}]
...     message = {'type': 'message', 'role': 'assistant', 'content': parts}
...     return 200, json.dumps({'status': 'completed', 'output': [message]}).encode()
>>> mixed = response(error={'code': 'failed'})
>>> replies = [mixed, response(), (422, b'{}')] * 4
>>> record = run_consistency('responses', 'alias', 'temperature', 0, replay(*replies))
>>> record['verdict'], record['observed_result']['coverage_gaps']
('INCONCLUSIVE', {'baseline': [1, 2, 3, 4]})
>>> def check(reply):
...     return run_random_challenge('responses', 'alias', 'math', replay(reply))['verdict']
>>> check(response()), check(mixed), check(response(audio={}))
('FALSIFIED', 'INCONCLUSIVE', 'INCONCLUSIVE')

```

一次明确未发送的调用也有样本位置。这里第二次调用就停采，不能把尚未执行的请求算进摘要。报告单独保留当时的判定。

```pycon
>>> from hashlib import sha256
>>> record = run_consistency('chat', 'alias', 'temperature', 0, replay(chat('a'), None))
>>> samples = record['observed_result']['samples']
>>> [sample['outcome'] for sample in samples]
['json_object', 'not_sent']
>>> for field in ('request_hash', 'response_hash'):
...     column = [samples[0][field], None]
...     assert record[field] == sha256(json.dumps(column, separators=(',', ':')).encode()).hexdigest()
>>> sorted(record)
['claim', 'conditions', 'experiment_id', 'limitations', 'observed_result', 'protocol', 'request_hash', 'response_hash', 'rule_version', 'timestamp', 'verdict']
>>> report = dict(record, verdict_at_time=record['verdict'])
>>> report['verdict_at_time'], 'verdict_at_time' in record
('INCONCLUSIVE', False)

```

配置写错时，不把非字符串键悄悄改名后发送，也不消耗用于复现题目的随机数。

```pycon
>>> run_consistency('chat', 'alias', 'options', [{1: 'text'}])
Traceback (most recent call last):
    ...
ValueError: value must be finite JSON with UTF-8 strings and string keys
>>> import random
>>> rng = random.Random(13)
>>> state = rng.getstate()
>>> run_random_challenge('chat', 'alias', 'math', 42, rng=rng)
Traceback (most recent call last):
    ...
TypeError: send must be callable or None
>>> rng.getstate() == state
True
>>> run_random_challenge('chat', 'alias', 'math', rng=object())
Traceback (most recent call last):
    ...
ValueError: rng must provide randrange()
>>> from unittest.mock import Mock
>>> send = Mock()
>>> source = Mock()
>>> source.randrange.return_value = float('nan')
>>> run_random_challenge('chat', 'alias', 'math', send, rng=source)
Traceback (most recent call last):
    ...
ValueError: rng.randrange() must return an integer in the requested range
>>> source.randrange.return_value = 0
>>> source.sample.return_value = [10, 11, 12, 10]
>>> run_random_challenge('chat', 'alias', 'structured', send, rng=source)
Traceback (most recent call last):
    ...
ValueError: rng.sample() must return four distinct integers from 10 to 99
>>> send.assert_not_called()

```


下面复现三类题的正确格式与一个格式反例。同一随机种子只用来复现题面；第一次不传发送方，只取本地题目，第二次回放内存回答。代码反例只交换乘法两侧，数值效果虽相同，仍不符合题面规定的语法树。

```pycon
>>> def challenge_example(kind, matches):
...     plan = run_random_challenge('chat', 'alias', kind, rng=random.Random(13))
...     task = plan['conditions']['task']
...     if kind == 'math':
...         answer = str(task['left'] * task['right'] - task['subtract'])
...         if not matches:
...             answer = '+' + answer
...     elif kind == 'structured':
...         answer = json.dumps(task if matches else {**task, 'values': task['values'][::-1]})
...     else:
...         product = f"{task['factor']} * value" if matches else f"value * {task['factor']}"
...         answer = f"def {task['function']}(value):\n    return {product} + {task['offset']}\n"
...     return run_random_challenge('chat', 'alias', kind, replay(chat('a', content=answer)), rng=random.Random(13))['verdict']
>>> [(kind, challenge_example(kind, True), challenge_example(kind, False)) for kind in ('math', 'structured', 'code')]
[('math', 'NOT_FALSIFIED', 'FALSIFIED'), ('structured', 'NOT_FALSIFIED', 'FALSIFIED'), ('code', 'NOT_FALSIFIED', 'FALSIFIED')]

```

## 离线账单对账

`relay_manager.reconcile.reconcile(ledger_path, bill_path, *, site, start_date, end_date, match_by='day_model', prefiltered=False)` 只读本地已入账用量和服务商导出的文件，不发请求、不补写账本。它与 `Ledger.reconcile()` 的待入账补写是两个操作。声明限于指定站点、含首尾的 UTC 日期区间和分组粒度：两侧非空且完整可比时，各组总 token 相等。差值取账单减本地，汇总为各可比组差值的绝对值之和，不能让正负差额抵消。它不比较金额、单价、责任或模型身份。

账单支持 UTF-8 CSV 和 JSON 对象、数组，或 `rows` / `records` / `data` / `usage` 包装数组。主要字段是 `date`、`model`、`total_tokens`，缺总量时才按账单规则从完整输入和输出分量求和；不能补造本地缺失的总量。普通文件上限 16 MiB、50,000 行、1,024 列；单计数最多 38 位十进制数。JSON 限 64 层、结构量 100 万，CSV 字段上限沿用并记录 `csv.field_size_limit()`。重复键、矛盾别名或字段类型不合规不能强行对账。

- 站点在外层或各行声明，存在时必须一致，不能用 `prefiltered=True` 覆盖。完全没有 `site` 字段时，只有调用方已按站点筛好才能显式传该参数。
- 日期按 UTC；完整时间戳带偏移时换算。`timezone` / `time_zone` 的日界声明只接受 `UTC`；没有外层声明时，所选站点各行须全部声明或全部省略。不拆分非 UTC 日界的汇总；未声明时由调用者确认日期及无偏移时间戳已按 UTC 表示。
- 默认 `day_model` 按日期和模型原名精确分组。每组一条汇总，或显式 `row_type='request'` 的逐请求行；不叠加汇总与明细。服务商 `request_id` 去重并按组核对条数。出现 `relay_request_id` 时核对本地请求编号全集，不退回只比条数。
- `match_by='request'` 按本地编号逐条比。没有 `relay_request_id` 列时，调用方必须先把服务商编号映射为本地编号，不能推测两者相同。模型别名也不自动映射。
- 分页、截断、重复编号、未匹配组、未知 token、待补账、在途或矛盾终态会阻止受影响的比较，不能把缺项当零。已有部分差额不够判定整体；终态结构损坏的本地记录不能仅凭其日期排除。
- 读取期间检查文件设备号、inode、大小和时间变化；发现不稳定时不判差额。未标明的漏页、两张表都没有的请求及整库回退仍可能无法发现，须保留限制说明。

条件无效或输入不可读取通常为 `NOT_RUN`；已读取但不可比为 `INCONCLUSIVE`。两侧完整可比且各组均等为 `NOT_FALSIFIED`，任一组有非零差额为 `FALSIFIED`。双摘要分别覆盖规范化条件及本地快照、完整且读取稳定的账单字节，均非上游 HTTP 摘要。站点、模型、请求编号用摘要留存，不写原始账单标签或路径。

下例在临时目录创建合成账本和账单，结束后删除；固定的是本地夹具时间，不是线上采集时间：

```pycon
>>> from datetime import datetime
>>> from pathlib import Path
>>> from tempfile import TemporaryDirectory
>>> from unittest.mock import patch
>>> from relay_manager.ledger import Ledger
>>> from relay_manager.reconcile import reconcile
>>> with TemporaryDirectory() as directory:
...     ledger_path = Path(directory) / 'usage.sqlite3'
...     bill_path = Path(directory) / 'bill.json'
...     ledger = Ledger(ledger_path)
...     with patch('relay_manager.ledger.datetime', wraps=datetime) as clock:
...         clock.now.return_value = datetime.fromisoformat('2026-12-02T12:00:00+00:00')
...         pending = ledger.begin_request('demo', None, 'a' * 64, 'alpha', 'm')
...         _ = ledger.record('alpha', 'm', 200, 'ok', (2, 3, 5), request_id=pending['request_id'])
...     _ = bill_path.write_bytes(b'{"site":"alpha","timezone":"UTC","rows":[{"date":"2026-12-02","model":"m","total_tokens":8}]}')
...     billing_record = reconcile(ledger_path, bill_path, site='alpha', start_date='2026-12-02', end_date='2026-12-02')
...     print(billing_record['verdict'], billing_record['observed_result']['unexplained_tokens'])
FALSIFIED 3

```

## 报告呈现与风险投影

`relay_manager.report.export_json(records)` 接收 11 字段字典或已有报告的集合，输出带 `verdict_at_time` 的 JSON **数组**。`import_json(source)` 读取这个数组并要求已有历史判定；不补判、不运行实验、不认证来源。它与 `ExperimentRecord` 的单对象 JSON 不是同一交换封装。传入骨架对象前先用 `to_record_dict()` 或 `to_dict()`。

`render_text(record)` 分四段展示声明与条件、观察与判定、证据完整性、结论边界。`render_html(record)` 生成不加载外部资源的单页；`render_summary_html(records)` 统计当前四态，零项也展示，不给身份分数或可信度总分。格式合法、摘要齐全只说明记录满足格式门槛，不表示已与原始报文比对。

```pycon
>>> from relay_beacon.experiment import ExperimentRecord, Verdict, review
>>> from relay_beacon.experiments_token import RULES, Exchange, token_consistency
>>> from relay_manager.report import export_json, import_json, render_text, render_html, render_summary_html
>>> report_sample = token_consistency(Exchange(b'{}', b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}'))
>>> wire = export_json([report_sample.to_record_dict()])
>>> archived = import_json(wire)[0]
>>> archived['verdict'], archived['verdict_at_time']
('FALSIFIED', 'FALSIFIED')
>>> set(archived) == set(report_sample.to_record_dict()) | {'verdict_at_time'}
True
>>> export_json(import_json(wire)) == wire
True
>>> restored = ExperimentRecord.from_json(json.dumps(archived))
>>> old_json = restored.to_json()
>>> reviewed = review(restored, RULES)
>>> reviewed.verdict is reviewed.verdict_at_time is Verdict.FALSIFIED
True
>>> restored.to_json() == old_json
True
>>> 'FALSIFIED' in render_text(archived) and '<html' in render_html(archived)
True
>>> all(state in render_summary_html([archived]) for state in ('FALSIFIED', 'NOT_FALSIFIED', 'INCONCLUSIVE', 'NOT_RUN'))
True

```

CLI 读取已经导出的 UTF-8 数组文件，默认输出文本。以下 Bash 示例可从仓库根目录直接运行：在临时目录写入一条合成报告，再生成文本、单条 HTML 和汇总 HTML，不需要 Key 或网络。单条 HTML 要求恰好一条记录，空集合或多条应选汇总。文件路径最后打印出来，查看后可删除该临时目录。

```bash
report_dir=$(mktemp -d)
python3 -B - "$report_dir/experiments.json" <<'PY'
from pathlib import Path
from sys import argv
from relay_beacon.experiments_token import Exchange, token_consistency
from relay_manager.report import export_json

sample = token_consistency(Exchange(b'{}', b'{"usage":{"input_tokens":7,"output_tokens":5,"total_tokens":11}}'))
Path(argv[1]).write_text(export_json([sample.to_record_dict()]), encoding='utf-8')
PY
python3 -B -m relay_manager.report "$report_dir/experiments.json" --format text
python3 -B -m relay_manager.report "$report_dir/experiments.json" --format html > "$report_dir/experiment.html"
python3 -B -m relay_manager.report "$report_dir/experiments.json" --format summary > "$report_dir/experiments.html"
printf '%s\n' "$report_dir"
```

实际复核结论及所用规则版本应另行保存，不能把手工改字段当作规则运行结果。呈现层可保留当前与历史不同的材料，但不能将其导入 `ExperimentRecord` 充当原报告。只读 CLI 和面板的完整操作见[使用指南](guide.md#生成与复核报告)。

报告 JSON 读取上限 8 MiB。`--secret-env NAME` 可重复指定，函数对应 `secret_env_names`；名单应来自可信配置。`import_json()` 只检查、复制数据，不读取环境或脱敏，返回值仍可能有敏感内容。输出时，新旧报告都按声明或显式给出的变量过滤已知值。编号、规程、时间、摘要和规则版本不能用占位符改写，命中已知凭据时拒绝输出；单字符与编号片段偶合不处理，完整字段相等仍拒绝。JSON 导出在脱敏前后检查当前或历史的决定性判定须有双摘要和实际观察，只有执行标志、环境变量名或空内容不算证据。不补证据、不降判绕过，不能依赖输出层替采集保密。

`relay_manager.risk.assess_experiment(record)` 只把具体实验的判定投影为风险，不能代替协议复核：`FALSIFIED` 为 `high`，`NOT_FALSIFIED` 为 `low`，其余为 `unknown`。低风险仍不证明模型身份，也不授予转发权。风险返回值含额外展示字段；归档前用 `experiment_for_archive()` 显式提取 12 个契约字段，不能把整个风险对象交给报告 CLI。当前或历史判定有一项为 `FALSIFIED` / `NOT_FALSIFIED` 时，投影要求双摘要和非空观测；只留响应摘要的 Token 样本不能为迁就投影而补造请求摘要。

```pycon
>>> from relay_manager.risk import assess_experiment, experiment_for_archive
>>> projected = assess_experiment(report_sample.to_record_dict())
>>> projected['risk_level'], projected['verdict_at_time']
('high', 'FALSIFIED')
>>> set(experiment_for_archive(projected)) == set(archived)
True

```

旧 `assess_provider()` 保留调用兼容，其内层 `report` 带额外风险与策略字段，不能直接交给报告 CLI。旧信号缺原始对照、摘要和观测时间，不能补造归档。当前返回值已移除旧身份标签和同名布尔出口，但函数签名仍接受 `confirmed_fake` 并影响调用方风险，禁用入口尚未移除，不能称整仓契约已满足。字段名单相同也不表示校验、持久化或规则注册可互换，跨模块不兼容见下节。

## 当前限制与复现范围

在仓库根目录运行：

```bash
python3 -B -S -W error::ResourceWarning -m doctest -v docs/falsification.md
```

上面的 Python 交互示例使用内存字节、mock、临时环境变量或临时 SQLite，不需要第三方包或网络。它们检查说明中的输出和边界，不是实际站点、真实账单或模型身份的检测结果。套接字集成、Windows、发行包和 Android 真机需另行测试。

当前协议和六条 Token 规则已绑定各自声明；参数只发过对照记为证据不足，SSE 无样本不再记录待用请求摘要。这些修复没有消除所有跨层冲突。通用呈现层也不运行各实验规则，不能用展示成功替代声明与观察检查。

| 尚存问题 | 影响 |
| --- | --- |
| 骨架允许直接构造缺摘要、空观察的决定性原报告 | JSON 报告导出和风险归档虽有最低证据检查，不能因此宣称所有归档入口都已封住 |
| 归档门槛不完全兼容正式生产记录 | Token 可合法只有响应摘要，但通用 JSON 导出和风险层对决定性判定要求双摘要；不能补造请求摘要 |
| 随机题 `conditions.prompt`、新版对账观察被风险层拒绝 | 通用报告能处理部分记录，不代表风险归档已接通 |
| 对账读取本地快照后账单不可读 | 仍输出带本地输入摘要的 `NOT_RUN`，骨架拒绝；保留原事实，不删摘要伪装未读取 |
| 报告脱敏和类型边界 | `claim` 命中已知值仍可被改写；部分凭据键值别名、布尔标量未过滤；骨架的对象型 `protocol` 不被通用报告接受 |
| CLI 跨报告的凭据输出 | 报告内声明的变量名不再触发导入脱敏，`review` 仍可能回显另一份报告编号中的合成凭据；显式传入可信变量名时会拒绝输出。不能把无显式名单的输出当作已脱敏 |
| Android 隔离导入 | 新实验已迁移，但遗留 `apk_questions` 仍导入已删除的 `apk_evidence.item`，宿主 staging 导入失败；须清理或迁移旧模块后再构建 |
| 旧兼容入参、Android 凭据和版本验收 | 旧兼容入参与 Android 凭据的验收需按当前代码独立复查；运行时、包元数据和 Android versionName 已对齐 1.0.0，版本一致不能代替边界验收 |

以上记录的边界问题须按当前代码与离线测试复查，不是服务商造假证据。不能为了通过另一层校验删摘要、换声明、改状态、补时间或换规则。旧评分历史也不能转换成新证据。应用版本为 1.0.0，本副本仍有回归失败；完整验收阻塞和未实测范围见[打包与验收](packaging.md#未发布状态)。

目录和最小协议可接受的响应形状不同；同一回包在两个规程下结果不同，并不矛盾。Token 的末帧位置检查不等于 SSE 业务模式检查；窗口回显不等于实际可用窗口；随机题正确不等于能力或身份认证。各自限定的声明、采样完整性、权限范围和替代解释必须随报告保留。
