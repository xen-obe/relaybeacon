# Relay Beacon

**本地反向代理 + 多中转站监控**

Relay Beacon 是一个面向 OpenAI 兼容 API 中转站的本地管理项目。

它帮助你了解多个中转站是否可用、模型目录发生了哪些变化、常用模型是否仍然存在，以及可选的推理探活是否成功。

当前版本提供完整的监控通道，以及本地反向代理（relay-manager 网关转发，面向明确允许转发的服务，配置字段 forwarding_allowed / monitor_only）、本地只读面板和 SQLite 用量账本。

当前版本使用 Python 标准库和 SQLite，支持离线查询、定时检查、JSON 报告以及告警去重。

**零第三方运行时依赖，默认关闭主动探测，默认关闭付费推理探活。**

---

## 目录

- [为什么需要 Relay Beacon](#为什么需要-relay-beacon)
- [功能](#功能)
- [工作原理](#工作原理)
- [环境要求](#环境要求)
- [快速开始](#快速开始)
- [配置说明](#配置说明)
- [命令行](#命令行)
- [模型目录与差异](#模型目录与差异)
- [可选 POST 推理探活](#可选-post-推理探活)
- [告警去重](#告警去重)
- [健康状态与退出码](#健康状态与退出码)
- [错误分类](#错误分类)
- [JSON 输出](#json-输出)
- [超时与重试](#超时与重试)
- [SQLite 数据存储](#sqlite-数据存储)
- [定时运行](#定时运行)
- [安全边界](#安全边界)
- [离线测试](#离线测试)
- [常见问题](#常见问题)
- [当前限制](#当前限制)
- [路线图](#路线图)
- [许可证](#许可证)

## 为什么需要 Relay Beacon

同时使用多个 API 中转站时，服务质量和模型目录经常变化。

常见情况包括以下几种。

- 昨天可以使用的接口今天开始返回 401。
- 网站首页能够打开，API 持续返回 503。
- 常用模型突然从目录消失。
- 新模型已经上线，使用者没有及时发现。
- 模型目录请求成功，实际推理请求失败。
- 服务返回 HTTP 200，响应体却包含错误对象。
- 网络临时故障导致监控工具误报所有模型下架。
- 定时检查反复报告同一故障，真正重要的变化被淹没。
- 频繁发送推理探活请求产生额外费用。

Relay Beacon 将这些检查结果保存在本地，记录每个站点的历史变化，并明确区分未知目录、确认空目录和有效非空目录。

你可以用它完成日常状态检查，也可以将 JSON 输出接入自己的监控系统。

## 功能

| 功能 | 当前支持 |
|---|---|
| 多中转站配置 | 支持 |
| 每站点独立探测策略 | 支持 |
| 默认关闭主动探测 | 支持 |
| HTTPS 模型目录查询 | 支持 |
| 模型 ID 排序和去重 | 支持 |
| 新增模型和消失模型检测 | 支持 |
| 必需模型检查 | 支持 |
| 独立站点地址基线 | 支持 |
| 失败快照隔离 | 支持 |
| 历史记录查询 | 支持 |
| 最近失败状态提示 | 支持 |
| 可选 Responses API 探活 | 支持 |
| 可选 Chat Completions 探活 | 支持 |
| POST 每小时和每日额度 | 支持 |
| 仅目录变化触发 POST | 支持 |
| 告警状态去重和冷却窗口 | 支持 |
| JSON 输出 | 支持 |
| SQLite WAL | 支持 |
| 自动清理过期记录 | 支持 |
| 有限 GET 重试和总时间预算 | 支持 |
| 本地反向代理 | 规划中 |
| 多站点请求路由 | 规划中 |
| 流式响应转发 | 规划中 |

## 工作原理

启用模型目录检查后，Relay Beacon 请求以下接口。

```text
GET /v1/models
```

程序验证响应格式，提取全部合法模型 ID，排序去重，与上一次有效目录比较。

如果启用了可选推理探活，还可以根据额度和目录变化条件发送一次 POST。

检查完成后，结果写入本地 SQLite 数据库。

```text
配置的多个中转站
        |
        +-- 站点使用策略
        |
        +-- HTTPS 模型目录检查
        |
        +-- 可选推理探活及额度控制
        |
        +-- 快照与模型差异
        |
        +-- 健康状态与告警去重
        |
        +-- SQLite / 终端输出 / JSON
```

目录请求成功可以证明当前凭据能够访问该目录接口。

它无法单独证明以下事项。

- 所有模型都能正常推理。
- 当前账户具有充足的可用余额。
- 推理请求的并发额度充足。
- 服务实际使用了预期的上游模型。
- 模型输出满足业务质量要求。
- 服务允许自动化请求转发。

Relay Beacon 分别记录目录结果和推理探活结果。

## 环境要求

推荐使用 Linux 和 Python 3.11 或更高版本。

运行需要以下组件。

- Python 3.11+
- Python 标准库 sqlite3
- 支持 WAL 的本地文件系统
- 系统 CA 证书
- Unix SIGALRM 和 ITIMER_REAL

检查环境。

```bash
python3 --version
python3 -c 'import sqlite3; print(sqlite3.sqlite_version)'
```

运行时没有第三方 Python 依赖。

`pyproject.toml` 中使用空依赖声明。

```toml
dependencies = []
```

直接从源码运行无需执行 pip 安装。

当前网络总预算使用 Unix 信号机制，Windows 暂不支持。

定时运行时可以额外使用 Linux 的 flock 和 timeout 命令。

## 项目结构

```text
relay-beacon/
├── relay_beacon/
│   ├── __init__.py
│   ├── __main__.py
│   ├── config.py
│   ├── probe.py
│   ├── state.py
│   └── store.py
├── tests/
│   ├── __init__.py
│   └── test_beacon.py
├── docs/
│   └── design.md
├── .github/
│   └── workflows/
│       └── ci.yml
├── config.example.json
├── .gitignore
├── LICENSE
├── pyproject.toml
└── README.md
```

详细设计见 [docs/design.md](docs/design.md)。

## 快速开始

### 1. 验证程序入口

进入项目根目录。

```bash
python3 -m relay_beacon --help
```

直接运行安全示例。

```bash
python3 -m relay_beacon --config config.example.json check
```

示例中的所有站点均关闭主动探测。

该命令不会访问中转站，也不会建立检查记录。

### 2. 创建本地配置

```bash
umask 077
cp config.example.json config.json
chmod 600 config.json
```

`config.json` 已加入 Git 忽略规则。

### 3. 配置允许监控的站点

编辑 `config.json`。

以下示例启用一个允许模型目录查询的普通站点。

```json
{
  "retention_days": 90,
  "alert_cooldown_seconds": 0,
  "sites": [
    {
      "name": "relay-a",
      "base_url": "https://relay-a.example.com",
      "api_key_env": "RELAY_A_API_KEY",
      "probe": "models"
    }
  ]
}
```

将示例地址替换成自己有权访问和监控的服务地址。

**配置文件中的凭据相关内容只允许填写站点地址和环境变量名，绝不填写明文 API Key。**

### 4. 提供环境变量

通过自己的密钥管理系统、受保护的运行环境或终端交互方式注入变量。

Bash 交互示例。

```bash
read -rsp 'API Key: ' RELAY_A_API_KEY
printf '\n'
export RELAY_A_API_KEY
```

输入内容不会显示在终端中。

不要把实际 API Key 作为命令行参数、配置文件字段或文档示例。

### 5. 执行检查

```bash
python3 -m relay_beacon check
```

第一次保存有效模型目录时建立基线。

### 6. 查看历史和变化

```bash
python3 -m relay_beacon list
python3 -m relay_beacon history relay-a
python3 -m relay_beacon diff relay-a
```

### 7. 获取 JSON

```bash
python3 -m relay_beacon --json check
```

## 配置说明

### 完整配置示例

以下示例展示三种常见站点。

- 一个仅检查目录的普通站点。
- 一个允许低频推理探活的普通站点。
- 一个只允许交互式客户端使用的站点。

```json
{
  "retention_days": 90,
  "alert_cooldown_seconds": 21600,
  "sites": [
    {
      "name": "relay-a",
      "base_url": "https://relay-a.example.com",
      "api_key_env": "RELAY_A_API_KEY",
      "probe": "models",
      "required_models": [
        "your-required-model"
      ]
    },
    {
      "name": "relay-b",
      "base_url": "https://relay-b.example.com/v1",
      "api_key_env": "RELAY_B_API_KEY",
      "probe": "models",
      "post": {
        "kind": "responses",
        "model": "your-probe-model",
        "max_per_hour": 1,
        "max_per_day": 4,
        "on_change_only": true
      }
    },
    {
      "name": "pirten",
      "base_url": "https://pirten.example.com/v1",
      "api_key_env": "PIRTEN_API_KEY",
      "policy": "interactive_only",
      "probe": "none"
    }
  ]
}
```

上面的第二个站点启用了真实 POST 请求，可能产生费用。

确认服务规则和计费方式后再使用该配置。

### 顶层字段

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---:|---|
| `sites` | 数组 | 必填 | 至少一个站点 |
| `retention_days` | 整数 | 90 | 历史记录保留天数 |
| `alert_cooldown_seconds` | 整数 | 0 | 持续故障再次提醒的间隔 |

`retention_days` 允许 1 至 36500。

`alert_cooldown_seconds` 允许 0 至 31536000。

0 表示关闭周期性重复提醒。

整数参数拒绝布尔值、浮点数和数字字符串。

### 站点字段

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `name` | 字符串 | 是 | 站点唯一名称 |
| `base_url` | 字符串 | 是 | HTTPS 根地址或 `/v1` 地址 |
| `api_key_env` | 字符串 | 是 | 存放 API Key 的环境变量名 |
| `probe` | 字符串 | 否 | `none` 或 `models` |
| `policy` | 字符串 | 否 | 站点使用策略 |
| `required_models` | 字符串数组 | 否 | 必需模型列表 |
| `post` | 对象 | 否 | 可选推理探活配置 |

站点名称最多 64 个字符，必须唯一。

允许字母、数字、下划线、点和连字符。

首字符必须是单词字符。

环境变量名必须符合以下格式。

```text
[A-Za-z_][A-Za-z0-9_]*
```

程序拒绝未知字段，包括 `api_key`、`key`、`token`、`password` 等明文凭据字段。

配置 JSON 同一对象中出现重复字段时，整个配置会被拒绝。

### 探测模式

| probe | 网络行为 | 保存检查记录 |
|---|---|---|
| `none` | 不发送 GET 或 POST | 否 |
| `models` | 检查模型目录，按配置决定是否 POST | 是 |

省略 `probe` 时使用 `none`。

关闭探测的站点返回 `skipped` 和 `probe_disabled`。

该状态表示当前没有主动检查结果。

即使退出码为 0，也不能据此推断该站点健康。

关闭探测时不要求环境变量具有有效值，但配置仍需声明环境变量名称。

所有站点都关闭探测时，`check` 不会打开数据库。

### 站点使用策略

| policy | 行为 |
|---|---|
| `standard` | 允许根据显式探测配置运行 |
| `interactive_only` | 只允许交互使用，禁止主动探测 |
| `pirten` | 固定关闭主动探测 |

默认策略为 `standard`。

Pirten 类站点必须保持以下设置。

```json
{
  "name": "pirten",
  "base_url": "https://pirten.example.com/v1",
  "api_key_env": "PIRTEN_API_KEY",
  "policy": "interactive_only",
  "probe": "none"
}
```

如果站点名、环境变量名或主机名包含 `pirten`，程序也会自动启用保护。

同一配置中，监控和反代按主机保护所有别名，忽略端口，合并同一 IPv6 地址的完整与压缩写法。网关连接始终使用完整主机地址和明确端口，未指定端口时使用 443。转发授权仍按规范化 endpoint 精确匹配。

强行配置 `models` 或配置 POST 时，返回 `E301 config`。

Relay Beacon 无法根据任意域名准确识别服务商。

对于其他限制自动化访问的站点，请显式设置 `interactive_only`。

### 地址规范化

以下地址等价。

```text
https://relay.example.com
https://relay.example.com/
https://relay.example.com/v1
https://relay.example.com/v1/
https://RELAY.example.com:443/v1/
```

统一规范化为以下 endpoint。

```text
https://relay.example.com/v1
```

非默认端口会保留。

```text
https://relay.example.com:8443/v1
```

地址必须使用 HTTPS。

拒绝以下内容。

- HTTP 明文地址。
- URL 用户名或密码。
- 查询字符串。
- Fragment。
- 百分号编码。
- 反斜杠。
- 空白字符。
- 非法端口。
- 自定义多层 API 路径。

当前版本只支持根路径和 `/v1`。

### 必需模型

可以声明业务依赖的模型 ID。

```json
{
  "name": "relay-a",
  "base_url": "https://relay-a.example.com",
  "api_key_env": "RELAY_A_API_KEY",
  "probe": "models",
  "required_models": [
    "your-primary-model",
    "your-backup-model"
  ]
}
```

任意必需模型缺失时，站点进入 `down` 状态。

错误分类为 `missing_required_models`。

目录仍然保留为有效快照，因此后续恢复时可正常计算变化。

一般模型新增或移除不会单独提高退出码。

### 配置错误

错误示例包括以下几种。

- 重复站名。
- 不支持的 probe。
- 站点规则与探测配置冲突。
- POST 缺少模型或接口类型。
- 非法环境变量名称。
- 明文凭据字段。
- 重复 JSON 字段。
- 不合法的 URL。
- 超出范围的保留时间或额度。
- 未知配置字段。

配置错误返回退出码 3。

JSON 错误报告示例。

```json
{
  "schema_version": 3,
  "error": "E301 config",
  "field": "sites[0].base_url",
  "exit_code": 3
}
```

程序只报告明确的字段路径，不打印原始配置内容。

## 命令行

查看帮助。

```bash
python3 -m relay_beacon --help
```

基本格式如下。

```text
python3 -m relay_beacon [全局选项] 子命令 [子命令选项]
```

### 全局选项

| 选项 | 说明 |
|---|---|
| `--config PATH` | 自定义配置文件，默认 config.json |
| `--db PATH` | 自定义 SQLite 文件，默认 relay_beacon.sqlite3 |
| `--json` | 输出单个 JSON 文档 |
| `--quiet` | 检查时只显示需要通知的结果 |

`--config`、`--db` 和 `--json` 放在子命令之前。

`--quiet` 可以放在 check 前后。

### check

检查全部配置站点。

```bash
python3 -m relay_beacon check
```

每个启用探测的站点检查完成后单独提交。

人类模式会逐站输出并刷新 stdout。

JSON 模式在全部站点完成后统一输出。

### check --quiet

适用于 cron 等定时检查。

```bash
python3 -m relay_beacon check --quiet
```

已保存检查在以下情况输出。

- 首次检查。
- 首次建立有效基线。
- 站点进入故障状态。
- 故障类型改变。
- 必需模型缺失情况改变。
- 站点恢复。
- 模型新增或消失。
- 持续故障达到配置的提醒间隔。

连续相同故障在默认设置下不会反复打印。

无论是否产生输出，退出码都会保留本次健康检查结果。

JSON 模式忽略输出过滤，始终返回完整检查结果。

### check --no-save

执行临时模型目录检查。

```bash
python3 -m relay_beacon check --no-save
```

该模式具有以下行为。

- 可以访问启用监控的模型目录接口。
- 可以读取已有基线并计算差异。
- 不建立新数据库。
- 不保存任何检查记录。
- 不修改基线和告警状态。
- 不申请 POST 额度。
- 不发送 POST。
- 不执行历史清理。

与 `--quiet` 一起使用时，仅显示临时检查发现的异常和目录变化。

### list

查询当前配置站点对应的最近有效快照。

```bash
python3 -m relay_beacon list
```

查询指定站点。

```bash
python3 -m relay_beacon list relay-a
```

list 只访问本地 SQLite 数据库。

如果最后一次检查没有取得有效目录，程序仍然显示更早的有效快照，并附带 stale 标记。

```json
{
  "stale": true,
  "latest_time": "2026-12-26T08:00:00+00:00",
  "latest_category": "timeout"
}
```

没有有效快照时返回 `no_snapshot`，退出 3。

关闭主动探测的站点仍可查询历史上保存的快照。

### history

查询指定站点最近的检查记录。

```bash
python3 -m relay_beacon history relay-a
```

默认输出最近 10 条。

```bash
python3 -m relay_beacon history relay-a --limit 50
```

`--limit` 允许 1 至 1000。

history 包含成功、失败、空目录和推理探活失败的记录。

记录按保存顺序倒序排列。

没有历史记录时返回空结果。

### diff

查看最近有效快照保存时计算的目录变化。

```bash
python3 -m relay_beacon diff relay-a
```

diff 使用本地已保存的数据，不会触发新的网络请求。

历史记录只有首次基线时，差异字段为 null。

### 自定义路径

```bash
python3 -m relay_beacon \
  --config /etc/relay-beacon/config.json \
  --db /var/lib/relay-beacon/relay_beacon.sqlite3 \
  --json check
```

推荐将数据库和实际配置放在受保护的项目外部目录。

## 模型目录与差异

### 有效目录

以下响应可以形成有效目录。

```json
{
  "data": [
    {
      "id": "model-a"
    },
    {
      "id": "model-b"
    }
  ]
}
```

程序提取模型 ID，并进行排序和去重。

目录中的其他元数据不会保存。

### 首次基线

首次保存有效目录时，程序没有历史目录可供比较。

```json
{
  "baseline": true,
  "models": [
    "model-a",
    "model-b"
  ],
  "diff": {
    "since": null,
    "added": null,
    "removed": null
  }
}
```

### 目录无变化

```json
{
  "baseline": false,
  "diff": {
    "since": "2026-12-26T08:00:00+00:00",
    "added": [],
    "removed": []
  }
}
```

### 目录发生变化

假设原目录包含 `model-a` 和 `model-b`，新目录包含 `model-b` 和 `model-c`。

```json
{
  "models": [
    "model-b",
    "model-c"
  ],
  "diff": {
    "since": "2026-12-26T08:00:00+00:00",
    "added": [
      "model-c"
    ],
    "removed": [
      "model-a"
    ]
  }
}
```

### 检查失败

网络超时、响应格式错误、权限错误等情况无法提供可信模型目录。

```json
{
  "category": "timeout",
  "models": null,
  "count": null,
  "missing": null,
  "diff": {
    "since": null,
    "added": null,
    "removed": null
  }
}
```

失败记录不会覆盖已有有效目录。

下一次成功检查仍与最近有效快照比较。

### 确认空目录

以下响应表示服务明确返回了空模型目录。

```json
{
  "data": []
}
```

对应结果如下。

```json
{
  "category": "empty_models",
  "models": [],
  "count": 0,
  "health": "degraded"
}
```

空目录属于有效快照。

如果此前存在模型，程序会记录相应的 removed。

如果设置了必需模型，健康状态升级为 down。

### 分页目录

当服务端返回以下标记时，程序拒绝将当前页保存为完整目录。

```json
{
  "has_more": true,
  "data": []
}
```

错误分类为 `partial_catalog`。

当前版本没有实现自动翻页。

如果服务端使用其他分页协议并且没有明确标记，程序可能无法识别目录不完整的情况。

### 更换地址

快照按站点名和规范化 endpoint 独立管理。

```text
relay-a + https://first.example.com/v1
relay-a + https://second.example.com/v1
```

两个地址使用各自独立的基线。

切换回历史地址后，可以继续使用该地址对应的有效快照。

## 可选 POST 推理探活

模型目录成功不能完全反映推理接口状态。

普通站点可以显式配置一次低频的推理探活。

**POST 会产生真实请求，可能消耗额度并产生费用。**

缺少 post 配置时，程序不会发送推理请求。

只有成功获得非空目录后，才会评估 POST 条件。

### Responses API

```json
{
  "name": "relay-a",
  "base_url": "https://relay-a.example.com",
  "api_key_env": "RELAY_A_API_KEY",
  "probe": "models",
  "post": {
    "kind": "responses",
    "model": "your-probe-model",
    "max_per_hour": 1,
    "max_per_day": 4,
    "on_change_only": false
  }
}
```

请求接口为 `POST /v1/responses`。

请求体如下。

```json
{
  "model": "your-probe-model",
  "input": "Say OK",
  "max_output_tokens": 16
}
```

成功条件包括 HTTP 200、有效 JSON、没有非空 error、状态为 completed，以及存在非空 output 对象数组。

### Chat Completions API

```json
{
  "name": "relay-b",
  "base_url": "https://relay-b.example.com",
  "api_key_env": "RELAY_B_API_KEY",
  "probe": "models",
  "post": {
    "kind": "chat",
    "model": "your-probe-model",
    "max_per_hour": 1,
    "max_per_day": 6,
    "on_change_only": true
  }
}
```

请求接口为 `POST /v1/chat/completions`。

请求体如下。

```json
{
  "model": "your-probe-model",
  "messages": [
    {
      "role": "user",
      "content": "Say OK"
    }
  ],
  "max_completion_tokens": 16
}
```

成功条件包括 HTTP 200、有效 JSON、没有非空 error，以及存在合法的 `choices[0].message` 对象。

### POST 配置字段

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `kind` | 字符串 | 必填 | `responses` 或 `chat` |
| `model` | 字符串 | 必填 | 探活使用的模型 ID |
| `max_per_hour` | 整数 | 1 | 最近 3600 秒最多发送次数 |
| `max_per_day` | 整数 | 6 | 最近 86400 秒最多发送次数 |
| `on_change_only` | 布尔值 | false | 仅模型目录发生变化时触发 |

两个额度参数只允许 1 至 86400。

需要彻底关闭 POST 时，移除整个 `post` 对象。

### 成本控制

额度使用滚动时间窗口。

假设每 5 分钟执行一次目录检查。

每天最多可能执行 288 轮目录检查。

如果使用以下参数。

```json
{
  "max_per_hour": 1,
  "max_per_day": 4
}
```

则在同一数据库、站点名称和 endpoint 下，正常系统时钟条件下，每个滚动 24 小时窗口最多申请 4 次 POST 额度。

这项限制对多次独立启动的进程同样有效。

程序发送 POST 前先在 SQLite 中提交额度记录。

以下情况仍会消耗该次额度。

- 网络超时。
- TLS 错误。
- HTTP 错误。
- 响应解析失败。
- 提交额度后进程中断。

POST 不会自动重试。

`--no-save` 不执行 POST。

保存模式下，启用 POST 的站点不能使用 `:memory:` 数据库。

额度只限制请求尝试次数。

实际费用还取决于服务商的计费规则、模型价格、最低收费以及推理 token 计费方式。

程序不能保证绝对金额上限。

同一服务使用不同配置名称、不同 endpoint、不同数据库或不同机器时，额度分别计算。

### 仅目录变化触发

```json
{
  "on_change_only": true
}
```

启用后。

- 首次建立基线时跳过 POST。
- 目录没有变化时跳过 POST。
- 目录请求失败时跳过 POST。
- 目录为空时跳过 POST。
- 目录发生有效变化时检查额度。
- 同一基线已经申请过变化探活时跳过重复请求。

目录变化发生时如果额度不足，程序仍然可以保存新目录。

下一轮目录没有新变化时，不会自动补发此前跳过的 POST。

### POST 跳过原因

| post_skip | 含义 |
|---|---|
| `no_catalog` | 目录无效或为空 |
| `no_save` | 当前使用 --no-save |
| `deadline` | 时间预算不足 |
| `baseline` | 首次基线，启用了仅变化触发 |
| `unchanged` | 目录没有变化 |
| `hourly_limit` | 达到小时上限 |
| `daily_limit` | 达到每日上限 |
| `already_reserved` | 同一基线的变化探活已申请额度 |
| `null` | 没有跳过原因，可能未配置 POST 或已执行 |

### 如何理解最近一次 POST 失败

如果上一次 POST 失败，本轮因为额度限制跳过 POST，Relay Beacon 会保留相同接口和模型的最近探活结果。

```json
{
  "category": "probe_failed",
  "health": "degraded",
  "post": null,
  "post_skip": "hourly_limit",
  "last_post": {
    "kind": "chat",
    "model": "your-probe-model",
    "time": "2026-12-26T08:00:00+00:00",
    "result": "timeout"
  }
}
```

下一次实际 POST 成功后可以恢复正常状态。

如果使用仅目录变化触发，失败状态可能持续到下一次目录变化。

移除 POST 配置或更换探活接口及模型时，原探活结果不再参与当前站点健康计算。

### 探活能力边界

当前探活检查接口结构和完成状态。

- 不评价回答语义。
- 不验证真实上游模型身份。
- 不保存生成内容。
- 不打印生成内容。
- 不要求探活模型一定出现在公开目录中。

部分旧服务只接受 `max_tokens` 参数。

部分推理模型无法在 16 个输出 token 内完成请求。

上述兼容性情况可能导致探活失败。

## 告警去重

Relay Beacon 将检查结果和通知事件分开处理。

每次正常检查仍会记录健康状态。

只有满足事件条件时，JSON 记录中的 `notify` 才为 true。

### 默认模式

```json
{
  "alert_cooldown_seconds": 0
}
```

默认按变化通知。

| 检查结果 | 是否产生通知 |
|---|---|
| 第一次成功建立基线 | 是 |
| 连续健康且目录一致 | 否 |
| 首次出现 401 | 是 |
| 连续出现相同 401 | 否 |
| 从 401 变为 403 | 是 |
| 从故障恢复正常 | 是 |
| 模型新增或消失 | 是 |
| 必需模型缺失集合改变 | 是 |

同一故障持续存在时，退出码仍然可能为 1 或 2。

### 持续故障提醒

需要定期提醒仍未恢复的故障时，可以设置正数。

```json
{
  "alert_cooldown_seconds": 21600
}
```

21600 秒相当于 6 小时。

同一故障在 6 小时内不会产生重复提醒。

达到提醒间隔后，下一次检查仍然失败时会重新产生通知。

状态变化和恢复事件会立即产生通知，无需等待冷却窗口结束。

### 终端模式

```bash
python3 -m relay_beacon check --quiet
```

适合直接通过 cron 邮件机制或外层脚本接收变化。

### JSON 模式

```bash
python3 -m relay_beacon --json check
```

外部通知系统应读取 `check` 结果中同时满足以下条件的记录。

```text
saved == true
notify == true
```

历史查询返回的 notify 表示该记录保存当时的通知判定。

请勿重复发送历史查询中的通知事件。

程序当前没有内置 Webhook、邮件、Telegram 或其他消息推送通道。

通知标志在数据库提交时更新。

如果外部消费者没有成功接收或发送消息，程序不会自动进行送达重试。

## 健康状态与退出码

### 站点状态

| health | 退出码 | 含义 |
|---|---:|---|
| `healthy` | 0 | 有效非空目录，必需模型完整，没有已知探活失败 |
| `degraded` | 1 | 确认空目录或存在推理探活失败 |
| `down` | 2 | 无法取得有效目录或缺少必需模型 |
| `skipped` | 0 | 站点主动探测已关闭 |

优先级从高到低如下。

1. 目录请求失败。
2. 必需模型缺失。
3. 确认空目录。
4. 推理探活失败。
5. 目录正常。

关闭探测的站点不参与故障升级。

### 程序退出码

| 退出码 | 名称 | 含义 |
|---|---|---|
| 0 | OK | 检查正常、本地查询成功或全部探测已关闭 |
| 1 | WARN | 存在降级站点 |
| 2 | CRIT | 存在严重故障站点 |
| 3 | UNKNOWN | 配置、数据库、文件、内部运行错误或所需快照不存在 |
| 64 | USAGE | 命令行参数错误 |

多站点检查正常完成时，取各站点退出码中的最大值。

| 站点 A | 站点 B | 整体退出码 |
|---|---|---:|
| healthy | healthy | 0 |
| healthy | degraded | 1 |
| healthy | down | 2 |
| degraded | down | 2 |
| skipped | healthy | 0 |
| skipped | down | 2 |

程序级错误返回 3。

此前已经提交的站点记录仍然保留。

获取 Shell 退出码。

```bash
python3 -m relay_beacon check
rc=$?
printf 'exit_code=%s\n' "$rc"
```

list、history 和 diff 的退出码表示本地查询是否成功。

需要判断站点当前故障状态时，请读取检查记录的 health、category 和 stale。

## 错误分类

| category 或 result | 含义 |
|---|---|
| `ok` | 请求和响应结构正常 |
| `probe_disabled` | 已关闭主动探测 |
| `missing_env` | 环境变量不存在或为空 |
| `bad_env` | 环境变量内容不符合凭据格式 |
| `timeout` | 请求超时或时间预算耗尽 |
| `dns_failure` | DNS 解析失败 |
| `connection_error` | 连接建立、读取或完整性错误 |
| `tls_error` | TLS 或证书错误 |
| `network_error` | 其他网络错误 |
| `redirect` | HTTP 重定向 |
| `bad_request` | HTTP 400 |
| `invalid_key` | HTTP 401 |
| `forbidden` | HTTP 403 |
| `client_not_allowed` | 完整 403 响应明确标识客户端限制 |
| `not_found` | HTTP 404 |
| `rate_limited` | HTTP 429 |
| `bad_gateway` | HTTP 502 |
| `unavailable` | HTTP 503 |
| `gateway_timeout` | HTTP 504 |
| `http_error` | 其他非 200 HTTP 状态 |
| `too_large` | 响应超过大小限制 |
| `invalid_utf8` | 响应不是有效 UTF-8 |
| `invalid_json` | JSON 解析失败、重复字段或非法数字 |
| `invalid_response` | JSON 结构不符合接口要求 |
| `embedded_error` | HTTP 200 中包含非空 error |
| `partial_catalog` | 目录包含未处理分页 |
| `empty_models` | 确认空目录 |
| `missing_required_models` | 缺少必需模型 |
| `probe_failed` | 推理探活失败 |
| `no_snapshot` | 没有有效历史快照 |

### HTTP 403 的判断

服务商可能因权限、客户端限制、WAF 或其他政策返回 403。

程序只对完整且符合要求的结构化错误进行强分类。

```json
{
  "error": {
    "code": "client_not_allowed"
  }
}
```

或者。

```json
{
  "error": {
    "type": "client_not_allowed"
  }
}
```

如果只有 message 包含相关关键词，保留 `forbidden` 分类并提供低置信提示。

如果响应体是 HTML，可能显示 WAF 提示。

如果响应体不完整，程序仅保留 HTTP 状态分类。

遇到服务商明确的客户端限制时，应遵循相应使用规则。

### HTTP 200 内嵌错误

部分兼容服务可能返回 HTTP 200，同时携带错误对象。

```json
{
  "error": {
    "message": "request failed"
  }
}
```

该响应会被分类为 `embedded_error`。

错误响应体的原始内容不会直接写入检查报告。

### 程序级错误

| 错误 | 含义 |
|---|---|
| `E064` | 命令行参数错误 |
| `E301 config` | 配置文件结构或参数错误 |
| `E302 database` | 数据库访问、结构、历史校验或敏感数据保护错误 |
| `E303 file` | 文件访问或正常输出写入错误 |
| `E304 internal` | 其他被程序捕获的运行异常 |

程序正常捕获的运行错误不会输出包含原始异常内容的 traceback。

stdout 管道关闭时，程序尝试返回 3，并防止解释器退出时再次刷新失败。

## JSON 输出

使用 `--json` 输出一个完整 JSON 文档。

```bash
python3 -m relay_beacon --json check
```

当前输出协议版本为 3。

一次目录检查结果示例。

```json
{
  "schema_version": 3,
  "command": "check",
  "rows": [
    {
      "name": "relay-a",
      "endpoint": "https://relay-a.example.com/v1",
      "probe": "models",
      "get": {
        "result": "ok",
        "http": 200,
        "detail": null,
        "attempts": 1,
        "latency_ms": 128.4,
        "total_duration_ms": 129.1
      },
      "post": null,
      "post_skip": null,
      "last_post": null,
      "models": [
        "model-a",
        "model-b"
      ],
      "missing": [],
      "count": 2,
      "total_duration_ms": 129.3,
      "time": "2026-12-26T08:00:00+00:00",
      "saved": true,
      "baseline": true,
      "diff": {
        "since": null,
        "added": null,
        "removed": null
      },
      "exit_code": 0,
      "category": "ok",
      "health": "healthy",
      "notify": true,
      "last_notified": "2026-12-26T08:00:00+00:00"
    }
  ],
  "exit_code": 0
}
```

### 主要字段

| 字段 | 含义 |
|---|---|
| `schema_version` | JSON 协议版本 |
| `command` | 当前命令 |
| `rows` | 检查或查询结果 |
| `endpoint` | 规范化 API 地址 |
| `probe` | 目录探测模式 |
| `get` | 目录请求指标 |
| `post` | 本轮 POST 指标 |
| `post_skip` | POST 跳过原因 |
| `last_post` | 相同探活接口及模型的最近结果 |
| `models` | 模型 ID 列表 |
| `count` | 唯一模型数 |
| `missing` | 缺失的必需模型 |
| `time` | 本轮记录时间 |
| `saved` | 是否已保存 |
| `baseline` | 是否首次建立有效基线 |
| `diff` | 模型目录变化 |
| `health` | 健康状态 |
| `category` | 主要分类 |
| `notify` | 本轮是否产生通知事件 |
| `last_notified` | 最近通知判定时间 |
| `exit_code` | 退出码 |

不同命令和不同状态可能具有不同的附加字段。

旧版历史记录可能缺少新增的通知字段。

### null 和空数组

| 字段 | 值 | 含义 |
|---|---|---|
| models | null | 未取得有效目录 |
| models | [] | 已确认没有模型 |
| missing | null | 无法判断必需模型 |
| missing | [] | 没有缺失的必需模型 |
| diff.added | null | 无有效比较结果 |
| diff.added | [] | 已比较，没有新增 |
| diff.removed | null | 无有效比较结果 |
| diff.removed | [] | 已比较，没有移除 |
| post | null | 本轮未执行 POST |
| get | null | 当前站点关闭主动探测 |

### 时间格式

检查记录使用带 UTC 时区的 ISO 8601 时间。

```text
2026-12-26T08:00:00.123456+00:00
```

数据库记录时间在写事务取得锁之后生成。

网络耗时使用单调时钟计算。

## 超时与重试

### 时间预算

| 参数 | 默认值 |
|---|---:|
| 每站点网络共享预算 | 30 秒 |
| 单次网络调用超时上限 | 10 秒 |
| GET 最大请求次数 | 3 |
| POST 最大请求次数 | 1 |
| 首次退避 | 250 毫秒 |
| 第二次退避 | 500 毫秒 |
| 成功响应体上限 | 2 MiB |
| 错误响应体上限 | 2 MiB |

GET、重试退避和可选 POST 使用同一站点的时间预算。

当预算不足以继续下一次重试时，程序停止重试。

程序同时使用单次 socket 超时和 SIGALRM 限制网络阶段时间。

部分 DNS 解析或原生系统调用可能延迟 Python 信号处理。

SQLite 锁等待、历史清理、配置读取和报告写入也会占用额外时间。

因此不能保证整个进程严格在站点数乘以 30 秒内结束。

### 重试范围

以下 GET 失败可以有限重试。

- 请求超时。
- DNS 解析失败。
- 部分连接错误。
- HTTP 500 至 599。

以下情况不自动重试。

- POST 请求。
- HTTP 400、401、403、404、429。
- HTTP 重定向。
- TLS 校验失败。
- 超大响应。
- 格式错误的成功响应。
- 已经耗尽时间预算。

HTTP 429 当前不会自动解析 Retry-After。

### 延迟指标

| 指标 | 含义 |
|---|---|
| `attempts` | 已发起的请求尝试次数 |
| `http` | 最后一次尝试取得的 HTTP 状态码，未取得时为 null |
| `latency_ms` | 成功请求对应的耗时，失败时为 null |
| `total_duration_ms` | 当前请求阶段总耗时，包含重试和退避 |

站点级 total_duration_ms 包含该站点的检查阶段耗时。

延迟从客户端视角测量，包含网络、连接、TLS 以及响应读取等开销。

## SQLite 数据存储

默认数据库文件为 `relay_beacon.sqlite3`。

程序自动创建和维护以下表。

| 表 | 内容 |
|---|---|
| `checks` | 检查结果、有效目录、历史差异和告警状态 |
| `post_slots` | POST 尝试额度 |
| `runs` | 可能存在的旧版历史表 |

### 数据库连接

写连接使用 WAL 模式。

配置如下。

```sql
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
```

数据库结构在启用 WAL 前预检。

写事务使用 BEGIN IMMEDIATE，并在获得锁后重新读取相关历史记录。

命令使用独立的站点事务。

数据库写入完成后显式关闭连接。

读取命令通过 `mode=ro` 打开数据库。

读写连接均使用规范化的文件 URI，避免普通文件名中的 `?`、`#` 或 `file:` 被误认为 SQLite 参数。

### 数据保留

默认保留最近 90 天的检查记录。

```json
{
  "retention_days": 90
}
```

历史清理在保存检查结果时执行。

对于有有效快照的站点和地址组合，额外保留以下记录。

- 最后一次有效目录。
- 最近一次检查。

即使上述记录超过保留时间，也会继续提供基线和 stale 判断。

站点恢复后，过期的旧失败记录可以正常清理。

长期废弃的站点地址仍可能占用少量空间。

POST 额度按滚动 24 小时窗口统计，旧额度记录在后续额度申请时清理。

### 旧数据库升级

数据库 user_version 保持 2。

程序可以识别兼容的旧 runs 表和已有 checks 表。

首次写入兼容的旧数据库时，程序保留原有 runs 数据并创建当前检查表。

旧 runs 表没有可靠的 endpoint 信息，因此不会参与新目录差异计算。

已有 v2 数据库的有效 checks 快照可继续使用。

首次写入时会补建 POST 额度表。

如果原数据库使用其他文件名，可以通过 `--db` 指定旧文件。

```bash
python3 -m relay_beacon --db /path/to/existing.sqlite3 check
```

升级前建议通过 SQLite 在线备份接口保存副本。

```bash
python3 - <<'PY'
import sqlite3
from contextlib import closing
from pathlib import Path

path = Path("relay_beacon.sqlite3").resolve()
if not path.is_file():
    raise SystemExit("Database does not exist")

target = path.with_name("relay_beacon.backup.sqlite3")
if target.exists():
    raise SystemExit("Backup already exists")

with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as source:
    with closing(sqlite3.connect(target)) as backup:
        source.backup(backup)
PY
```

备份文件同样需要严格保护。

建议避免直接复制正在运行的 WAL 数据库主文件。

### 数据库损坏

程序读取历史记录时会验证以下信息。

- JSON 结构和重复字段。
- 站点名与 endpoint。
- 记录时间。
- 有效目录标志。
- 模型列表类型、排序、去重和数量。
- 必需模型缺失列表。
- 差异结构。
- 健康状态和退出码。
- 当前密钥完整回显。

发现不兼容记录时返回 E302。

请先备份并检查数据库，再决定恢复历史数据或建立新数据库。

程序不会自动删除无法识别的数据库。

## 定时运行

建议使用 cron、systemd timer 或其他本地调度器。

### 保护运行环境

推荐使用独立的低权限运行账户。

示例目录如下。

```text
/opt/relay-beacon/
/etc/relay-beacon/
/var/lib/relay-beacon/
/var/log/relay-beacon/
```

配置、凭据和数据库目录应限制访问权限。

```bash
umask 077
```

API Key 可以由服务管理器或密钥管理系统注入进程环境。

如果必须使用本地环境文件，请将其放在仓库外部，例如以下位置。

```text
/etc/relay-beacon/relay_beacon.env
```

权限建议为 600。

```bash
chmod 600 /etc/relay-beacon/relay_beacon.env
```

环境文件可能包含真实密钥。

不要提交该文件，不要在调试输出中打印其内容。

### 定时运行包装脚本

以下脚本适用于 Linux Bash。

```bash
#!/usr/bin/env bash

set -u
umask 077

cd /opt/relay-beacon || exit 3

exec 9>/var/lib/relay-beacon/relay_beacon.lock || exit 3

if ! flock -n 9; then
    printf '%s\n' 'Relay Beacon previous check is still running' >&2
    exit 3
fi

set -a
source /etc/relay-beacon/relay_beacon.env || exit 3
set +a

exec timeout --kill-after=15s 600s \
    python3 -m relay_beacon \
    --config /etc/relay-beacon/config.json \
    --db /var/lib/relay-beacon/relay_beacon.sqlite3 \
    check --quiet
```

环境文件由 Bash 的 source 加载时具有执行代码的能力。

只允许加载受信且访问权限正确的文件。

如果调度系统已经注入环境变量，可以删除 source 相关命令。

`600s` 是示例时间。

请根据启用的站点数量、每站点网络预算和数据库开销调整。

外层 timeout 可能返回 124 等独立退出码，需要由调度系统分别处理。

### cron 示例

假设包装脚本位于 `/opt/relay-beacon/run-check.sh`。

```cron
*/10 * * * * /opt/relay-beacon/run-check.sh
```

每 10 分钟检查一次。

如果使用 cron 的邮件功能，可以通过 quiet 模式接收变化事件。

### JSON 日志

需要保留完整机器报告时，可以在受保护目录中使用 JSONL 文件。

```bash
python3 -m relay_beacon \
  --config /etc/relay-beacon/config.json \
  --db /var/lib/relay-beacon/relay_beacon.sqlite3 \
  --json check \
  >> /var/log/relay-beacon/relay_beacon.jsonl \
  2>> /var/log/relay-beacon/relay_beacon.err
```

应配置日志轮转和空间限制。

模型目录、内部 endpoint 和历史变化可能具有敏感性。

## 安全边界

### API Key

**配置文件只填写地址、环境变量名和非敏感控制参数，绝不填写明文 Key。**

Relay Beacon 只从进程环境读取 API Key。

程序没有 `--key` 参数。

正常检查报告不会主动包含以下内容。

- API Key。
- Authorization 请求头。
- 原始错误响应体。
- 原始推理响应。
- 完整异常消息。

程序检查模型目录、历史快照、差异、待保存记录和最终输出是否包含当前完整密钥。

JSON 序列化前执行结构化检查，覆盖引号和反斜杠引起的转义差异。

发现历史数据包含当前完整密钥时，该操作会停止并返回数据库错误。

程序不会自动清除已经写入历史数据库的敏感数据。

### 环境变量格式

空字符串或不存在的环境变量返回 `missing_env`。

全空白、包含空格、换行、控制字符或非 ASCII 内容的凭据返回 `bad_env`。

程序不会自动修剪环境变量后发送。

关闭主动探测的站点不会发送任何凭据。

### HTTPS 和重定向

程序使用 Python 默认 HTTPS 证书校验。

不提供忽略证书错误的选项。

自动重定向已关闭。

Authorization 使用不参与重定向复制的请求头。

urllib 的自动环境代理已禁用。

### 目标地址信任边界

Relay Beacon 是读取本地受信配置的 CLI。

程序允许访问内部 HTTPS 地址，包括私有网络地址。

当前没有实现以下功能。

- 私有 IP 地址过滤。
- DNS 地址固定。
- 多租户目标地址隔离。
- 用户提交任意 URL 的防护机制。

只允许受信管理员编辑配置文件。

不要将当前版本直接包装成允许其他用户提交地址的公开 Web 服务。

### 站点使用规则

仅对允许自动化探测的服务显式开启 `models`。

仅对允许推理探活的服务开启 `post`。

只允许官方交互客户端直接使用的服务应配置为 `interactive_only`。

Pirten 类站点固定关闭主动探测。

未来反向代理通道也需要独立确认转发授权。

### Git 和日志保护

仓库提供 `.gitignore`，忽略本地配置、环境文件、SQLite 数据库、日志、JSONL 和锁文件。

Git 忽略规则无法自动移除已经跟踪的历史文件。

发布前建议检查实际仓库。

```bash
git check-ignore -v --no-index \
  relay_beacon.env \
  relay_beacon.lock \
  relay_beacon.err \
  relay_beacon.jsonl \
  config.json \
  .env \
  relay_beacon.sqlite3 \
  relay_beacon.sqlite3-wal
```

检查敏感文件是否已经被跟踪。

```bash
git ls-files -- \
  '*.env' '*.env.*' '.env' '.env.*' \
  config.json \
  '*.sqlite3' '*.sqlite3-*' \
  '*.db' '*.db-*' \
  '*.err' '*.jsonl'
```

如果上述检查发现实际凭据文件曾经进入版本控制，应按安全事件处理并轮换相应凭据。

### 敏感信息保护的局限

静态完整字符串检查无法识别所有形式的敏感内容。

存在以下限制。

- 部分密钥回显。
- 编码、变形或拆分后的密钥。
- 已轮换且当前环境中不可见的旧密钥。
- 其他不属于已配置环境变量的敏感信息。
- SQLite 或日志中已经存在的敏感数据。
- 极短密钥与正常报告内容偶然重合造成的保护性误报。

建议使用独立运行账户、最小权限凭据和受保护的本地存储。

## 离线测试

项目使用 Python 标准库 unittest。

在项目根目录执行全部测试。

```bash
python3 -m unittest discover -s tests -v
```

推荐同时开启资源警告检查。

```bash
python3 -B -W error::ResourceWarning -m unittest discover -s tests -v
```

测试分为三组。

| 测试类 | 覆盖范围 |
|---|---|
| BeaconTests | 模拟网络与共享内存 SQLite |
| ProcessTests | 真实子进程、退出码、关闭输出管道 |
| DiskTests | 临时磁盘数据库、WAL、只读、写锁、迁移和多进程额度 |

测试覆盖以下主要行为。

- 默认关闭探测。
- 受限制站点禁止探测。
- 配置校验和重复 JSON 字段。
- HTTPS 地址规范化。
- 全空白环境变量。
- 快照和目录差异。
- 空目录和失败快照隔离。
- required_models。
- 历史快照的当前密钥检查。
- 损坏数据库记录拒绝。
- 响应大小限制。
- 截断 HTTP 响应。
- GET 5xx 重试和总时间预算。
- 禁止 GET 和 POST 重定向。
- POST 接口格式。
- POST 小时及每日上限。
- 仅目录变化触发。
- 额度申请后异常中断。
- 告警去重和冷却窗口。
- 旧数据库迁移。
- 真实磁盘 SQLite 锁竞争。
- 真实子进程退出码。
- 跨进程 POST 额度共享。

测试使用合成凭据和模拟 HTTP 响应。

不需要真实服务地址或真实 API Key。

GitHub Actions 配置包含 Python 3.11、3.12、3.13 和 3.14 的 Linux 测试矩阵。

## 常见问题

### 为什么运行 check 后没有发起请求

检查站点是否设置了以下配置。

```json
{
  "probe": "models"
}
```

默认模式为 none。

受交互使用规则限制的站点不能开启主动探测。

### 为什么 list 提示没有快照

可能存在以下情况。

- 从未运行过保存模式的 check。
- 所有检查都失败。
- 一直使用 --no-save。
- 当前站点关闭了主动探测。
- 更改了站点名称或 endpoint。
- 使用了其他数据库路径。

### 为什么模型消失却返回 0

普通模型目录变化会产生差异和通知事件。

如果某个模型属于业务必需模型，请通过 required_models 声明。

### 为什么 HTTP 200 仍然会失败

程序还会检查响应格式、JSON 字段、内嵌错误、分页、目录结构和模型 ID。

HTTP 状态只是判断条件之一。

### 为什么目录成功但 POST 返回 WARN

目录和推理接口可能具有不同的权限、余额要求、模型限制和请求格式。

检查 post.result 和 last_post。

### 为什么没有发送 POST

检查以下信息。

- 是否存在 post 配置。
- 是否启用了 models。
- 是否使用 --no-save。
- 当前目录是否为空。
- 是否达到小时或每日上限。
- 是否启用了 on_change_only。
- 当前目录是否发生变化。
- 是否还有剩余时间预算。

具体原因见 post_skip。

### 为什么 POST 被跳过后仍显示 degraded

最近一次相同接口和模型的探活失败仍然有效。

程序只有在取得新的探活结果后才能确认推理链路恢复。

### 为什么故障依然存在却没有新的通知

默认告警模式会抑制重复故障。

需要周期性提醒时设置正数 alert_cooldown_seconds。

可使用普通 check 或 --json 查看每次检查的完整状态。

### 为什么 cron 运行时提示 missing_env

cron 一般不会继承交互终端中的环境变量。

请通过服务管理器、密钥管理机制或受保护的运行脚本显式提供环境变量。

### 为什么更换站点地址后重新建立基线

不同 endpoint 独立保存快照。

这一设计能够避免地址变更后把两个服务的模型目录混在一起比较。

### 为什么数据库被拒绝

可能原因包括以下几种。

- --db 指向其他应用的 SQLite 数据库。
- 数据库版本不受支持。
- 数据表结构不兼容。
- 数据库无法使用 WAL。
- 数据库文件损坏。
- 历史快照包含非法数据。
- 历史记录包含当前完整密钥。
- 启用 POST 时使用了内存数据库。

请先备份，再检查数据库结构和文件权限。

## 当前限制

- 当前版本仅提供监控通道。
- 尚未提供本地 HTTP 反向代理。
- 网络检查依赖 Unix 信号机制。
- 网络检查要求在主线程中运行。
- 每个站点顺序执行。
- 总时间预算和退避参数目前固定。
- 个别原生系统调用可能延迟超时处理。
- 仅支持 HTTPS 根地址和 `/v1`。
- 不自动处理模型目录分页。
- 不解析 Retry-After。
- 不评价模型答案语义。
- 不验证实际模型身份。
- POST 探活可能产生费用。
- POST 额度依赖同一持久化数据库和可信系统时钟。
- 不提供跨机器的分布式配额。
- 不提供内置消息推送和送达确认。
- 告警去重无法替代外部消息系统的可靠投递。
- SQLite 数据库没有应用层加密。
- 所有历史查询结果需要在内存中构造。
- 大规模站点及高频历史清理需要进一步评估性能。
- 已废弃地址的最后有效快照可能长期保留。
- 本地配置和数据库必须属于受信输入。

对于需要严格服务等级保证的生产系统，建议同时配置独立进程监控、日志管理、费用控制和外部告警。

## 路线图

Relay Beacon 的长期目标是提供本地反向代理与多中转站监控能力。

### 当前版本 0.2.0

- 多站点注册。
- 默认关闭主动探测。
- 独立站点使用策略。
- 模型目录监控。
- 历史快照和差异。
- 可选低频推理探活。
- POST 成本控制。
- 告警去重。
- SQLite 本地存储。
- JSON 报告。
- 自动化离线测试。

### 下一版 relay-manager

计划增加本地反向代理通道。

初步范围包括以下功能。

- 本地统一 API 入口。
- 默认绑定回环地址。
- 明确的上游转发授权配置。
- 独立的监控权限和转发权限。
- 单站点请求转发。
- Responses API 流式响应支持。
- 显式模型映射。
- 请求大小和并发限制。
- 上游凭据隔离。
- 按站点记录请求结果。
- 对请求开始发送后的不确定状态禁止自动重放。
- 对只允许交互直连的服务保持独立管理。

后续版本再根据实际需求评估多站点路由、健康度参考、故障隔离和本地管理界面。

代理通道会优先遵守上游服务的使用规则，避免未经授权的转发和自动化请求。

### 远期方向

- 更完善的能力矩阵。
- 更细的站点健康度统计。
- 推理接口历史性能分析。
- 自定义通知渠道。
- 数据导出与可视化。
- 监控与转发通道共享经过授权的站点信息。

路线图描述规划方向，具体实现可能随兼容性和安全验证结果调整。

## 许可证

Relay Beacon 使用 MIT License。

完整条款见 [LICENSE](LICENSE)。
## 本地反向代理

Relay Beacon 提供两个独立运行的通道。

| 通道 | 命令 | 职责 |
|---|---|---|
| 监控 | `python3 -m relay_beacon` | 授权范围内的目录检查、推理探活、历史记录 |
| 反代 | `python3 -m relay_manager` | 授权检查、会话选站、本地 Responses 网关 |

两个通道共享站点身份配置。

反代通道只允许明确获得转发授权的站点参与路由。

未取得转发授权的站点保持 `monitor_only`。监控行为仍由原有 `probe` 和 `policy` 配置控制。

### 支持范围

| 功能 | 支持情况 |
|---|---|
| 本地回环监听 | 支持 |
| HTTPS 上游 | 支持 |
| `POST /v1/responses` | 支持 |
| Responses SSE 流式响应 | 支持 |
| 显式模型映射 | 支持 |
| 每站并发限制 | 支持 |
| 全局并发限制 | 支持 |
| 熔断和半开恢复 | 支持 |
| 会话级推荐 | 支持 |
| Codex 独立 profile | 支持 |
| WebSocket | 暂不支持 |
| Chat Completions 转发 | 暂不支持 |
| 非流式 Responses | 暂不支持 |
| chunked 请求体 | 暂不支持 |
| 自动重放已发送请求 | 禁止 |
| 公网监听 | 禁止 |

### 创建配置

首次使用时，从示例文件创建本地配置。

已有监控配置的用户只需复制第二个文件。

```bash
cp config.example.json config.json
cp config.manager.example.json config.local.json

chmod 600 config.json config.local.json
```

原有 `config.json` 保存站名、上游地址、Key 环境变量名和监控策略。

`config.local.json` 保存反代授权、模型映射和网关参数。

两个本地配置文件均已在仓库的 `.gitignore` 中排除。

禁止在配置文件中填写真实 API Key 或本地 token 值。

### 站点授权

所有站点默认处于 `monitor_only`。

启用转发时，必须同时满足以下条件。

| 字段 | 要求 |
|---|---|
| `access_mode` | `proxy_enabled` |
| `forwarding_allowed` | JSON 布尔值 `true` |
| `allowed_protocols` | 包含 `responses` 的数组 |
| `allowed_models` | 明确允许的实际模型 ID 数组 |
| `policy_source` | 非空的授权依据或内部审核记录编号 |
| `verified_at` | 已核实的带时区 ISO 8601 时间 |
| `endpoint` | 与监控配置规范化后的地址完全一致 |
| `model_map` | 逻辑模型名到实际模型 ID 的明确映射 |

以下配置使用虚构站点和模型，仅演示字段格式。

```json
{
  "endpoint": "https://relay-a.example.com/v1",
  "access_mode": "proxy_enabled",
  "forwarding_allowed": true,
  "allowed_protocols": [
    "responses"
  ],
  "allowed_models": [
    "upstream-model"
  ],
  "model_map": {
    "coding": "upstream-model"
  },
  "policy_source": "EXAMPLE-AUTHORIZATION-RECORD",
  "verified_at": "2026-01-01T00:00:00Z",
  "concurrency": 1
}
```

使用真实站点前，应根据该站的正式授权记录填写字段。

以下情况会使站点失去转发资格。

- 缺少授权证据。
- 授权时间无效或位于未来。
- 更换上游地址后仍沿用旧授权。
- 协议列表未包含 Responses。
- 模型没有明确映射。
- 映射目标不在允许模型列表。
- 站点配置为 `interactive_only` 或 `pirten`。
- 站点与受限制站点共用被禁止的主机名。

程序不会根据 `/models` 成功、推理成功或站点可访问性推断转发授权。

`policy_source` 属于人工审核记录。程序只校验字段完整性，授权真实性由配置维护者负责。

### 查看策略

```bash
python3 -m relay_manager status
```

示例输出。

```text
relay-a proxy_enabled
pirten monitor_only
```

此命令显示当前配置的有效策略，不发起上游网络请求。

### 网关参数

| 字段 | 默认值 | 含义 |
|---|---:|---|
| `port` | 8765 | 本地监听端口 |
| `global_limit` | 8 | 全局同时处理的请求数量 |
| `max_body_bytes` | 1048576 | 请求体大小上限 |
| `timeout_seconds` | 60 | 上游 socket 操作超时 |
| `failure_threshold` | 3 | 连续暂时性故障熔断阈值 |
| `cooldown_seconds` | 30 | 暂时性故障冷却时间 |
| `concurrency` | 1 | 每站同时处理的请求数量 |
| `local_token_env` | 可选 | 本地认证 token 的环境变量名 |

网关固定监听 IPv4 回环地址。

默认入口为：

```text
http://127.0.0.1:8765/v1
```

配置 `local_token_env` 后，网关启动时要求对应环境变量存在且格式有效。

推荐启用本地认证。

本地 token 的环境变量名和值均须与所有上游 Key 分离。网关启动时检查值是否重复。站名、endpoint、环境变量名和生成的标识不得包含已加载的凭据值。

### 启动网关

首先在网关进程的环境中准备已经获得授权的上游 Key，以及可选的本地 token。

```bash
python3 -m relay_manager serve
```

也可以指定配置路径。

```bash
python3 -m relay_manager \
  --config config.json \
  --manager config.local.json \
  serve
```

配置在启动时加载。修改授权、地址、并发限制或认证设置后，需要重启网关。

### 请求要求

当前网关只接受以下请求。

```text
POST /v1/responses
Content-Type: application/json
Content-Length: <实际请求体字节数>
```

启用本地认证时，需要提供本地 Bearer token。

请求体必须为 JSON 对象，且 `stream` 必须是布尔值 `true`。

示例请求体。

```json
{
  "model": "coding",
  "stream": true,
  "input": "Explain this function."
}
```

网关先严格校验 UTF-8 JSON，再根据 `model_map` 只替换顶层 `model` 的值。其余字节保持不变，包括高精度数字、转义和空白。拒绝重复键、非有限数字，以及顶层 `model`、`stream`、`previous_response_id`、`conversation`、`input` 和 `input` 数组项 `type` 的大小写变体。

例如以下映射会将 `coding` 转换成 `upstream-model`。

```json
{
  "model_map": {
    "coding": "upstream-model"
  }
}
```

没有映射的模型会被拒绝。

原始请求超限直接返回 413。映射后按候选站分别检查，未固定站点时可跳过超限映射。固定站点超限或所有候选均超限返回 413。存在尺寸合规的候选但均繁忙或不可用时返回 503，尝试连接失败且没有成功候选时返回 502。

以下请求会被拒绝。

- 缺少 `Content-Length`。
- 存在多个 `Content-Length`。
- 使用 `Transfer-Encoding`。
- 使用压缩请求体。
- 请求体超过限制。
- JSON 出现重复字段。
- 模型未授权。
- 非流式推理请求。
- 未指定站点的有状态请求。

### 流式转发

网关使用标准库 `http.client` 建立连接并解析响应头。只有 HTTP 200 且响应头符合 SSE 要求才能开始转发。其他 2xx 或无效的成功响应头返回 502 `bad_stream`，计入暂时故障，禁止重放。上游 `Content-Length` 如存在须唯一、为 1 至 18 位十进制数字、与解析长度一致且不得与分块编码并存。

正常 SSE 响应通过 HTTP chunked 分块发送给客户端。

上游 SSE 内容按照原始字节转发，包括 UTF-8 多字节字符、换行符、注释、事件字段和工具调用数据。

HTTP 传输分块边界可以变化。

网关维护有界事件观察器。观察器忽略流首 UTF-8 BOM，支持跨块 CR、LF、CRLF 和多行 `data`。JSON 结束事件须携带合法对象，显式事件名与给出的顶层 `type` 须一致。超过 64 KiB 时增量检查 JSON 结构，只保留分类所需字段。`[DONE]` 可单独结束数据流。

识别的结束事件包括：

```text
response.completed
response.failed
response.incomplete
error
[DONE]
```

结束事件损坏、缺失或冲突，定长响应不足，分块正文或 trailer 结束空行截断，均记为 `UNKNOWN`。已开始的下游流直接关闭，不补发 HTTP 结束块。

已经交付给客户端的原始 SSE 字节保持不变。

网关不会补造完成事件，也不会自动续接其他站点。

### 请求头与凭据隔离

网关重新构造上下游请求头。

上游认证信息始终从当前站点的 `api_key_env` 对应环境变量读取。

客户端传入的认证头、Cookie、代理认证头、站点选择头以及其他自定义头不会直接复制给上游。

上游返回的 Cookie、自定义连接头和其他 hop-by-hop 头也不会直接复制给客户端。

非成功 HTTP 响应保留上游 HTTP 状态码，响应体转换为白名单错误分类。

网关不会直接返回上游原始错误文本。

### 故障转移

网关将请求过程划分为不同阶段。

| 阶段 | 行为 |
|---|---|
| 尚未选择站点 | 跳过没有资格、缺少凭据、已熔断或并发已满的候选站 |
| DNS 或连接建立失败 | 未固定站点的请求可以尝试下一个候选站 |
| TLS 证书验证失败 | 停止当前请求并暂停该站 |
| 已进入 HTTP 请求发送阶段 | 禁止重放 |
| 已收到 HTTP 状态码 | 按响应规则处理，不重放 |
| 已开始发送 SSE | 保留已交付内容，不重放 |
| 上游断流或结果无法确认 | 记录 `UNKNOWN` |
| 客户端取消 | 关闭当前上游连接并释放资源 |

`UNKNOWN` 表示网关无法确认上游是否已经处理请求。

遇到此状态时，应先核对实际会话和费用记录。

### 错误分类

结构化的 `error.code` 和 `error.type` 优先于 HTTP 状态码。

只有预定义错误标识会进入日志和网关生成的错误响应。

| HTTP 状态或事件 | 分类示例 |
|---|---|
| 400 | `bad_request` |
| 401 | `invalid_key` |
| 403 | `forbidden` |
| 403 且结构化字段明确限制客户端 | `client_not_allowed` |
| 404 | `not_found` |
| 429 | `rate_limited` |
| 429 且明确余额不足 | `insufficient_quota` |
| 502 | `bad_gateway` |
| 503 | `unavailable` |
| 504 | `gateway_timeout` |
| 上游返回无效成功响应 | `bad_stream` |
| 请求发送后发生不确定故障 | `UNKNOWN` |
| 客户端取消 | `client_gone` |

错误消息中的自然语言不会被当作高可信结构化分类依据。

### 并发与熔断

每个站点有独立的并发信号量。

所有站点共同使用一个全局并发上限。

达到并发上限时，新请求可能收到 HTTP 503。

熔断器具有三种状态。

| 状态 | 行为 |
|---|---|
| `CLOSED` | 正常接受请求 |
| `OPEN` | 暂停接受请求 |
| `HALF_OPEN` | 仅允许一个恢复请求 |

默认连续三次暂时性故障后进入 `OPEN`。

冷却时间结束后，由下一次实际请求尝试恢复。

恢复成功后重新进入 `CLOSED`。

401、403、明确的客户端限制、余额不足和 TLS 证书错误会暂停对应站点。检查并修复问题后重启网关恢复。

429 会立即触发冷却。

上游连接建立后，网关监视下游断开，包括等待响应头和静默 SSE 期间。客户端关闭写方向也按取消处理，不支持 TCP 半关闭。取消记为 `client_gone`，取消本身不增加上游故障计数。

当前并发限制和熔断状态保存在单个网关进程内。

### 新会话选站

指定逻辑模型名获取推荐站点。

```bash
python3 -m relay_manager recommend coding
```

指定监控数据库。

```bash
python3 -m relay_manager recommend coding \
  --db relay_beacon.sqlite3
```

推荐命令只读访问监控数据库，不触发新的网络探测。

选站过程按以下顺序执行。

1. 排除 `monitor_only`。
2. 排除不存在明确模型映射的站点。
3. 排除缺少有效 Key 环境变量的站点。
4. 同时匹配站名和规范化 endpoint。
5. 读取最近一次监控记录。
6. 最近 15 分钟内为 `down`、无目录、目录为空或缺少目标模型的站点不参与推荐。
7. 其余站点按近期 `healthy`、未知、近期 `degraded` 的顺序推荐。
8. 相同优先级使用原有配置顺序。

超过 15 分钟的记录按未知状态处理。

没有候选站时输出 `no_candidate` 并返回退出码 2。

推荐命令不读取其他进程内的实时熔断和并发状态。网关会在实际请求到达时再次检查。

### Codex Profile

生成指定逻辑模型对应的独立 profile。

```bash
python3 -m relay_manager profiles coding
```

默认输出目录为 `CODEX_HOME`，未设置时使用 `~/.codex`。

也可以指定独立目录。

```bash
python3 -m relay_manager profiles coding \
  --dir ~/.codex
```

每个拥有转发资格和目标模型映射的站点生成一个配置文件。

例如：

```text
~/.codex/
├── config.toml
├── relay-relay-a.config.toml
└── relay-relay-b.config.toml
```

生成器会拒绝覆盖没有管理标记的已有文件。

原有全局 `config.toml` 保持不变。

示例生成结果。

```toml
# Generated by relay_manager
model = "coding"
model_provider = "relay-relay-a"

[model_providers."relay-relay-a"]
name = "relay-a"
base_url = "http://127.0.0.1:8765/v1"
env_key = "RELAY_LOCAL_TOKEN"
wire_api = "responses"
http_headers = { "X-Relay-Site" = "relay-a" }
supports_websockets = false
request_max_retries = 0
stream_max_retries = 0

[shell_environment_policy]
exclude = ["PIRTEN_API_KEY", "RELAY_A_API_KEY", "RELAY_LOCAL_TOKEN"]
```

`X-Relay-Site` 将当前会话固定到对应站点。

指定站点不可用时，网关返回错误，不会将当前会话移交给其他站点。

`previous_response_id` 或 `conversation` 非 null，或 `input` 数组含 `type` 为 `item_reference` 的项时，必须指定 `X-Relay-Site`，否则返回 400 `site_required`。

### Codex 凭据环境

网关进程和 Codex 进程应使用独立的凭据环境。

网关进程使用真实上游 Key。

升级后重新生成 profile。启用本地认证时，`env_key` 直接引用 `local_token_env` 指定的环境变量。

例如，对于示例中的 `relay-a`：

```bash
(
  export RELAY_LOCAL_TOKEN="${RELAY_LOCAL_TOKEN:?Missing local token}"
  unset RELAY_A_API_KEY PIRTEN_API_KEY
  exec codex --profile relay-relay-a
)
```

该命令只在子 shell 内修改变量，不影响已经运行的网关进程。

如果还有其他站点的真实 Key 环境变量，应同时从 Codex 子进程环境中移除。

关闭本地认证时，在 Codex 环境中给生成的 `env_key` 提供无敏感信息的占位值。默认变量名为 `RELAY_LOCAL_PLACEHOLDER`，与上游变量重名时自动追加下划线。

不要把所有真实上游 Key 注入 Codex。

`[shell_environment_policy]` 用于限制派生 shell 的环境变量继承。它不能替代启动进程时的凭据隔离。

使用前请确认本机 Codex 版本支持独立的 `<name>.config.toml` 文件，检查受信任项目中的 `.codex/config.toml` 是否覆盖模型提供者、地址或重试参数。

### 日志

网关使用白名单格式记录请求结果。

示例：

```text
site=relay-a status=200 result=ok
site=relay-a status=403 result=client_not_allowed
site=relay-a status=429 result=rate_limited
site=relay-a status=200 result=UNKNOWN
```

日志不会主动记录以下内容。

- API Key。
- 本地认证 token。
- Authorization 请求头。
- 提示词和输入内容。
- 模型输出。
- SSE 原始数据。
- 上游原始错误消息。
- 完整客户端请求行。

当没有取得上游 HTTP 状态码时，日志中的 `status` 为 0。

### 退出码

| 退出码 | 含义 |
|---|---|
| 0 | 命令成功 |
| 2 | 无符合条件的候选站或命令参数错误 |
| 3 | 配置、文件、数据库或启动错误 |
| 130 | 用户中断 |

### 离线测试

运行完整测试：

```bash
python3 -B -W error::ResourceWarning \
  -m unittest discover -s tests -v
```

单独运行反代测试：

```bash
python3 -B -W error::ResourceWarning \
  -m unittest tests.test_manager -v
```

单独运行假上游集成测试：

```bash
python3 -B -W error::ResourceWarning \
  -m unittest tests.test_manager.Integration -v
```

测试服务器只监听本机随机端口，凭据使用运行时生成的测试值。

不需要真实上游 Key，也不访问真实中转站。

### 安全边界

本地网关面向单机、受信任的个人开发环境。

- 禁止将监听端口直接暴露到公网。
- 推荐启用独立的本地认证 token。
- 明确确认每个站点的转发授权。
- 转发授权与监控授权分别管理。
- 网关会在内存中接触请求和响应内容。
- 网关的零重放保证只覆盖当前网关实现。
- Codex、SDK 和其他客户端可能具有独立重试行为。
- 熔断与并发限制不跨多个网关进程共享。
- socket 超时属于单次阻塞操作超时，不能代表请求总耗时上限。
- 配置文件、数据库和 profile 目录应属于可信本地用户。

已经确认的永久错误即使来自冷却前的请求，或随后传输中断，仍会暂停该站直到重启。传输日志可以同时显示 `UNKNOWN` 或 `client_gone`。

## 三合一：面板 / 转发 / 用量账本

- 面板：`python3 -m relay_manager panel` 后打开 http://127.0.0.1:8766/ （只读，展示已保存快照与用量，不触发探测；另有 /api/status、/api/sites、/api/usage）。
- 用量：`python3 -m relay_manager usage --by day`（或 `--by model`）。serve/panel/usage 默认共用 relay_usage.sqlite3，改路径时三者指定相同的 --usage-db。账本只统计已知 token，未知与零分开，不能直接作结算依据。
- OpenHands 转发：配置示例指向 https://llm-proxy.app.all-hands.dev/v1，Key 从 OPENHANDS_API_KEY 读取，示例默认 monitor_only、forwarding_allowed: false。启用前须确认授权来源、核验时间、允许模型与映射，再改 forwarding_allowed。

## Identity verification risk grading

Availability, identity verification, and trusted-pool admission are independent.
`system_fingerprint` is optional telemetry, not model identity proof; its
absence or change alone is not an anomaly. Providers that disable standard
APIs, restrict clients, offer no independent verification, yet claim a
specific official model are graded CRITICAL / `verification_obstruction`,
marked `identity_unverified`, kept out of the trusted pool, and monitored
passively (B channel: no forwarding, no client spoofing). This is risk
control, not proof of a fake model (`confirmed_fake` stays false without
direct evidence). See `relay_manager/risk.py`.
