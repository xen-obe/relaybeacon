# 变更记录

## 1.0.0（2026-12-31）

- 定位统一为实验证伪、从不验真。判定只有 `FALSIFIED`、`NOT_FALSIFIED`、`INCONCLUSIVE`、`NOT_RUN`；受阻不等于造假，未发现反证不能证明声明成立、模型身份或上游来源。
- 实验记录固定为 `claim`、`experiment_id`、`protocol`、`conditions`、`request_hash`、`response_hash`、`observed_result`、`verdict`、`limitations`、`timestamp`、`rule_version`。报告另保留 `verdict_at_time`，复核独立返回，不改原判、时间或规则版本。禁止验真出口、旧评分映射身份结论和无证据归档决定性判定。
- 合入最小 Responses、六类 Token/用量、目录与调用、参数/SSE、跨请求一致性、三类随机题和离线 CSV/JSON 账单对账。协议和六条 Token 规则核对原声明；目录 `catalog-v11`、参数/SSE `params-sse/9`、一致性 `7` 收紧混合输出及权限、限流、服务错误的处理。参数只有对照时记证据不足，SSE 无样本时不记录待用请求摘要。
- 两个 CLI 接入只读 `experiments list/review/summary`，列出 16 项实验并区分原版规则复核、报告一致性检查和暂无离线规则。本地面板从启动参数 `--experiment-report` 读取固定报告集合，展示四态和独立复核，不执行实验、修改配置或授予出站权限。
- 报告支持 JSON、四段文本、单条 HTML 和四态汇总。导入不读取环境或重判；输出过滤已知凭据，编号、规程、时间、摘要和规则版本冲突时拒绝输出。JSON 导出与风险归档检查最低证据；仍有声明改写、凭据别名、CLI 跨报告输出和跨模块接受门槛缺口，见[当前限制](docs/falsification.md#当前限制与复现范围)。
- Android 手动实验迁到 Token 加和四态，原报告、复核和旧评分历史分开保存；旧评分停止写入且不转成实验判定。Keystore 密文仍写入 SQLite，不满足只保存环境变量名、不落 Key 的要求，仍属发版阻塞。
- 桌面启动器收集实验模块并提供 `report` 入口。压缩包冒烟检查禁探测、只读状态、空账本、报告及面板起停；禁止套接字时的 `--skip-panel` 明确报告面板未测，不替代完整验收。
- 补齐[打包与验收](docs/packaging.md)、源码归档及可运行的离线示例；指南、设计与证伪规程按当前接线整理。保留 Python 3.11+、标准库、无第三方运行依赖及个人低并发单机定位。Key 值只由进程环境提供，配置只写变量名。

首个正式发布。Windows、Linux 与 Android 包随 Release 提供。已知限制：全量 CI 回归仍有既有失败待修，Android 凭据存储等阻塞项见 docs/falsification.md 当前限制。应用版本、规则版本、数据库版本和授权格式分别维护。

## 先前未发布改动

- 增加 Windows、Linux 和 Android 下载入口、桌面面板快速开始及打包说明；完整操作文档拆到 `docs/guide.md`。

## 2026-12-27

- P0 硬化（2126530）：双通道零出站、发送许可锁、请求级幂等、账本写失败恢复和未发送占位结清；访问限制与身份结论分开。
- 当时记录的测试为 144 项、142 项通过，另有两个 `client_gone` 子用例失败。此为历史结果，不代表当前合并版的测试数量或验收结论。
