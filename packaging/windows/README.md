# Relay Beacon · Windows

本说明对应 **1.0.0**，Windows 构建和运行须在 Windows 上另行复验。
运行时版本与项目元数据均为 1.0.0；版本一致不代表已完成发布验收。

完整解压 `relay-beacon-windows-x64.zip`，进入其中的目录，双击 `relay-beacon.exe`。
无需安装 Python。程序尝试打开本机只读面板 <http://127.0.0.1:8766/>。
关闭网页不会停止程序；在终端按 `Ctrl+C`，或在任务管理器结束程序。

首次打开面板时，程序从示例创建缺失的 `config.json` 和 `config.manager.json`，
不覆盖已有配置。默认数据目录是程序目录；不可写时回退到用户目录下的 `.relay-beacon`。
只在配置中填写 Key 的环境变量名，不要写密钥值。默认不探测、不转发。
Windows 不支持此程序所需的 POSIX 出站锁，启动器会拒绝 `--policy`。

在 PowerShell 中可运行：

```powershell
.\relay-beacon.exe --help
.\relay-beacon.exe --version
.\relay-beacon.exe --json check --no-save
.\relay-beacon.exe status
.\relay-beacon.exe usage
.\relay-beacon.exe experiments list --json
.\relay-beacon.exe experiments review .\实验报告.json --json
.\relay-beacon.exe experiments summary .\实验报告.json --format json
.\relay-beacon.exe panel --port 8767
.\relay-beacon.exe report .\实验报告.json --format text
```

`report` 离线读取已有实验报告，也支持 `--format html` 和 `--format summary`。
它保留 `verdict_at_time`，不重新采集或判定。实验只有 `FALSIFIED`、`NOT_FALSIFIED`、
`INCONCLUSIVE`、`NOT_RUN` 四态。本次未发现反证不能证明模型身份。
`experiments` 提供只读目录、已有报告的离线复核及汇总。复核单独返回结果，
原文件和 `verdict_at_time` 不变；缺少原版规则或证据时只表示无法复核。
`check` 是原有监控命令，不会运行新实验。

构建需要 Windows x64、Python 3.11+ 和已安装的 PyInstaller 6.x。
在仓库根目录运行 `packaging/windows/build-windows.ps1`，然后运行
`python packaging/smoke.py dist/relay-beacon-windows-x64.zip --expected-version 1.0.0`。
构建脚本不下载依赖；运行包无需第三方 Python 依赖。可用 `PYTHON` 和 `DIST_DIR` 指定
构建解释器及输出目录。旁边的 `.sha256` 文件记录压缩包摘要。
冒烟还用临时合成标记检查跨文件复核的凭据保护；含凭据的元数据须整批拒绝且不回显。
桌面工作流每次构建前都核对包元数据与运行时版本；在 tag 上运行时还核对 tag。
冒烟会读取包内真实运行时版本，`--expected-version` 不符时失败；省略该参数只显示版本，不能算版本验收。
它还检查非法当前判定和历史判定被整批拒绝、无部分报告输出且原文件不变。
使用构建时的 Python 和 PyInstaller 运行包内内容与三条归档阻塞验收：

```powershell
python -B packaging/audit_bundle.py dist/relay-beacon-windows-x64.zip `
  --evidence-dir "$env:TEMP\relay-beacon-bundle-audit"
```

证据目录须尚不存在。此项从实际包提取应用代码，由宿主 Python 检查凭据对象／列表／
JSON 字符串输出、无足够证据（包括 403、缺 usage、任意文本或空壳）的决定性归档，
以及 claim／protocol／conditions 换绑继承旧判定。风险评估和风险归档接口分别检查。
换绑验收包含自定义记录全新构造、`to_dict()`、修改 claim／conditions 后再次全新构造，
以及未经构造器的交换字典直接归档；不依赖原对象的私有绑定。未知规范的决定性记录
须拒绝或降级，当前证据不足也不能掩盖决定性的历史。Responses、目录、参数和 SSE
另有正式采集器往返正对照、单字段换绑及未知规则版本检查。
降级结果也须保留全部交换字段，丢弃字段记为验收错误。
沿用 B1／B3／B4 分类并保留既有 B2 身份回归、四态正对照和决定性历史检查；
复核降级不代替直接归档校验，也不能改写 verdict_at_time 来通过检查。
它核对发行文件、全部应用代码和启动器，不替代 EXE 命令或真实面板验收。
已知反例仍被接受或验收自身出错时返回非零；工作流在此项和冒烟通过后才上传。
有限检查不能证明模型身份、报告来源或授权。
手动运行只生成待复验产物，不发布 Release。归档名不含版本号，本地构建成功也不表示
已完成 1.0.0 发布验收。
