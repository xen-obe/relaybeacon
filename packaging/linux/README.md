# Relay Beacon · Linux 快速开始

本说明对应 **1.0.0**，本副本仍须完成回归及各平台复验。
拿到与 `uname -m` 匹配的 Linux 压缩包后，解压到自己的可写目录。无需安装 Python、PyInstaller 或 FUSE。
运行时版本与项目元数据均为 1.0.0；版本一致不代表已完成发布验收。

```sh
tar -xzf "relay-beacon-linux-$(uname -m).tar.gz"
cd "relay-beacon-linux-$(uname -m)"
./relay-beacon
```

也可在支持直接运行可执行文件的桌面上双击 `relay-beacon`。无参数启动会在程序所在目录读取配置，并尝试用默认浏览器打开 <http://127.0.0.1:8766/>。若没有自动打开，请手动访问。面板只读，不触发探测；无历史数据时状态为 `unknown`。

关闭网页不会停止服务。终端启动时按 `Ctrl+C` 停止；双击启动时可用系统监视器结束 `relay-beacon`。若文件失去执行权限，运行 `chmod +x relay-beacon`。端口被占用时，运行 `./relay-beacon panel --port 8767`，手动打开终端显示的地址。

## 配置与命令

首次启动面板会从示例创建缺失的配置，不覆盖已有文件，默认不主动探测、不转发。默认数据目录是程序目录；不可写时回退到 `~/.relay-beacon`。需要自定义时，编辑启动时提示的数据目录中的配置并重启。也可以在可写的解压目录手动初始化：

```sh
cp -n config.example.json config.json
cp -n config.manager.example.json config.manager.json
chmod 600 config.json config.manager.json
```

只在配置中填写环境变量名（如 `RELAY_A_API_KEY`），不要写入真实 Key。需要凭据时，在已设置对应环境变量的终端中启动。启用出站还需要明确授权和相应策略。升级前备份自定义配置和 SQLite 数据库。

默认读取 `config.json` 和 `config.manager.json`，后者缺失时兼容 `config.local.json`。显式指定的相对路径以终端当前目录为准。请先进入解压目录：

```sh
./relay-beacon --help
./relay-beacon --version
./relay-beacon status
./relay-beacon --json check --no-save
./relay-beacon usage
./relay-beacon experiments list --json
./relay-beacon experiments review 实验报告.json --json
./relay-beacon experiments summary 实验报告.json --format json
./relay-beacon --config config.json --manager config.manager.json panel
./relay-beacon report 实验报告.json --format text
```

`manager --help` 和 `beacon --help` 展示原模块选项；帮助中的 `python3 -m relay_manager` 和 `python3 -m relay_beacon` 分别替换为 `./relay-beacon manager` 和 `./relay-beacon beacon` 即可。全局选项放在子命令前。

若遇到 `GLIBC_... not found`，请使用适配该系统的构建。单文件程序启动时需在临时目录解包并加载动态库；若临时目录禁止执行，可将 `TMPDIR` 指向个人私有、允许执行的本地目录后再启动。

`report` 离线读取已有报告，支持 `text`、`html`、`summary`，保留 `verdict_at_time`，
不重新采集或判定。实验只输出 `FALSIFIED`、`NOT_FALSIFIED`、`INCONCLUSIVE`、`NOT_RUN`。
本次未发现反证不能证明模型身份。`experiments` 提供只读目录、已有报告的离线复核及汇总；
复核单独返回结果，原文件和 `verdict_at_time` 不变。缺少原版规则或证据时只表示无法复核。
`check` 是监控命令，不会运行新实验。

## 从源码构建

需要 Linux、Python 3.11+ 和已安装的 PyInstaller 6.x；构建脚本不下载依赖。
在仓库根目录运行：

```sh
PYTHON=python3 bash packaging/linux/build-linux.sh
python3 packaging/smoke.py "dist/relay-beacon-linux-$(uname -m).tar.gz" --expected-version 1.0.0
cd dist
sha256sum -c "relay-beacon-linux-$(uname -m).tar.gz.sha256"
```

可用 `DIST_DIR` 指定输出目录。冒烟脚本解压实际压缩包，在带空格的干净目录中运行，
检查禁探测状态、用量、离线报告和实验只读入口，再访问回环面板并检查重启保留配置。
还用临时合成标记检查跨文件复核的凭据保护；含凭据的元数据须整批拒绝且不回显。
禁止套接字的环境可用 `--skip-panel` 完成其余检查；输出会明确标记面板未测。
桌面工作流每次构建前都核对包元数据与运行时版本；在 tag 上运行时还核对 tag。
冒烟会读取包内真实运行时版本，`--expected-version` 不符时失败；省略该参数只显示版本，不能算版本验收。
它还检查非法当前判定和历史判定被整批拒绝、无部分报告输出且原文件不变。
用构建时的 Python 和 PyInstaller 另跑包内验收：

```sh
python3 -B packaging/audit_bundle.py "dist/relay-beacon-linux-$(uname -m).tar.gz" \
  --evidence-dir /tmp/relay-beacon-bundle-audit
```

证据目录须尚不存在。脚本核对发行文件、全部应用模块和启动器是否来自当前源码，
再从实际包提取应用代码，检查三条归档阻塞：凭据对象／列表／JSON 字符串经骨架和风险输出，
无足够证据（包括 403、缺 usage、任意文本或空壳）的决定性归档，
以及 claim／protocol／conditions 换绑后直接归档仍继承旧判定。
换绑验收还实际执行“全新构造自定义记录 → `to_dict()` → 同时修改 claim 和 conditions
→ 再全新构造”，不使用 `replace()` 或原对象的私有绑定。未知规范的决定性记录须拒绝
或降级；只将当前判定降为 INCONCLUSIVE、继续输出决定性历史仍会失败。
降级结果也须保留全部交换字段，丢弃字段记为验收错误。
未经构造器的交换字典另走各库出口，防止前置拒绝掩盖归档旁路；Responses、目录、
参数和 SSE 的正式采集原件有独立往返正对照，并检查单字段换绑与未知规则版本。
风险评估接口和风险归档接口分别调用，不能只在归档包装层拦截后便计为全部通过。
沿用 B1／B3／B4 分类并保留既有 B2 身份回归；四态正对照、原件和历史须保持。
当前为 INCONCLUSIVE 也不能掩盖决定性的 verdict_at_time；归档不能改写历史来通过检查。
完整窗口、比例、账单和流位置材料有决定性正对照，复核降级不代替直接归档校验。
此处用宿主 Python 执行包内代码，不等同于实际程序命令或面板 HTTP 测试。
已知反例仍被接受或验收自身出错时返回非零。工作流在此项和冒烟均通过后才上传。
这些有限检查不证明模型身份，也不核实报告来源或授权。
手动运行只生成待复验产物，不发布 Release。归档名不含版本号，本地构建成功也不表示
已完成 1.0.0 发布验收。
