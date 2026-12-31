# 打包与验收

本文对应 **1.0.0**。先区分源码、Python 包和桌面发行包，再选择运行方式。个人低并发、单机使用的定位不变；实验只做证伪，打包、导出或冒烟通过都不能证明模型身份。

<a id="未发布状态"></a>

## 本副本验收状态

`pyproject.toml`、`relay_beacon.__version__` 与 Android `versionName` 均为 1.0.0。旧版文档中的 0.4.0 目标和 0.3.0 运行时说明已不适用。部分 CLI／面板测试仍硬编码 0.4.0，不能据此把运行时降回旧版本。版本一致不代表本副本回归及各平台验收已经通过。应用版本、各实验的 `rule_version`、数据库版本和授权格式分别维护。

整合后已接入两个 CLI 的只读实验目录、复核和汇总，以及面板的固定报告集合。Android 也已迁移四态实验和独立复核；“所有实验尚未接入 CLI 或面板”“Android 仍在生成旧综合评分”已不符合现状。桌面仍没有生产实验发送器、通用调度器或统一实验数据库。

以下问题仍须由对应代码分工处理。文档只说明现状，不放宽证伪契约。

| 发版阻塞 | 当前影响 |
| --- | --- |
| 旧版本测试期望未迁移 | 包元数据、运行时与 Android versionName 均为 1.0.0；部分 CLI／面板用例仍硬编码 0.4.0，须按版本契约复查 |
| 无证据原报告仍能进入骨架 | 直接构造缺摘要、空观察的决定性记录仍可 JSON 往返；报告导出和风险层的额外检查不能覆盖所有入口 |
| 声明与凭据输出边界 | 通用报告仍可改写 `claim` 后保留决定性判定，部分凭据别名和布尔标量未过滤；CLI 无显式可信名单时还会回显跨报告编号中的合成凭据 |
| 旧兼容入参仍存在 | `assess_provider()` 不再返回旧身份标签，但仍接收禁用的 `confirmed_fake` 并影响调用方风险 |
| 归档门槛不兼容 | 合法的单响应摘要 Token 记录、随机题和新版对账等仍被部分通用入口拒绝；对账读到本地快照、账单不可读时的 `NOT_RUN` 仍与骨架冲突 |
| Android staging 导入失败 | 遗留 `apk_questions` 仍引用已删除的 `apk_evidence.item`，实际隔离导入失败；四态迁移不等于包内模块已完整验收 |
| Android 凭据仍落盘 | Keystore 封装写入 SQLite 的 `key_ciphertext`，不满足只保存环境变量名的要求；不是本轮可发布的凭据方案 |
| 回归尚未通过 | 跨模块契约、部分旧 CLI/面板及风险/Android 夹具断言、版本和两个已知 `client_gone` 子用例仍需处理；套接字集成另需可监听的环境 |

对象型 `protocol` 在骨架与通用报告间的类型差异也值得修复。本轮完整回归中的定时预算和跨进程策略测试另有失败，须继续复验；不能仅凭发生超时就认定原因。不能为通过另一层校验补摘要、删题面、换声明、改历史判定或伪造授权。

## 三种交付方式

| 形式 | 运行要求 | 构建要求与边界 |
| --- | --- | --- |
| 源码目录或源码 ZIP | 本机 Python 3.11+，包含标准库 `sqlite3` | 可直接运行模块，无需 pip；ZIP 自身不携带 Python |
| Python wheel / sdist | 本机 Python 3.11+ | `pyproject.toml` 使用 `setuptools>=77.0.3`；构建依赖不同于应用运行依赖。本轮未构建 wheel/sdist |
| Windows / Linux 桌面压缩包 | 对应系统和架构，无需另装 Python | PyInstaller 6.x 是构建工具；程序和运行时一起冻结。两平台须各自在目标系统构建 |

应用 `dependencies = []`，桌面运行模块只用标准库及仓内模块。源码用法见[指南](guide.md#环境与路径)。已有[发布附件](https://github.com/xen-obe/relaybeacon/releases)和 [Android 构建工作流](https://github.com/xen-obe/relaybeacon/actions/workflows/android.yml)仅为下载入口；本轮未联网核对 1.0.0 的发布附件及其内容。Android 的 Kotlin、Gradle、Chaquopy 构建不属于桌面零运行依赖的承诺。

## 运行桌面包

完整解压对应系统、架构的压缩包到个人可写目录。Linux 打开 `relay-beacon`，Windows 打开 `relay-beacon.exe`；不要只搬走一个可执行文件而丢掉两份示例 JSON 和许可证。

无参数启动打开本地只读面板，默认地址为 <http://127.0.0.1:8766/>，有桌面环境时尝试打开浏览器。首次启动只创建缺失的 `config.json`、`config.manager.json`，已有配置不覆盖；默认不探测、不转发。无监控历史时显示 `unknown`，不是站点通过了实验。关闭网页不停止程序，终端中用 `Ctrl+C` 停止。

默认数据目录为程序目录，不可写时尝试回退到用户目录下的 `.relay-beacon`。源码默认使用当前目录。显式相对路径始终以当前工作目录为准；需要保留旧数据库时显式指定路径，升级前先作 SQLite 一致性备份。只读查询不迁移数据库或补写账本。

下表是启动程序后面的参数；Windows 和 Linux 使用同一组参数。主帮助尚未列出 `experiments`，可用 `manager --help` 或 `beacon --help` 查看模块的完整帮助。

| 参数 | 用途 |
| --- | --- |
| `--help` | 启动器帮助 |
| `--json check --no-save` | 默认配置下返回禁探测状态，不保存监控记录；换成已授权配置后仍可能有目录 GET |
| `status` | 当前配置的转发模式，不查询另一个网关进程 |
| `usage` | 只读已入账用量；可在命令后加 `--usage-db` |
| `experiments list --json` | 无需站点配置即可列目录，不运行实验 |
| `manager experiments review` | 后接实际报告文件路径和可选的 `--secret-env NAME`，按原版入口离线复核 |
| `beacon experiments summary` | 后接报告文件路径，按所载当前四态汇总 |
| `report` | 后接报告数组文件及 `--format text/html/summary`；单条 HTML 要求恰好一条记录 |
| `panel --port 8767` | 改用回环端口 8767；`--experiment-report` 可重复指定固定报告文件 |

完整报告生成与复核示例见[指南](guide.md#生成与复核报告)。报告保留 `verdict_at_time`，复核单独返回；启动器、面板或汇总均不授予出站权限。

在源码根目录可直接检查同一个启动器的命令分流，无需 PyInstaller。以下命令已在关闭网络的环境执行；它们不启动监听：

```bash
python3 -B -S packaging/launcher.py --help
python3 -B -S packaging/launcher.py --json check --no-save
python3 -B -S packaging/launcher.py status
python3 -B -S packaging/launcher.py manager experiments list --json
python3 -B -S packaging/launcher.py beacon experiments list --json
```

Windows 缺少出站策略所需的 POSIX 文件锁，支持本地只读、报告及离线分析；启动器拒绝通过 `--policy` 启用主动探测或转发。不要移除锁检查。面板只监听 `127.0.0.1`，没有 Key 编辑入口，不返回原始观察；页面访问边界见[面板说明](guide.md#本地只读面板)。

## 构建与压缩包冒烟

构建脚本要求预先具备目标平台的 Python 3.11+ 和 PyInstaller 6.x，不主动下载依赖。以下是现有脚本及所需步骤；本轮实际调用 Linux 构建脚本，在 `python3 -m PyInstaller --version` 处因缺少 PyInstaller 退出 1，未生成冻结包；没有联网安装构建工具，也没有 Windows 构建环境。

| 目标 | 构建步骤 | 输出 |
| --- | --- | --- |
| Linux 当前架构 | 在源码根目录执行 `PYTHON=python3 bash packaging/linux/build-linux.sh`；`DIST_DIR` 可指定输出目录 | `relay-beacon-linux-<架构>.tar.gz` 及同名 `.sha256` |
| Windows x64 | 在 Windows PowerShell 的源码根目录执行 `packaging/windows/build-windows.ps1`；可用 `PYTHON` 指定解释器，`DIST_DIR` 指定输出目录 | `relay-beacon-windows-x64.zip` 及同名 `.sha256` |

Linux 包不需要 FUSE；仍受构建机 glibc 和目标架构约束，不能把一次本机构建外推到其他发行版。Windows 单文件程序有引导和应用进程，冒烟脚本使用 `taskkill /T /F` 清理进程树并等待回收；本轮只用 mock 检查该分支，不能称 Windows 实测。

[压缩包冒烟脚本](../packaging/smoke.py)接收实际归档路径。完整模式会在带空格的全新目录解包，从空工作目录调用包内程序，检查禁探测、只读状态、空账本和离线报告，再实际监听回环 HTTP，停止并重启面板，核对已有配置没有被覆盖。使用 `python3 -B packaging/smoke.py`，后接实际压缩包路径；套接字受限时可追加 `--skip-panel`。

`--skip-panel` 仅完成其余检查，输出明确为 `panel: NOT RUN`，不证明 HTTP、浏览器或起停路径可用。CI 的[桌面构建工作流](../.github/workflows/release-packages.yml)保留完整模式；不能为绕开失败把 CI 也改成跳过面板。摘要校验只检查归档字节一致性，不证明来源、授权、模型身份或发布条件已满足。

## 源码归档

以下 Python 块在源码根目录运行，使用明确的目录和扩展名清单，将源码 ZIP、SHA-256 清单和解包目录写入新建的临时目录。它会实际解包，再从解包目录运行两个 CLI；不使用 Git 元数据，不访问站点。

清单包括桌面模块、测试、文档、打包脚本和测试需要的 Android 文件。明确排除 `.run`、本地配置、数据库、环境文件、构建产物和字节码；不把整个工作目录直接压缩。文件摘要用于本地核对，不赋予归档可信来源。

```python
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import mkdtemp
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

root = Path.cwd()
folder = Path(mkdtemp(prefix='relay-beacon-source-'))
archive = folder / 'relay-beacon-1.0.0-source.zip'
roots = (
    'relay_beacon', 'relay_manager', 'tests', 'packaging', 'docs',
    '.github/workflows', 'android/app/src/main', 'android/tests', 'android/smoke',
)
files = {
    Path(name) for name in (
        'README.md', 'CHANGELOG.md', 'LICENSE', '.gitignore', 'pyproject.toml',
        'config.example.json', 'config.manager.example.json', 'android/README.md',
        'android/build.gradle', 'android/settings.gradle',
        'android/gradle.properties', 'android/app/build.gradle',
    )
}
excluded = {'__pycache__', '.git', '.run', '.gradle', '.venv', 'build', 'dist'}
extensions = {
    '.py', '.md', '.sh', '.ps1', '.spec', '.yml', '.yaml', '.cjs', '.js',
    '.kt', '.xml', '.gradle', '.properties', '.png', '.svg', '.css', '.html',
}
for directory in roots:
    for path in (root / directory).rglob('*'):
        relative = path.relative_to(root)
        if excluded.intersection(relative.parts):
            continue
        if path.is_symlink():
            raise ValueError('源码清单不接受符号链接')
        if path.is_file() and path.suffix in extensions:
            files.add(relative)
with ZipFile(archive, 'w', compression=ZIP_DEFLATED) as output:
    for relative in sorted(files):
        path = root / relative
        if path.is_symlink() or not path.is_file():
            raise ValueError('源码清单文件缺失或为符号链接')
        item = ZipInfo(relative.as_posix(), date_time=(1980, 1, 1, 0, 0, 0))
        item.compress_type = ZIP_DEFLATED
        item.external_attr = 0o100644 << 16
        output.writestr(item, path.read_bytes())
digest = sha256(archive.read_bytes()).hexdigest()
(folder / (archive.name + '.sha256')).write_text(
    f'{digest}  {archive.name}\n', encoding='ascii',
)
unpacked = folder / 'unpacked'
with ZipFile(archive) as source:
    assert source.testzip() is None
    source.extractall(unpacked)
for module in ('relay_beacon', 'relay_manager'):
    result = subprocess.run(
        [sys.executable, '-B', '-S', '-m', module, 'experiments', 'list', '--json'],
        cwd=unpacked, capture_output=True, text=True, check=True,
    )
    assert len(json.loads(result.stdout)['experiments']) == 16
print(archive)
print(digest)
print('源码解包：两个 CLI 均列出 16 项实验；没有运行线上实验。')
```

这只是源码归档，不是冻结包、wheel 或 sdist。ZIP 内保留当前运行时 1.0.0 的真实文件；生成归档后仍须核对版本并复跑测试，版本一致不代表验收通过。手动维护清单时也须复查新增文件，不把允许的文件扩展名当成凭据过滤器；原始报文和 Key 本来就不应放在源码目录。

## 测试与验收范围

下列命令均从源码根目录执行。交互示例、CLI、面板 Handler、报告和压缩包辅助测试可在离线环境运行；其中面板相关检查使用内存请求和 mock，不是实际监听。

```bash
python3 -B -S -W error::ResourceWarning -m doctest -v docs/falsification.md
python3 -B -W error::ResourceWarning -m unittest -v tests.test_experiments_cli tests.test_experiments_panel tests.test_report
python3 -B -W error::ResourceWarning -m unittest discover -s packaging -p test_smoke.py -v
```

完整回归包含故意暴露整合缺口的契约断言和需要本地套接字的集成测试。保留失败，不删断言、不改两个已知 `client_gone` 子用例，也不把无法监听的用例算成行为已通过。

```bash
python3 -B -W error::ResourceWarning -m unittest discover -s tests -v
python3 -B -W error::ResourceWarning -m unittest discover -s android/tests -v
python3 -B -W error::ResourceWarning -m unittest discover -s android/smoke -v
```

本轮完整桌面回归为 867 项，`FAILED (failures=38, errors=47)`；其中 19 个错误是在套接字集成的 `setUp` 被拒绝，其他问题不能归入此类。Android 为 76 项、1 个 staging 导入失败；打包辅助 11 项、Android smoke 6 项均通过。两个已知 `client_gone` 子用例仍分别得到 `ok`、`invalid_key`，文件未改。报告专项 38 项和 159 个文档交互示例通过，不代表整仓已通过。

本轮实测在 Linux、Python 3.12.3 上进行，单元回归通过审计钩子拒绝 `socket.*`。文档示例只用内存、临时文件和合成环境值；面板命令仅以 mock 验证真实入口及参数分流。没有真实站点、真实账单或真实 Key 的检测，没有完成实际 HTTP 面板起停、Windows、冻结发行包、APK、设备或 Python 3.11 运行时验收。Python 3.11 语法检查不能替代该解释器实跑；其他分路过去的构建结果也不是本轮验收结果。
