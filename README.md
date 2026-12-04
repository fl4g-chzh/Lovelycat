# LovelyHashcat

面向 Windows 的 Rust/Tauri 密码恢复与取证工作台。LovelyHashcat 自行实现哈希识别与预检、Hashcat / John the Ripper 调度、会话管理和结果处理。Hashcat 与 John 作为本地引擎运行。

## 主要功能

- **Hashcat v8 适配**。根据已配置的引擎加载算法列表，兼容 v8 迁移的模式编号与哈希配方。工作区按所选模式显示参数，支持 PCFG、替换表、Feed 插件和掩码内嵌词表。
- **复合凭据**。KeePass 支持口令、口令加一个 keyfile、仅 keyfile。VeraCrypt 支持口令加一个或多个 keyfile，并可配置 PIM 范围。依赖设备或账户的场景需要对应材料，例如 KeePass 的 Windows 账户保护和 YubiKey 挑战响应。
- **直接输入与文件引导**。粘贴多行哈希、从文件提取哈希，或先在 Excel、CSV 等文件里搜索已有线索。
- **字典规则与取证**。预览和导出字典变形结果；只读查看磁盘镜像分区，并可使用已知凭据导出已识别的加密卷。

## 启动

启动构建生成的 `hashcat-gui-rs.exe`。也可将它复制到便携目录并命名为 `LovelyHashcat.exe`。程序读取同目录的 `hashcat-gui-config.json`，首次使用可打开“配置”选择 Hashcat 和 John 的目录或可执行文件。

启动后默认打开引导页的“直接输入哈希”。粘贴一条或多条哈希，点击“载入到工作区”或按 Ctrl+Enter；无需选择文件或先搜关键词。原样保留行、用户名和格式前缀，不自动猜算法或启动任务。在工作区按名称或编号选择算法，带用户名的输入按需勾选“哈希带用户名”，再点击“按所选模式载入”进行预检。也可以从工作区导入 UTF-8 哈希文本。底部“结果”对应本次任务，“历史密码”读取已配置引擎的历史记录。

如果拿到的是文件而不是哈希，切换到“文件线索搜索”，或直接将文件拖到引导页。输入关键词或已知候选文本（每行一个）后点击搜索。支持 TXT、CSV、TSV、XLS、XLSX 和 XLSM；命中时显示文本行号或工作表单元格和片段。CSV 本身没有打开密码，Excel 工作表编辑保护也不等于文件加密；这里查找的是已有文本，不是验证或解密密码。

无命中且所有文件都已查完或识别为加密时，会将当前选中的文件路径带入工作区；读取出错、格式不支持、超时或扫描不完整则留在引导页说明原因。可手动选择“用于工作区”，需要提取时再点击“提取哈希”。引导页不会自动启动 Hashcat 或 John。

顶部“配置”页集中管理原高级选项，包括会话与性能、工具路径、密码反查和恢复后操作。切换页面会保留当前填写的参数。“保存配置”保存引擎路径、工作负载与内核设置，其他选项用于当前任务。

可将资源管理器中的文件或文件夹拖到对应路径框。规则文件支持一次拖入多项并去重。要复制到 Windows 剪贴板，将文件拖到底栏的“复制文件路径”，多条路径按行排列。在磁盘取证页，拖入镜像会直接开始只读分析。

## 字典变形

在右侧选择“字典 (0)”和字典文件，然后在“字典变形（Hashcat 规则）”中选一项并点击“添加”。列表来自当前引擎的 `rules` 目录，也可以添加自己的 `.rule` 文件。留空时使用原字典；点击“仅生成命令”可核对每个规则文件对应的 `-r` 参数。

例如，`leetspeak.rule` 可将 `hello` 变形为 `hell0`。多个规则文件默认按列表顺序组合。若要让每个文件单独作用于原词，Hashcat v8 可勾选“各文件的规则分别应用”。这些规则用于 Hashcat 引擎。

“字符变形预览”支持数字、大小写字母、空格和 ASCII 标点。选择单个字符，或选择“整组字符”把整组作为一个样本；也可手动输入词语和其他符号。预览显示当前样本的一部分或全部结果，达到显示上限时会标明。空格结果用 `␠` 标出。

点击“官方手册”可打开独立的规则说明窗口，查看中文入门、示例和官方原文入口。要保存完整字典，请在字典框选择源文件，确认规则顺序和“分别应用”的设置，再点击“变形字典另存为…”。导出按引擎实际输出写入文件，保留重复行，并显示行数与字节数。

## 磁盘取证

打开“磁盘取证”，选择或拖入 RAW、DD、IMG、E01、VHD 或 VHDX 镜像即可只读查看分区偏移、大小和加密类型。分段 E01 的各段应放在同一目录，并选择首段。VHD 和 VHDX 需要独立镜像，差分盘请先在副本上合并。

选中识别出的 BitLocker 或 LUKS 卷，输入已知口令，或为 BitLocker 选择 48 位恢复密钥，即可将解密卷另存为新的 RAW 文件。导出完成前请保持窗口开启。

磁盘取证和文件线索搜索使用便携 Python 运行时。在 EXE 同目录放置 Lovelycat 的 `Lovelycat\resources\forensics-v1`，保留 `python.exe`、`packages`、运行库和许可文件。取证组件单独获取，这两个入口可独立于 Hashcat 和 John 使用。

## 构建与验证

在 Windows 上安装 Rust MSVC 工具链、Visual Studio C++ 构建工具和 Windows SDK。在仓库根目录运行 `cargo build --release --locked`，构建产物为 `target\release\hashcat-gui-rs.exe`。运行程序需要 Microsoft Edge WebView2 Runtime。

```powershell
cargo build --release --locked
cargo test --locked --no-default-features --lib
node --test tests/frontend-v8.test.cjs
```

前端测试从 `engines\hashcat-8.0.0` 读取官方模式迁移表。引擎放在其他位置时，设置 `HASHCAT_V8_DIR` 为对应目录。

7z 提取优先查找 John 目录中的 `7z2hashcat64-2.0.exe`，也支持 John 的 `7z2john` 转换器。若要嵌入独立的 7z 转换器，可从 [7z2hashcat 2.0](https://github.com/philsmd/7z2hashcat/releases/tag/2.0) 下载 Windows 64 位版本，解压到 `src-tauri\res\7z2hashcat\7z2hashcat64-2.0.exe` 再构建。随源码提供的 `xlrd` 及许可证位于 `src-tauri\vendor`。

带本地样本运行 John 集成测试时，设置 `HASHCAT_GUI_TEST_JOHN_DIR` 并将样本放在 `.test-fixtures`。带 RAR 往返测试时，可通过 `HASHCAT_GUI_TEST_RAR` 指定 `Rar.exe`。

使用实际引擎检查打包后的界面：

```powershell
node tests/lovely-layout.cjs '.\engines\hashcat-8.0.0' --appearance-only
```

## 致谢

猫耳窗口、配色和图标参考并沿用 [LovelyTeams/Lovelycat](https://github.com/LovelyTeams/Lovelycat) 的界面设计与素材。根目录 `assets` 保留构建使用的图标。感谢 Hashcat、John the Ripper 及取证组件的作者。
