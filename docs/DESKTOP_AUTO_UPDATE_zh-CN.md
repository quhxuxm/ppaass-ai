# Desktop Agent 自动更新操作步骤

本文给出用户执行更新和维护者发布更新的完整操作步骤。更新机制、环境变量、签名密钥和
安全边界见 [Desktop Agent 自动更新](DESKTOP_AUTO_UPDATE.md)。

## 1. 用户如何执行自动更新

### 1.1 使用自动安装（默认开启）

1. 启动 PPAASS Desktop Agent，并登录进入主界面。
2. 确认右上角「更多 → 软件更新」中的自动安装开关处于开启状态（默认开启）。
3. 保持应用运行。应用启动约 15 秒后首次检查更新，此后每 6 小时检查一次。
4. 发现更高版本且满足以下条件时，应用会自动下载并校验更新包，然后停止本机 Agent、
   安装更新并重启：
   - 已完成登录且主界面加载完成；
   - 本机 Agent 当前处于停止状态；
   - 配置没有未保存的更改；
   - 当前没有其他操作正在进行。
5. 更新完成后应用会重启，原本已停止的 Agent 不会自动重新启动，需要时手动启动即可。

如果 Agent 正在运行，自动安装会等待。可以在确认不影响当前连接后手动停止 Agent，
下一次状态轮询会自动触发安装；也可以直接使用手动安装。

### 1.2 手动检查和安装

1. 先保存当前配置，避免更新重启导致未保存的修改丢失。
2. 点击右上角「更多 → 软件更新」。
3. 点击「检查更新」，等待检查结果。
4. 如果显示发现新版本，点击「立即安装」。应用会先下载并校验更新包，确认成功后停止
   本机 Agent、安装并重启；重启后 Agent 保持停止状态。
5. 如果检查或安装失败，面板会保留错误信息，可以稍后重试。当前 Agent 和已保存配置
   不会因下载或校验失败而被删除。

### 1.3 稍后处理或关闭自动安装

- 点击更新横幅上的「稍后」只会隐藏当前应用会话的提示，下次启动或出现更高版本时会
  重新提示；不会跳过该版本，仍可在「软件更新」中手动安装。
- 关闭「自动安装」后，应用仍会定时检查并显示更新提示，但不会自动安装；可随时在
  「软件更新」中手动开启或安装。
- 如需暂时禁用当前进程的检查和更新命令，可在启动应用前设置环境变量
  `PPAASS_DESKTOP_UPDATE_DISABLED=1`。

## 2. 维护者如何发布自动更新

发布一个新的可自动更新版本按以下步骤执行。以下命令均在仓库根目录运行，并已封装为
[`scripts/desktop-agent-update-release.sh`](../scripts/desktop-agent-update-release.sh)
和
[`scripts/desktop-agent-update-verify.sh`](../scripts/desktop-agent-update-verify.sh)：

| 脚本命令 | 用途 |
| --- | --- |
| `scripts/desktop-agent-update-release.sh bump <version>` | 同步提升三处版本号并更新 `Cargo.lock` |
| `scripts/desktop-agent-update-release.sh check` | 执行版本、格式、测试、源码行数和 wasm 检查 |
| `scripts/desktop-agent-update-release.sh secret <key-file>` | 设置 GitHub Secret `TAURI_SIGNING_PRIVATE_KEY` |
| `scripts/desktop-agent-update-release.sh publish <version>` | 校验后创建并推送发布标签，触发工作流 |
| `scripts/desktop-agent-update-release.sh dispatch [ref]` | 手动触发发布工作流 |
| `scripts/desktop-agent-update-release.sh status <version>` | 查看工作流运行和 Release 草稿/资产状态 |
| `scripts/desktop-agent-update-verify.sh verify <version>` | 校验 `latest.json` 和各平台更新包链接 |

脚本需要 `bash`、`git`、`python3` 和 `cargo`；涉及 GitHub 的 `secret`、`publish --watch`、
`dispatch`、`status` 还需要已登录的 `gh`（先执行 `gh auth login`）。

### 2.1 一次性准备签名和仓库

1. 生成更新签名密钥（已有密钥时跳过，私钥不要提交到仓库）：

   ```bash
   cd desktop-agent-ui
   cargo tauri signer generate --ci -w ../ppaass-desktop-updater.key
   ```

2. 将私钥文件完整内容保存到 GitHub 仓库 Secret `TAURI_SIGNING_PRIVATE_KEY`。本项目
   生成密钥时不设置密码，因此不需要 `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`。

   ```bash
   ./scripts/desktop-agent-update-release.sh secret \
     /path/to/ppaass-desktop-updater.key
   ```

   脚本会检查私钥不在仓库目录内，并设置 GitHub Secret。等价的手工命令为
   `gh secret set TAURI_SIGNING_PRIVATE_KEY --repo quhxuxm/ppaass-ai < /path/to/ppaass-desktop-updater.key`；
   也可以在 GitHub 仓库页面进入 `Settings → Secrets and variables → Actions` 新建该
   Secret。私钥需要离线备份；丢失后旧客户端无法验证后续更新。

3. 将私钥对应的公钥写入
   `desktop-agent-ui/src-tauri/tauri.conf.json` 的 `plugins.updater.pubkey`。
4. 确认发布仓库可被客户端匿名读取，默认更新端点为
   `https://github.com/quhxuxm/ppaass-ai/releases/latest/download/latest.json`。
   如果仓库是私有的，需要将仓库改为公开，或把 `plugins.updater.endpoints` 改为自建
   的匿名可读更新服务地址（也可在运行客户端时用 `PPAASS_DESKTOP_UPDATE_ENDPOINT`
   覆盖）。

### 2.2 提升版本号

执行脚本自动同步提升版本号并更新 `Cargo.lock`（例如从 `0.1.5` 升到 `0.1.6`）：

```bash
./scripts/desktop-agent-update-release.sh bump 0.1.6
```

脚本会同时更新以下三处版本号，且要求新版本必须高于当前版本：

- `desktop-agent-ui/Cargo.toml`
- `desktop-agent-ui/src-tauri/Cargo.toml`
- `desktop-agent-ui/src-tauri/tauri.conf.json`

发布工作流会校验 `src-tauri/Cargo.toml` 与 `tauri.conf.json` 的版本一致，标签推送时
还会校验标签名与版本一致。

### 2.3 本地验证

在仓库根目录执行完整检查：

```bash
./scripts/desktop-agent-update-release.sh check
```

该命令依次执行版本一致性、`git diff --check`、源码行数检查、`cargo fmt`、单元/集成测试
和 wasm 目标检查（如不需要 wasm 检查可追加 `--skip-wasm`）。等价的单独命令为：

```bash
git diff --check
./scripts/check-source-line-limits.sh
cargo fmt --all -- --check
cargo test --locked -p desktop-agent-ui
cargo check --manifest-path desktop-agent-ui/Cargo.toml \
  --target wasm32-unknown-unknown
```

需要验证签名更新产物时，可在 `desktop-agent-ui` 目录执行（使用发布密钥）：

```bash
TAURI_SIGNING_PRIVATE_KEY="$(cat /path/to/ppaass-desktop-updater.key)" \
  cargo tauri build --config src-tauri/tauri.release.conf.json --bundles app
```

`tauri.release.conf.json` 只在发布构建时启用 updater 产物；普通 CI 的
`cargo tauri build` 不启用更新产物，也不需要签名私钥。

### 2.4 提交代码并触发发布工作流

提交版本号和相关改动后，执行发布脚本；脚本会校验版本、工作区干净状态和 GitHub
Secret，重新运行检查，创建并推送 `desktop-agent-v<版本>` 标签：

```bash
git add <本次发布涉及的文件>
git commit -m "release: desktop agent v0.1.6"
./scripts/desktop-agent-update-release.sh publish 0.1.6 --watch
```

`--watch` 会等待对应工作流结束；如果不想等待可去掉该参数，稍后用 `status 0.1.6`
查看。等价的标签命令为：

```bash
git push origin <当前开发分支>
git tag desktop-agent-v0.1.6
git push origin desktop-agent-v0.1.6
```

也可以在 GitHub Actions 页面手动运行 `Release Desktop Agent` 工作流，或执行：

```bash
./scripts/desktop-agent-update-release.sh dispatch <当前开发分支>
```

工作流会按 macOS arm64、macOS x64、Linux x64、Windows x64 的顺序串行构建（避免并发
覆盖 `latest.json`），构建完成后创建或更新 `desktop-agent-v<版本>` 的 **draft**
Release。不要在构建过程中取消任务；如果某个平台失败，修复后重新运行工作流并保持
版本号一致。

### 2.5 检查草稿 Release 产物

等待四个平台任务全部成功，先执行状态检查：

```bash
./scripts/desktop-agent-update-release.sh status 0.1.6
```

然后打开对应 tag 的 draft Release，确认包含：

- 各平台安装包及对应的 `.sig` 签名文件，包括 macOS arm64/x64、Linux x64、Windows x64；
- 唯一的 `latest.json` 文件，其 `version` 等于本次版本，且平台列表包含上述四个平台；
- 每个平台的 `url` 和 `signature` 字段均非空，签名由当前配置的私钥生成；
- Actions 日志中没有签名失败、上传失败或缺少 updater 产物的告警。

不要手工编辑 `latest.json`。如果重跑工作流后仍缺少平台条目，先确认对应平台任务已
成功，修正后重新运行工作流；必要时删除草稿中旧的 `latest.json` 再按顺序重跑所有平台
任务。

### 2.6 发布 Release 并验证更新端点

1. 在 GitHub Releases 页面打开该 draft Release，确认资产完整后点击 **Publish
   release**（不要保留为 draft，也不要发布为 pre-release）。命令行等价操作：

   ```bash
   gh release edit desktop-agent-v0.1.6 --draft=false
   ```

2. 验证更新端点可匿名访问、本次版本和四个平台签名条目完整，并检查各平台更新包
   URL 可访问：

   ```bash
   ./scripts/desktop-agent-update-verify.sh verify 0.1.6 --check-assets
   ```

   等价的手工检查命令：

   ```bash
   curl -fsSL \
     https://github.com/quhxuxm/ppaass-ai/releases/latest/download/latest.json \
     | jq '.version, (.platforms | keys)'
   ```

   结果应包含新版本号和四个平台条目。发布前草稿中的 `latest.json` 不会出现在该
   端点，客户端也无法通过该端点获取 draft 版本。

### 2.7 用旧版本客户端验证升级

1. 在干净的测试设备或虚拟机上安装上一个已发布版本的签名覆盖安装包。
2. 启动旧版本并登录，确认配置没有未保存的更改，保持自动安装开启且 Agent 停止。
3. 等待约 15 秒，或进入「更多 → 软件更新」点击「检查更新」，确认能看到新版本。
4. 验证自动安装或手动安装流程：下载进度显示正常、下载完成后 Agent 被停止、安装成功、
   应用重启后版本变为新版本，且已保存配置仍然存在。
5. Windows 额外确认被动安装模式完成且没有残留进程；使用 TUN 的平台额外确认更新后
   所需权限仍然有效。

## 3. 常见问题排查

| 现象 | 处理方式 |
| --- | --- |
| 客户端完全收不到更新 | 确认 Release 已发布而非 draft；确认仓库或自建端点可匿名访问，且 `latest.json` 的 `version` 高于当前客户端版本。 |
| 提示签名无效或公钥不匹配 | 确认发布 Secret 与 `tauri.conf.json` 中的公钥属于同一对密钥；不要手工改写或重新签名 `latest.json`。 |
| 一直停留在发现新版本但不自动安装 | 确认已登录并完成主界面加载、Agent 已停止、配置无未保存更改且没有其他操作进行中；也可以手动点击「立即安装」。 |
| 某个平台下载后更新失败 | 检查 draft/published Release 中该平台资产与 `.sig` 是否齐全、下载 URL 是否可访问，以及该平台是否出现在 `latest.json` 的平台列表中。 |
| 手动安装后 Agent 没有恢复运行 | 更新不会自动重启原本已停止的 Agent；在更新完成后手动启动 Agent 即可。 |
| 发布后发现版本有问题 | 发布一个版本号更高的修复版本，不要降低版本号或依赖客户端降级。更新器会拒绝降级版本。 |

发布后不要删除已发布的旧版本资产，否则旧版客户端可能无法读取 `latest.json` 或回滚。
macOS 正式分发仍应进行应用签名和公证，Windows 正式分发仍应对安装程序签名；更新器的
minisign 签名不能替代操作系统代码签名。
