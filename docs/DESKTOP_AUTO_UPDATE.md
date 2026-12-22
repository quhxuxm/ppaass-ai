# Desktop Agent 自动更新

Desktop Agent 使用 Tauri 官方 `tauri-plugin-updater` 检查、下载并安装新版本。后端负责定时检查、签名校验和安装，前端负责展示状态、自动安装开关和手动检查。

完整的用户更新步骤、维护者发布步骤和排查清单见
[Desktop Agent 自动更新操作步骤（中文）](DESKTOP_AUTO_UPDATE_zh-CN.md)。

## 运行行为

- 应用启动约 15 秒后首次检查，此后每 6 小时检查一次；用户也可以在右上角「更多 → 软件更新」中手动检查。
- 发现新版本后会校验发布签名和版本信息。自动安装默认开启，在登录并完成主界面加载后，仅在 Agent 已停止、配置没有未保存更改且没有其他操作时执行；安装前会再次确认 Agent 已停止。
- 自动安装或手动安装都会先下载并校验更新包，确认可用后再停止 Agent、替换应用并重启。Windows 使用被动安装模式；macOS/Linux 由应用重启。更新前已停止的 Agent 不会自动重新启动。
- 「稍后」只对当前应用会话隐藏横幅；下次启动或检测到更高版本时会重新提示。关闭自动安装后仍可在更新面板中手动安装。
- 检查或安装失败时保留错误信息，可在「软件更新」中重试，不会影响当前 Agent 和已保存配置。
- 公共更新端点默认是 `https://github.com/quhxuxm/ppaass-ai/releases/latest/download/latest.json`。该端点需要匿名可读；私有仓库应使用自建更新服务或环境变量覆盖。

以下环境变量用于开发、测试和私有发布源：

| 环境变量 | 说明 |
| --- | --- |
| `PPAASS_DESKTOP_UPDATE_ENDPOINT` | 覆盖 `latest.json` 更新端点 URL。 |
| `PPAASS_DESKTOP_UPDATE_PUBKEY` | 覆盖内置的 minisign 公钥。 |
| `PPAASS_DESKTOP_UPDATE_DISABLED=1` | 禁用定时检查和更新命令。 |

前两项覆盖只改变当前进程使用的更新源，不会改变内置签名公钥；发布包仍必须使用内置私钥签名，除非同时提供对应公钥。

## 生成和配置签名密钥

更新包使用 Tauri minisign 签名。私钥不要提交到仓库、写入文档或发给终端用户。

```bash
cd desktop-agent-ui
cargo tauri signer generate --ci -w ../ppaass-desktop-updater.key
```

将生成的私钥文件完整内容保存到 GitHub 仓库 Secret `TAURI_SIGNING_PRIVATE_KEY`；本项目生成密钥时不设密码，因此不需要 `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`。将私钥对应的公钥写入 `desktop-agent-ui/src-tauri/tauri.conf.json` 的 `plugins.updater.pubkey`。

如果丢失私钥，已安装客户端将无法验证后续更新，只能让用户手动安装新版本并使用新的公钥发布。

## 发布脚本

```bash
./scripts/desktop-agent-update-release.sh bump <版本>
./scripts/desktop-agent-update-release.sh check
./scripts/desktop-agent-update-release.sh secret /path/to/ppaass-desktop-updater.key
./scripts/desktop-agent-update-release.sh publish <版本> --watch
./scripts/desktop-agent-update-release.sh status <版本>
./scripts/desktop-agent-update-verify.sh verify <版本> --check-assets
```

脚本的完整使用步骤见
[Desktop Agent 自动更新操作步骤（中文）](DESKTOP_AUTO_UPDATE_zh-CN.md)。

## 版本和发布

1. 同时更新以下版本号并保持完全一致：
   - `desktop-agent-ui/Cargo.toml`
   - `desktop-agent-ui/src-tauri/Cargo.toml`
   - `desktop-agent-ui/src-tauri/tauri.conf.json`
2. 提交更改并推送标签 `desktop-agent-v<版本>`，或在 GitHub Actions 手动运行 `Release Desktop Agent` 工作流。
3. 工作流按 Windows x64、Linux x64、macOS arm64 和 macOS x64 顺序构建，且只在发布模式下通过 `tauri.release.conf.json` 启用 updater 产物。普通 CI 的 `cargo tauri build` 不会启用更新产物，也不需要签名私钥。
4. 工作流会创建或更新 **draft** Release，并上传安装包、`.sig` 签名文件和汇总的 `latest.json`。确认各平台产物齐全后再手动发布 Release；发布前 `releases/latest/download/latest.json` 不会包含该草稿版本。
5. `latest.json` 的下载地址指向对应 Release 资产。重新运行工作流会更新同一版本的草稿资产；不要删除已发布的旧版本资产，否则旧客户端无法读取端点或回滚版本。

首次启用前需确认发布仓库对客户端匿名可读，并配置好签名 Secret。Linux 上通过 `.deb`/`.rpm` 替换应用时可能弹出管理员授权提示；如使用 TUN 能力，更新后应按平台安装说明确认所需权限仍然存在。

## 安全与回滚

- 更新包必须带有效 minisign 签名，且 `requireSignedVersion` 防止版本降级；手动的 `latest.json` 或未签名产物会被拒绝。
- 更新安装前停止本机 Agent；下载和校验失败不会删除当前应用。
- 回滚时发布一个版本号更高的修复版本，不要降低版本号。Tauri 更新默认不会把已安装客户端降级到较低版本。
- macOS 正式分发仍应对应用签名和公证，Windows 正式分发仍应对安装程序签名；更新器的 minisign 签名不能替代操作系统代码签名。
- 自动更新只在应用运行时生效，不提供无人值守的后台服务更新；Windows 服务/TUN 组件由现有安装流程与权限模型管理。
