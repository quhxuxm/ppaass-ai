#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$repo_root"

tauri_conf="desktop-agent-ui/src-tauri/tauri.conf.json"
temp_file=""

cleanup() {
    if [ -n "$temp_file" ]; then
        rm -f -- "$temp_file"
    fi
}
trap cleanup EXIT

fail() {
    printf '错误：%s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || fail "缺少命令 $1"
}

usage() {
    cat <<'EOF'
用法：
  scripts/desktop-agent-update-verify.sh verify <version> [endpoint] [--check-assets]

校验 latest.json 的版本号、四个平台（macOS arm64/x64、Linux x64、Windows x64）
的 url 与 signature 是否完整；指定 --check-assets 时额外校验各平台更新包 URL。
不指定 endpoint 时使用 tauri.conf.json 中配置的默认更新端点。
EOF
}

validate_semver() {
    local version="$1"
    [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
        fail "版本号格式必须为 x.y.z：$version"
}

verify_update() {
    local version=""
    local endpoint=""
    local check_assets=0
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --check-assets) check_assets=1 ;;
            -*) fail "未知参数：$1" ;;
            *)
                if [ -z "$version" ]; then
                    version="$1"
                elif [ -z "$endpoint" ]; then
                    endpoint="$1"
                else
                    fail "多余参数：$1"
                fi
                ;;
        esac
        shift
    done
    [ -n "$version" ] || fail "缺少版本号，用法：verify <version> [endpoint] [--check-assets]"
    validate_semver "$version"
    require_command python3
    require_command curl
    if [ -z "$endpoint" ]; then
        endpoint="$(python3 - "$tauri_conf" <<'PY'
import json
import sys

with open(sys.argv[1], encoding='utf-8') as handle:
    print(json.load(handle)['plugins']['updater']['endpoints'][0])
PY
)"
    fi
    temp_file="$(mktemp)"
    curl -fsSL --max-time 30 -o "$temp_file" "$endpoint" ||
        fail "无法获取更新端点：$endpoint（确认 Release 已发布且仓库公开）"
    python3 - "$temp_file" "$version" <<'PY'
import json
import sys

with open(sys.argv[1], encoding='utf-8') as handle:
    data = json.load(handle)

expected_version = sys.argv[2]
actual_version = str(data.get('version', ''))
if actual_version != expected_version:
    raise SystemExit(
        f'latest.json 版本不匹配：期望 {expected_version}，实际 {actual_version}'
    )

platforms = data.get('platforms')
if not isinstance(platforms, dict):
    raise SystemExit('latest.json 缺少 platforms 对象')

required = ['darwin-aarch64', 'darwin-x86_64', 'linux-x86_64', 'windows-x86_64']
missing = []
for key in required:
    entry = platforms.get(key)
    if (
        not isinstance(entry, dict)
        or not isinstance(entry.get('url'), str)
        or not entry['url'].strip()
        or not isinstance(entry.get('signature'), str)
        or not entry['signature'].strip()
    ):
        missing.append(key)
if missing:
    raise SystemExit(f'latest.json 缺少平台或签名：{", ".join(missing)}')

print(f'latest.json 验证通过：version={expected_version}')
for key in required:
    print(f"  {key}: {platforms[key]['url']}")
PY
    if [ "$check_assets" = "0" ]; then
        return
    fi
    local urls
    urls="$(python3 - "$temp_file" <<'PY'
import json
import sys

with open(sys.argv[1], encoding='utf-8') as handle:
    data = json.load(handle)
for key in ['darwin-aarch64', 'darwin-x86_64', 'linux-x86_64', 'windows-x86_64']:
    print(data['platforms'][key]['url'])
PY
)"
    local url
    local code
    while IFS= read -r url; do
        [ -n "$url" ] || continue
        code="$(curl -fsSIL --max-time 30 -o /dev/null -w '%{http_code}' "$url")" ||
            fail "更新包无法访问：$url"
        case "$code" in
            200|206) printf '  更新包可访问（HTTP %s）：%s\n' "$code" "$url" ;;
            *) fail "更新包返回 HTTP $code：$url" ;;
        esac
    done <<< "$urls"
}

main() {
    local command_name="${1:-help}"
    if [ "$#" -gt 0 ]; then
        shift
    fi
    case "$command_name" in
        verify) verify_update "$@" ;;
        help|-h|--help) usage ;;
        *) fail "未知命令：$command_name（使用 help 查看用法）" ;;
    esac
}

main "$@"
