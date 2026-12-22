#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$repo_root"

release_repo="${PPAASS_RELEASE_REPO:-quhxuxm/ppaass-ai}"
workflow_file="release-desktop-agent.yml"
tag_prefix="desktop-agent-v"
project_dir="desktop-agent-ui"
web_cargo="$project_dir/Cargo.toml"
desktop_cargo="$project_dir/src-tauri/Cargo.toml"
tauri_conf="$project_dir/src-tauri/tauri.conf.json"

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
  scripts/desktop-agent-update-release.sh bump <version>
      同步提升 desktop-agent-ui 三处版本号并更新 Cargo.lock。

  scripts/desktop-agent-update-release.sh check [--skip-wasm]
      校验版本一致性，并执行格式、测试、源码行数与 wasm 检查。

  scripts/desktop-agent-update-release.sh secret <private-key-file>
      将更新签名私钥设置为 GitHub Secret TAURI_SIGNING_PRIVATE_KEY。

  scripts/desktop-agent-update-release.sh publish <version> [--watch] [--skip-checks] [--skip-secret-check]
      校验版本、工作区与 Secret，创建并推送 desktop-agent-v<version> 标签，
      触发 Release Desktop Agent 工作流。

  scripts/desktop-agent-update-release.sh dispatch [ref]
      手动触发 Release Desktop Agent 工作流，默认使用当前分支。

  scripts/desktop-agent-update-release.sh status <version>
      查看最近的工作流运行和对应 Release 的草稿/资产状态。

  scripts/desktop-agent-update-release.sh help
      显示本帮助。

验证更新端点和各平台更新包可访问性请使用：
  scripts/desktop-agent-update-verify.sh verify <version> [endpoint] [--check-assets]
EOF
}

validate_semver() {
    local version="$1"
    [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
        fail "版本号格式必须为 x.y.z：$version"
}

read_toml_version() {
    sed -n 's/^version = "\([^"]*\)"/\1/p' "$1" | head -n 1
}

read_config_version() {
    sed -n 's/.*"version": "\([^"]*\)".*/\1/p' "$1" | head -n 1
}

versions_match() {
    local web_version desktop_version config_version
    web_version="$(read_toml_version "$web_cargo")"
    desktop_version="$(read_toml_version "$desktop_cargo")"
    config_version="$(read_config_version "$tauri_conf")"
    if [[ -z "$web_version" || "$web_version" != "$desktop_version" || "$web_version" != "$config_version" ]]; then
        fail "版本号不一致：$web_cargo=$web_version，$desktop_cargo=$desktop_version，$tauri_conf=$config_version"
    fi
    printf '%s\n' "$web_version"
}

require_release_version() {
    local expected="$1"
    validate_semver "$expected"
    local actual
    actual="$(versions_match)"
    [[ "$actual" == "$expected" ]] ||
        fail "当前版本号是 $actual，与发布版本 $expected 不一致"
}

version_greater_than() {
    python3 - "$1" "$2" <<'PY'
import sys

def parse(value):
    return tuple(int(part) for part in value.split('.'))

new, old = parse(sys.argv[2]), parse(sys.argv[1])
sys.exit(0 if new > old else 1)
PY
}

update_versions() {
    local new_version="$1"
    python3 - "$new_version" "$web_cargo" "$desktop_cargo" "$tauri_conf" <<'PY'
import re
import sys

version = sys.argv[1]
for path in sys.argv[2:4]:
    with open(path, encoding='utf-8') as handle:
        content = handle.read()
    updated, count = re.subn(
        r'(?m)^version = "[^"]*"',
        f'version = "{version}"',
        content,
        count=1,
    )
    if count != 1:
        raise SystemExit(f'无法在 {path} 中找到唯一 package version')
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(updated)

path = sys.argv[4]
with open(path, encoding='utf-8') as handle:
    content = handle.read()
updated, count = re.subn(
    r'(?m)^(\s*"version":\s*")[^"]*(")',
    lambda match: f'{match.group(1)}{version}{match.group(2)}',
    content,
    count=1,
)
if count != 1:
    raise SystemExit(f'无法在 {path} 中找到唯一 version 字段')
with open(path, 'w', encoding='utf-8') as handle:
    handle.write(updated)
PY
}

bump_version() {
    local new_version="${1:-}"
    [[ -n "$new_version" ]] || fail "缺少版本号，用法：bump <version>"
    validate_semver "$new_version"
    require_command python3
    require_command cargo
    local current_version
    current_version="$(versions_match)"
    validate_semver "$current_version"
    version_greater_than "$current_version" "$new_version" ||
        fail "新版本 $new_version 必须高于当前版本 $current_version"
    update_versions "$new_version"
    cargo metadata --format-version 1 --manifest-path "$web_cargo" >/dev/null
    printf '版本已更新：%s -> %s\n' "$current_version" "$new_version"
    printf '请检查 git diff，提交后再运行 publish %s。\n' "$new_version"
}

run_checks() {
    local skip_wasm="${1:-0}"
    require_command cargo
    versions_match >/dev/null
    git diff --check
    git diff --cached --check
    ./scripts/check-source-line-limits.sh
    cargo fmt --all -- --check
    cargo test --locked -p desktop-agent-ui
    if [ "$skip_wasm" = "0" ]; then
        cargo check --manifest-path "$web_cargo" --target wasm32-unknown-unknown
    fi
    printf '本地检查通过，版本：%s\n' "$(versions_match)"
}

ensure_secret_configured() {
    require_command gh
    local secret_names
    secret_names="$(gh api "repos/$release_repo/actions/secrets" \
        --jq '.secrets[].name' 2>/dev/null || true)"
    if ! grep -Fxq 'TAURI_SIGNING_PRIVATE_KEY' <<< "$secret_names"; then
        fail "GitHub Secret TAURI_SIGNING_PRIVATE_KEY 未配置，请先运行 secret <private-key-file>"
    fi
}

configure_secret() {
    local key_file="${1:-}"
    [[ -n "$key_file" ]] || fail "缺少私钥文件，用法：secret <private-key-file>"
    [[ -f "$key_file" ]] || fail "私钥文件不存在：$key_file"
    [[ -s "$key_file" ]] || fail "私钥文件为空：$key_file"
    require_command python3
    require_command gh
    python3 - "$repo_root" "$key_file" <<'PY'
import os
import sys

root = os.path.realpath(sys.argv[1])
key_path = os.path.realpath(sys.argv[2])
if os.path.commonpath([root, key_path]) == root:
    raise SystemExit('私钥文件不能位于仓库目录内')
PY
    if [ -f "${key_file}.pub" ]; then
        python3 - "$tauri_conf" "${key_file}.pub" <<'PY'
import json
import sys

with open(sys.argv[1], encoding='utf-8') as handle:
    configured = json.load(handle)['plugins']['updater']['pubkey'].strip()
with open(sys.argv[2], encoding='utf-8') as handle:
    generated = ''.join(handle.read().split())
if configured != generated:
    raise SystemExit('私钥对应的公钥与 tauri.conf.json 中的 plugins.updater.pubkey 不一致')
PY
    fi
    gh secret set TAURI_SIGNING_PRIVATE_KEY --repo "$release_repo" < "$key_file"
    printf '已设置 %s 的 TAURI_SIGNING_PRIVATE_KEY。\n' "$release_repo"
}

watch_workflow() {
    local commit_sha="$1"
    require_command gh
    local run_id=""
    local attempt=0
    while [ "$attempt" -lt 20 ]; do
        run_id="$(gh run list --repo "$release_repo" --workflow "$workflow_file" \
            --commit "$commit_sha" --event push --limit 1 \
            --json databaseId --jq '.[0].databaseId // empty' 2>/dev/null || true)"
        if [ -n "$run_id" ]; then
            break
        fi
        attempt=$((attempt + 1))
        sleep 3
    done
    [ -n "$run_id" ] || fail "等待工作流启动超时，请执行 status <version> 检查"
    gh run watch "$run_id" --repo "$release_repo" --exit-status
}

publish_release() {
    local version=""
    local watch=0
    local skip_checks=0
    local skip_secret=0
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --watch) watch=1 ;;
            --skip-checks) skip_checks=1 ;;
            --skip-secret-check) skip_secret=1 ;;
            -*) fail "未知参数：$1" ;;
            *)
                [ -z "$version" ] || fail "多余参数：$1"
                version="$1"
                ;;
        esac
        shift
    done
    [ -n "$version" ] || fail "缺少版本号，用法：publish <version> [选项]"
    require_release_version "$version"
    require_command git
    require_command python3
    require_command cargo
    [ -z "$(git status --porcelain)" ] ||
        fail "工作区不干净，请先提交或清理改动，再执行发布"
    local tag="${tag_prefix}${version}"
    if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
        fail "本地已存在标签 $tag"
    fi
    local remote_tag
    remote_tag="$(git ls-remote --tags origin "refs/tags/$tag")" ||
        fail "无法访问远程仓库 origin"
    [ -z "$remote_tag" ] || fail "远程已存在标签 $tag"
    if [ "$skip_secret" = "0" ]; then
        ensure_secret_configured
    fi
    if [ "$skip_checks" = "0" ]; then
        run_checks 0
    fi
    local branch
    branch="$(git symbolic-ref --short HEAD 2>/dev/null)" ||
        fail "当前处于 detached HEAD，请切换到发布分支"
    local commit_sha
    commit_sha="$(git rev-parse HEAD)"
    git push origin "$branch"
    git tag "$tag"
    git push origin "refs/tags/$tag"
    printf '已推送标签 %s，发布工作流已触发。\n' "$tag"
    if [ "$watch" = "1" ]; then
        watch_workflow "$commit_sha"
    else
        printf '查看状态：scripts/desktop-agent-update-release.sh status %s\n' "$version"
    fi
}

dispatch_workflow() {
    local ref="${1:-}"
    require_command gh
    if [ -z "$ref" ]; then
        ref="$(git symbolic-ref --short HEAD 2>/dev/null)" ||
            fail "当前处于 detached HEAD，请指定分支：dispatch <ref>"
    fi
    gh workflow run "$workflow_file" --repo "$release_repo" --ref "$ref"
    printf '已在 %s 上触发 %s 工作流。\n' "$ref" "$workflow_file"
}

show_status() {
    local version="${1:-}"
    [ -n "$version" ] || fail "缺少版本号，用法：status <version>"
    validate_semver "$version"
    require_command gh
    local tag="${tag_prefix}${version}"
    printf '== 最近工作流运行 ==\n'
    gh run list --repo "$release_repo" --workflow "$workflow_file" --limit 5 || true
    printf '\n== Release %s ==\n' "$tag"
    if gh release view "$tag" --repo "$release_repo" >/dev/null 2>&1; then
        gh release view "$tag" --repo "$release_repo" \
            --json isDraft,publishedAt,assets \
            --jq '"isDraft=\(.isDraft) publishedAt=\(.publishedAt // "未发布")", (.assets[].name)'
    else
        printf '未找到 Release（标签可能尚未触发工作流）。\n'
    fi
}

main() {
    local command_name="${1:-help}"
    if [ "$#" -gt 0 ]; then
        shift
    fi
    case "$command_name" in
        bump) bump_version "$@" ;;
        check)
            local skip_wasm=0
            if [ "${1:-}" = "--skip-wasm" ]; then
                skip_wasm=1
            elif [ "$#" -gt 0 ]; then
                fail "未知参数：$1"
            fi
            run_checks "$skip_wasm"
            ;;
        secret) configure_secret "$@" ;;
        publish) publish_release "$@" ;;
        dispatch) dispatch_workflow "$@" ;;
        status) show_status "$@" ;;
        help|-h|--help) usage ;;
        *) fail "未知命令：$command_name（使用 help 查看用法）" ;;
    esac
}

main "$@"
