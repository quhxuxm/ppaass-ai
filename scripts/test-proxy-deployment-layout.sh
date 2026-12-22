#!/bin/sh
set -eu

require_text() {
    file="$1"
    text="$2"
    grep -F -- "$text" "$file" >/dev/null || {
        echo "$file is missing required deployment contract: $text" >&2
        exit 1
    }
}

reject_text() {
    file="$1"
    text="$2"
    if grep -Fi -- "$text" "$file" >/dev/null; then
        echo "$file still contains forbidden deployment coupling: $text" >&2
        exit 1
    fi
}

[ ! -e proxy-user-store ] || {
    echo "proxy-user-store must be merged into proxy-registry" >&2
    exit 1
}
[ ! -e .github/workflows/deploy-proxy-entry-and-registry.yml ] || {
    echo "the combined deployment workflow must not return" >&2
    exit 1
}
[ ! -e config/local ] || {
    echo "config/local must not return" >&2
    exit 1
}
[ ! -e config/remote ] || {
    echo "config/remote must not return" >&2
    exit 1
}
[ ! -e config/test ] || {
    echo "test-only configs must stay under tests/fixtures/config" >&2
    exit 1
}

require_text Cargo.toml '"proxy-control-protocol"'
require_text Cargo.toml '"proxy-registry"'
require_text proxy-entry/Cargo.toml 'proxy-control-protocol = { path = "../proxy-control-protocol" }'
reject_text proxy-entry/Cargo.toml 'proxy-registry'

require_text config/proxy-entry.toml 'registry_url = "https://'
reject_text config/proxy-entry.toml 'registry_control_url'
require_text config/proxy-entry.toml 'registry_control_token_path = '
require_text tests/fixtures/config/proxy-entry-integration.toml 'registry_url = "http://127.0.0.1:8797"'
require_text .github/workflows/deploy-proxy-entry.yml 'cp config/proxy-entry.toml "$bundle/proxy-entry.toml"'
reject_text .github/workflows/deploy-proxy-entry.yml 'AUTH_CONNECT_PRIVATE_KEY'
reject_text .github/workflows/deploy-proxy-entry.yml 'auth-connect-private-key.pem'
require_text .github/workflows/deploy-proxy-entry.yml 'instance_count:'
require_text .github/workflows/deploy-proxy-entry.yml 'default: 1'
require_text .github/workflows/deploy-proxy-entry.yml 'type: number'
require_text .github/workflows/deploy-proxy-entry.yml 'printf '\''INSTANCE_COUNT=%q\n'\'' "$INSTANCE_COUNT"'
require_text .github/workflows/deploy-proxy-entry.yml 'install -m 0755 deploy/proxy-entry/instance-layout.sh'
require_text .github/workflows/deploy-proxy-entry.yml 'install -m 0755 deploy/proxy-entry/configure-firewall.sh'
require_text .github/workflows/deploy-proxy-entry.yml 'install -m 0755 deploy/proxy-entry/check-ports.sh'
require_text .github/workflows/deploy-proxy-entry.yml 'install -m 0755 deploy/proxy-entry/detect-egress.sh'
require_text .github/workflows/deploy-proxy-entry.yml 'bash -n deploy/proxy-entry/detect-egress.sh'
require_text .github/workflows/deploy-proxy-entry.yml "vars[format('{0}_OUTBOUND_INTERFACE', inputs.environment)]"
require_text .github/workflows/deploy-proxy-entry.yml "vars[format('{0}_OUTBOUND_SOURCE_IPS', inputs.environment)]"
require_text .github/workflows/deploy-proxy-entry.yml "printf 'OUTBOUND_INTERFACE=%q"
require_text .github/workflows/deploy-proxy-entry.yml "printf 'OUTBOUND_SOURCE_IPS=%q"
require_text .github/workflows/deploy-proxy-entry.yml "printf 'REGISTRY_URL=%q"
require_text .github/workflows/deploy-proxy-entry.yml "printf 'ADVERTISED_ADDRESS=%q"
require_text .github/workflows/deploy-proxy-entry.yml "_ADVERTISED_ADDRESS', inputs.environment)"
reject_text .github/workflows/deploy-proxy-entry.yml 'REGISTRY_SCHEME'
require_text .github/workflows/deploy-proxy-entry.yml 'REGISTRY_URL: ${{ vars[format('
require_text .github/workflows/deploy-proxy-entry.yml "_REGISTRY_URL', inputs.environment)"
reject_text .github/workflows/deploy-proxy-entry.yml "_REGISTRY_HOST', inputs.environment)"
require_text .github/workflows/deploy-proxy-entry.yml "printf 'REGISTRY_URL=%q\\n' \"\$REGISTRY_URL\""
require_text .github/workflows/deploy-proxy-entry.yml 'bash deploy/proxy-entry/validate-registry-url.sh "$REGISTRY_URL"'
require_text .github/workflows/deploy-proxy-entry.yml 'install -m 0755 deploy/proxy-entry/validate-registry-url.sh'
reject_text .github/workflows/deploy-proxy-entry.yml "printf 'CONTROL_URL=%q"
reject_text .github/workflows/deploy-proxy-entry.yml 'control/v1/health'
require_text deploy/proxy-entry/install.sh ': "${REGISTRY_URL:?}"'
require_text deploy/proxy-entry/install.sh ': "${ADVERTISED_ADDRESS:?}"'
require_text deploy/proxy-entry/install.sh '. "$bundle/detect-egress.sh"'
require_text deploy/proxy-entry/install.sh 'resolve_outbound_settings "${OUTBOUND_INTERFACE:-}" "${OUTBOUND_SOURCE_IPS:-}"'
require_text deploy/proxy-entry/install.sh 'for command in find ip readlink sort ss stat systemctl; do'
require_text deploy/proxy-entry/install.sh 'outbound_source_ips = [$outbound_source_list]'
require_text deploy/proxy-entry/install.sh 'outbound_source_ips_auto = true'
require_text deploy/proxy-entry/detect-egress.sh 'RESOLVED_OUTBOUND_SOURCE_IPS_AUTO=true'
require_text config/proxy-entry.toml '# outbound_source_ips_auto = true'
require_text deploy/proxy-entry/install.sh '"$bundle/validate-registry-url.sh" "$REGISTRY_URL"'
require_text deploy/proxy-entry/install.sh 'registry_url = \"$REGISTRY_URL\"'
require_text deploy/proxy-entry/install.sh 'advertised_address = \"$instance_address\"'
reject_text deploy/proxy-entry/install.sh 'AuthConnect private key'
reject_text deploy/proxy-entry/install.sh 'auth-connect-private-key.pem'
reject_text deploy/proxy-entry/install.sh '$CONTROL_URL'
reject_text deploy/proxy-entry/install.sh 'registry_control_url'
reject_text deploy/proxy-entry/install.sh 'caddy'

require_text deploy/proxy-registry/install.sh 'write_registry_unit 1 8787 8797'
require_text deploy/proxy-registry/install.sh 'write_registry_unit 2 8788 8798'
require_text deploy/proxy-registry/install.sh 'lb_policy cookie ppaass_registry'
require_text deploy/proxy-registry/install.sh 'lb_policy random'
require_text deploy/proxy-registry/install.sh 'health_uri /healthz'
require_text deploy/proxy-registry/install.sh 'health_uri /control/v1/health'
require_text deploy/proxy-registry/install.sh 'ensure_caddy_service'
require_text deploy/proxy-registry/install.sh 'retire_legacy_caddy_service'
require_text deploy/proxy-registry/install.sh 'systemctl disable "$legacy_service"'
require_text deploy/proxy-registry/install.sh 'systemctl stop "$legacy_service"'
require_text deploy/proxy-registry/install.sh 'rm -f -- "$legacy_unit"'
require_text deploy/proxy-registry/install.sh 'rm -f -- /etc/ppaass/Caddyfile'
require_text deploy/proxy-registry/install.sh 'rm -rf -- /var/lib/ppaass-caddy'
require_text deploy/proxy-registry/install.sh 'systemctl cat caddy.service'
require_text deploy/proxy-registry/install.sh 'cat >/etc/systemd/system/caddy.service'
require_text deploy/proxy-registry/install.sh 'cat >/etc/systemd/system/caddy.service.d/ppaass.conf'
require_text deploy/proxy-registry/install.sh 'User=caddy'
require_text deploy/proxy-registry/install.sh 'Environment=HOME=/var/lib/caddy'
require_text deploy/proxy-registry/install.sh 'ExecStart=$caddy_binary run --environ --config /etc/caddy/Caddyfile'
require_text deploy/proxy-registry/install.sh '"$caddy_binary" fmt --overwrite /etc/caddy/Caddyfile'
require_text deploy/proxy-registry/install.sh 'runuser -u caddy -- env HOME=/var/lib/caddy'
require_text deploy/proxy-registry/install.sh 'show_registry_service_diagnostics'
require_text deploy/proxy-registry/install.sh 'journalctl -u "$service" -n 100 --no-pager'
require_text deploy/proxy-registry/install.sh 'systemctl restart caddy.service'
require_text deploy/proxy-registry/install.sh 'journalctl -u caddy.service -n 100 --no-pager'
require_text deploy/proxy-registry/install.sh 'Registry instance $instance public API'
require_text deploy/proxy-registry/install.sh 'Registry instance $instance control API'
reject_text deploy/proxy-registry/install.sh 'curl --fail --silent --show-error --retry 20'
require_text deploy/proxy-registry/install.sh '@registry_control path /control /control/*'
require_text deploy/proxy-registry/install.sh 'auto_https disable_redirects'
require_text deploy/proxy-registry/install.sh 'issuer acme https://acme-v02.api.letsencrypt.org/directory'
require_text deploy/proxy-registry/install.sh 'profile shortlived'
require_text deploy/proxy-registry/install.sh 'disable_http_challenge'
require_text deploy/proxy-registry/install.sh 'handle @registry_control'
reject_text deploy/proxy-registry/install.sh 'handle_path /control'
reject_text deploy/proxy-registry/install.sh 'uri strip_prefix /control'
reject_text deploy/proxy-registry/install.sh 'CONTROL_HOST'
reject_text deploy/proxy-registry/install.sh '$PUBLIC_HOST'
require_text deploy/proxy-registry/install.sh '"https://$REGISTRY_HOST/control/v1/health"'
require_text deploy/proxy-registry/install.sh 'local tls_policy="${4:-verify}"'
require_text deploy/proxy-registry/install.sh 'insecure) curl_options+=(--insecure)'
require_text deploy/proxy-registry/install.sh '300 insecure'
external_insecure_checks="$(grep -Fc '    300 insecure' deploy/proxy-registry/install.sh)"
[ "$external_insecure_checks" -eq 2 ] || {
    echo "Both Registry external health checks must disable TLS verification." >&2
    exit 1
}
require_text deploy/proxy-registry/install.sh 'REGISTRY_PRODUCTION_KEY_ENCRYPTION_SECRET in the registry_production GitHub Environment'
reject_text deploy/proxy-entry/install.sh 'Waiting for the Registry control plane before starting Entry.'
reject_text deploy/proxy-entry/install.sh 'wait_for_http_health'
require_text deploy/proxy-entry/install.sh 'journalctl -u "$service"'
require_text deploy/proxy-entry/install.sh 'prune_old_releases'
require_text deploy/proxy-entry/install.sh 'ppaass-proxy-entry@.service'
require_text deploy/proxy-entry/install.sh 'ppaass-proxy-entry@$instance.service'
require_text deploy/proxy-entry/install.sh 'configure_entry_firewall "$INSTANCE_COUNT"'
require_text deploy/proxy-entry/install.sh 'authorization-$instance.sqlite3'
require_text deploy/proxy-entry/configure-firewall.sh '$port_spec/tcp|$port_spec/udp'
require_text deploy/proxy-entry/configure-firewall.sh 'protocol="tcp"'
require_text deploy/proxy-entry/configure-firewall.sh 'protocol="udp"'
require_text deploy/proxy-entry/configure-firewall.sh 'ufw allow "PPAASS Proxy Entry"'
require_text deploy/proxy-entry/configure-firewall.sh 'firewall-cmd --permanent --add-service=ppaass-proxy-entry'
require_text deploy/proxy-entry/check-ports.sh 'ss -H -ltnp "sport = :$port"'
require_text deploy/proxy-entry/check-ports.sh 'ss -H -lunp "sport = :$port"'
require_text deploy/proxy-entry/install.sh 'Deployment stopped before changing the running Proxy Entry services.'
require_text deploy/proxy-registry/install.sh 'prune_old_releases'

awk '
    index($0, "Registry instance $instance public API") { public_wait = NR }
    index($0, "Registry instance $instance control API") { control_wait = NR }
    index($0, "systemctl restart caddy.service") { caddy_restart = NR }
    END {
        if (!public_wait || !control_wait || !caddy_restart ||
            public_wait >= caddy_restart || control_wait >= caddy_restart) {
            exit 1
        }
    }
' deploy/proxy-registry/install.sh || {
    echo "Registry instances must become healthy before Caddy reloads" >&2
    exit 1
}

secret_path_assignments="$(
    grep -Fc 'SECRET_DIR="${PPAASS_PROXY_REGISTRY_SECRET_DIR:-.secrets}"' \
        start-proxy-registry.sh
)"
[ "$secret_path_assignments" -ge 2 ] || {
    echo "start-proxy-registry.sh must resolve secrets after loading runtime env" >&2
    exit 1
}
frontend_assignments="$(
    grep -Fc 'frontend="${PPAASS_PROXY_REGISTRY_FRONTEND_DIST:-proxy-registry-frontend}"' \
        start-proxy-registry.sh
)"
[ "$frontend_assignments" -ge 2 ] || {
    echo "start-proxy-registry.sh must validate the configured frontend path" >&2
    exit 1
}

for workflow in \
    .github/workflows/deploy-proxy-entry.yml \
    .github/workflows/deploy-proxy-registry.yml
do
    require_text "$workflow" "secrets[format('{0}_REMOTE_HOST', inputs.environment)]"
    require_text "$workflow" "secrets[format('{0}_REMOTE_USER', inputs.environment)]"
    require_text "$workflow" "secrets[format('{0}_REMOTE_PASSWORD', inputs.environment)]"
    require_text "$workflow" 'PubkeyAuthentication=no'
    require_text "$workflow" 'PreferredAuthentications=password'
    require_text "$workflow" 'StrictHostKeyChecking=accept-new'
    reject_text "$workflow" '_ENTRY_REMOTE_'
    reject_text "$workflow" '_REGISTRY_REMOTE_'
    reject_text "$workflow" 'PPAASS_DEPLOY_SSH_KNOWN_HOSTS'
    reject_text "$workflow" 'StrictHostKeyChecking=yes'
done

require_text .github/workflows/deploy-proxy-entry.yml "vars[format('{0}_ID', inputs.environment)]"
require_text .github/workflows/deploy-proxy-entry.yml "vars[format('{0}_REGISTRY_URL', inputs.environment)]"
reject_text .github/workflows/deploy-proxy-entry.yml "vars[format('{0}_CONTROL_PUBLIC_HOST', inputs.environment)]"
require_text .github/workflows/deploy-proxy-entry.yml "secrets[format('{0}_CONTROL_TOKEN', inputs.environment)]"
require_text .github/workflows/deploy-proxy-registry.yml "vars[format('{0}_REGISTRY_HOST', inputs.environment)]"
reject_text .github/workflows/deploy-proxy-registry.yml "vars[format('{0}_WEB_PUBLIC_HOST', inputs.environment)]"
reject_text .github/workflows/deploy-proxy-registry.yml "vars[format('{0}_CONTROL_PUBLIC_HOST', inputs.environment)]"
require_text .github/workflows/deploy-proxy-registry.yml "secrets[format('{0}_KEY_ENCRYPTION_SECRET', inputs.environment)]"
require_text .github/workflows/deploy-proxy-registry.yml "secrets[format('{0}_CONTROL_TOKEN', inputs.environment)]"
reject_text .github/workflows/deploy-proxy-entry.yml 'vars.PPAASS_'
reject_text .github/workflows/deploy-proxy-entry.yml 'secrets.PPAASS_'
reject_text .github/workflows/deploy-proxy-registry.yml 'vars.PPAASS_'
reject_text .github/workflows/deploy-proxy-registry.yml 'secrets.PPAASS_'
reject_text config/proxy-entry.toml 'registry-control.example.com'
reject_text proxy-registry/README.md 'registry-control.example.com'

require_text .github/workflows/deploy-proxy-entry.yml 'options: [entry_production]'
require_text .github/workflows/deploy-proxy-registry.yml 'options: [registry_production]'
require_text docs/GITHUB_ACTIONS_DEPLOYMENT.md 'ENTRY_PRODUCTION_REMOTE_HOST'
require_text docs/GITHUB_ACTIONS_DEPLOYMENT.md 'ENTRY_PRODUCTION_OUTBOUND_INTERFACE'
require_text docs/GITHUB_ACTIONS_DEPLOYMENT.md 'ENTRY_PRODUCTION_OUTBOUND_SOURCE_IPS'
require_text docs/GITHUB_ACTIONS_DEPLOYMENT.md 'REGISTRY_PRODUCTION_REMOTE_HOST'

for registry_url in \
    'http://registry.example.com:80' \
    'https://registry.example.com:443' \
    'https://registry.example.com' \
    'https://127.0.0.1:8443' \
    'https://[2001:db8::1]:443'
do
    bash deploy/proxy-entry/validate-registry-url.sh "$registry_url"
done

for registry_url in \
    'registry.example.com' \
    'ftp://registry.example.com' \
    'https://' \
    'https://user@registry.example.com' \
    'https://registry.example.com/path' \
    'https://registry.example.com/' \
    'https://registry.example.com?query=yes' \
    'https://registry.example.com#fragment' \
    'https://user:password@registry.example.com' \
    'https://registry.example.com:0' \
    'https://registry.example.com:65536' \
    'https://registry.example.com:not-a-port' \
    'https://registry.example.com pipe' \
    'https://registry\\example.com' \
    'https://registry|example.com'
do
    if bash deploy/proxy-entry/validate-registry-url.sh "$registry_url" >/dev/null 2>&1; then
        echo "Invalid Registry URL was accepted: $registry_url" >&2
        exit 1
    fi
done

# shellcheck disable=SC1091
. deploy/proxy-entry/instance-layout.sh
# shellcheck disable=SC1091
. deploy/proxy-entry/configure-firewall.sh
# shellcheck disable=SC1091
. deploy/proxy-entry/check-ports.sh
validate_instance_count 1
validate_instance_count 100
if validate_instance_count 0 >/dev/null 2>&1 || \
   validate_instance_count 101 >/dev/null 2>&1 || \
   validate_instance_count text >/dev/null 2>&1; then
    echo "Invalid Proxy Entry instance count was accepted" >&2
    exit 1
fi
[ "$(proxy_instance_port 1)" = 80 ]
[ "$(proxy_instance_port 3)" = 82 ]
[ "$(proxy_entry_id entry-production 1)" = entry-production ]
[ "$(proxy_entry_id entry-production 3)" = entry-production-3 ]
validate_advertised_address 'entry.example.com:443'
validate_advertised_address '[2001:db8::1]:443'
[ "$(proxy_advertised_address 'entry.example.com:443' 1)" = 'entry.example.com:80' ]
[ "$(proxy_advertised_address '[2001:db8::1]:443' 2)" = '[2001:db8::1]:81' ]
[ "$(entry_port_list 3)" = '80,81,82' ]
[ "$(entry_ufw_port_spec 1)" = '80' ]
[ "$(entry_ufw_port_spec 3)" = '80:82' ]
[ "$(entry_firewalld_port_spec 3)" = '80-82' ]
fake_listener_pid=4321
ss() {
    case "$*" in
        *'sport = :80'*)
            printf 'LISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("proxy-entry",pid=%s,fd=3))\n' \
                "$fake_listener_pid"
            ;;
    esac
}
check_entry_ports_available 1 "$fake_listener_pid"
if check_entry_ports_available 1 9999 >/dev/null 2>&1; then
    echo "A conflicting non-Entry listener was accepted" >&2
    exit 1
fi
unset -f ss
for advertised_address in \
    'entry.example.com' \
    'https://entry.example.com:80' \
    'entry.example.com:0' \
    'entry.example.com:65536' \
    '2001:db8::1:80'
do
    if validate_advertised_address "$advertised_address" >/dev/null 2>&1; then
        echo "Invalid advertised address was accepted: $advertised_address" >&2
        exit 1
    fi
done

bash ./scripts/test-entry-egress-detection.sh

echo "Proxy Entry/Registry split deployment checks passed"
