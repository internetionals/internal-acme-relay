#!/usr/bin/env bash
# acme.sh-style DNS plugin that redirects ACME DNS-01 records to a delegated
# zone, then hands off to a real acme.sh DNS plugin.
#
# acme2certifier sources this file and calls dns_alias_add / dns_alias_rm with
# "_acme-challenge.<host>" and the TXT value. The record is written to
# "<host>.<ALIAS_ZONE>" instead, which the public DNS of <host> must point to:
#
#   _acme-challenge.<host>.  CNAME  <host>.<ALIAS_ZONE>.
#
# Environment (from docker-compose.yml / .env):
#   ALIAS_ZONE        delegated zone, e.g. example-acme.net
#   ALIAS_DNS_PLUGIN  acme.sh plugin managing ALIAS_ZONE, e.g. dns_cf
#   ACME_DNSAPI_DIR   directory holding the acme.sh dnsapi plugins
#   plus whatever credentials that plugin needs (e.g. CF_Token, CF_Zone_ID).

_dns_alias_target() {
  local fqdn="$1"
  case "$fqdn" in
    _acme-challenge.?*) ;;
    *)
      echo "dns_alias: refusing unexpected record name: $fqdn" >&2
      return 1
      ;;
  esac
  if [ -z "${ALIAS_ZONE:-}" ]; then
    echo "dns_alias: ALIAS_ZONE is not set" >&2
    return 1
  fi
  printf '%s.%s\n' "${fqdn#_acme-challenge.}" "${ALIAS_ZONE%.}"
}

_dns_alias_load() {
  local plugin="${ALIAS_DNS_PLUGIN:-}"
  case "$plugin" in
    dns_[a-z0-9_]*) ;;
    *)
      echo "dns_alias: invalid ALIAS_DNS_PLUGIN: '$plugin'" >&2
      return 1
      ;;
  esac
  if [ ! -r "${ACME_DNSAPI_DIR:-}/${plugin}.sh" ]; then
    echo "dns_alias: plugin not found: ${ACME_DNSAPI_DIR:-}/${plugin}.sh" >&2
    return 1
  fi
  # Plugins may store settings in acme.sh's config home; _initpath (from the
  # acme.sh script sourced before this one) sets up those paths.
  [ -n "${LE_CONFIG_HOME:-}" ] && mkdir -p "$LE_CONFIG_HOME"
  if command -v _initpath >/dev/null 2>&1; then
    _initpath
  fi
  # shellcheck source=/dev/null
  . "${ACME_DNSAPI_DIR}/${plugin}.sh"
}

_dns_alias_run() {
  local action="$1" fqdn="$2" txtvalue="$3" target
  target="$(_dns_alias_target "$fqdn")" || return 1
  _dns_alias_load || return 1
  echo "dns_alias: ${action} TXT ${target} (for ${fqdn}) via ${ALIAS_DNS_PLUGIN}" >&2
  "${ALIAS_DNS_PLUGIN}_${action}" "$target" "$txtvalue"
}

dns_alias_add() {
  _dns_alias_run add "$1" "$2"
}

dns_alias_rm() {
  _dns_alias_run rm "$1" "$2"
}
