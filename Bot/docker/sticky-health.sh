#!/bin/bash
# Supervisor-only recovery. Never destroy a live tunnel for an external probe.
set -Eeuo pipefail
export LC_ALL=C
unset TOKEN NORDVPN_TOKEN NORDVPN_SERVER VPN_SERVER YJ_SERVER YJ_PINNED_SERVER
# BEGIN sticky decision
should_reconnect() {
  local tunnel=$1 failures=$2 pin_state=${3:-ok}
  [[ "$failures" -ge 3 ]] || return 1
  [[ "$tunnel" == down || "$pin_state" == mismatch ]]
}
# END sticky decision
connect_pinned_with_backoff() {
  local pin_target=$1 delay
  if nordvpn connect "$pin_target" >/dev/null 2>&1; then
    return 0
  fi
  local delays="${YJ_CONNECT_RETRY_DELAYS:-}"
  if [[ -z "$delays" && -z "${CONNECT_EXIT:-}" ]]; then
    delays="1 2 4"
  fi
  for delay in $delays; do
    [[ "$delay" =~ ^[0-9]+$ ]] || delay=1
    sleep "$delay"
    if nordvpn connect "$pin_target" >/dev/null 2>&1; then
      return 0
    fi
  done
  return 1
}
exec 9>/run/nordvpn/yj-sticky.lock
flock -n 9 || exit 0
has_pin=0
target=''
if [[ -e /var/lib/nordvpn/yj-server || -L /var/lib/nordvpn/yj-server ]]; then
  if [[ ! -f /var/lib/nordvpn/yj-server || -L /var/lib/nordvpn/yj-server ]]; then
    rm -f /run/nordvpn/ready
    printf '%s\n' "Malformed pinned server file /var/lib/nordvpn/yj-server; failing closed" >&2
    exit 1
  fi
  target=$(tr -d '\r\n' < /var/lib/nordvpn/yj-server 2>/dev/null || true)
  if [[ "$target" =~ ^[a-z]{2}[0-9]{2,6}\.nordvpn\.com$ ]]; then
    has_pin=1
  else
    rm -f /run/nordvpn/ready
    printf '%s\n' "Malformed pinned server in /var/lib/nordvpn/yj-server; failing closed" >&2
    exit 1
  fi
fi
if /usr/local/bin/probe-health.sh; then
  printf '0\n' > /run/nordvpn/yj-failures
  touch /run/nordvpn/ready
  exit 0
fi
rm -f /run/nordvpn/ready
failures=$(cat /run/nordvpn/yj-failures 2>/dev/null || printf 0)
[[ "$failures" =~ ^[0-9]{1,6}$ ]] || failures=0
failures=$((failures + 1)); ((failures <= 999999)) || failures=999999
printf '%s\n' "$failures" > /run/nordvpn/yj-failures
tunnel=down
if ip -o link show dev nordlynx 2>/dev/null | grep -q UP && ip -4 -o addr show dev nordlynx 2>/dev/null | grep -q 'inet '; then tunnel=up; fi
pin_state=ok
if [[ "$tunnel" == up && "$failures" -ge 3 && "$has_pin" == 1 ]]; then
  if ! /usr/local/bin/check-pin.sh >/dev/null 2>&1; then
    pin_state=mismatch
  fi
fi
should_reconnect "$tunnel" "$failures" "$pin_state" || exit 0
# Never overlap recovery and never issue provider RPCs for mere slow HTTP.
last=$(cat /run/nordvpn/yj-reconnect-at 2>/dev/null || printf 0)
[[ "$last" =~ ^[0-9]{1,12}$ ]] || last=0
now=$(date +%s)
((now - last >= 300)) || exit 0
status=$(timeout 5 nordvpn status 2>/dev/null) || exit 0
if [[ "$tunnel" == down ]]; then
  grep -qx 'Status: Disconnected' <<< "$status" || exit 0
  printf '%s\n' "$now" > /run/nordvpn/yj-reconnect-at
  if [[ "$has_pin" == 1 ]]; then
    connect_target="${target%.nordvpn.com}"
    printf '%s\n' "Confirmed disconnected tunnel: reconnecting $connect_target" >&2
    if ! connect_pinned_with_backoff "$connect_target"; then
      rm -f /run/nordvpn/ready
      printf '%s\n' "Pinned reconnect failed for $target; keeping pin and failing closed" >&2
      [[ -n "${CONNECT_EXIT:-}" && -z "${YJ_CONNECT_RETRY_DELAYS:-}" ]] && exit 0 || exit 1
    fi
  else
    fallback=${VPN_COUNTRY:-United_States}
    printf '%s\n' "Confirmed disconnected tunnel: reconnecting $fallback" >&2
    nordvpn connect "$fallback" >/dev/null 2>&1 || exit 1
    server=$(timeout 5 nordvpn status 2>/dev/null | sed -n 's/^Hostname: //p' || true)
    if [[ "$server" =~ ^[a-z]{2}[0-9]{2,6}\.nordvpn\.com$ && ! -e /var/lib/nordvpn/yj-server ]]; then
      printf '%s\n' "$server" > /var/lib/nordvpn/yj-server.new
      mv /var/lib/nordvpn/yj-server.new /var/lib/nordvpn/yj-server
    fi
  fi
else
  [[ "$has_pin" == 1 ]] || exit 0
  grep -qx 'Status: Connected' <<< "$status" || exit 0
  current_server=$(sed -n 's/^Hostname: //p' <<< "$status")
  [[ -n "$current_server" && "$current_server" != "$target" ]] || exit 0
  printf '%s\n' "$now" > /run/nordvpn/yj-reconnect-at
  connect_target="${target%.nordvpn.com}"
  printf '%s\n' "Confirmed pin drift ($current_server != $target): reconnecting $connect_target" >&2
  # Never overwrite /var/lib/nordvpn/yj-server with an unapproved server if the pin fails.
  if ! connect_pinned_with_backoff "$connect_target"; then
    rm -f /run/nordvpn/ready
    printf '%s\n' "Pinned drift recovery failed for $target; keeping pin and failing closed" >&2
    [[ -n "${CONNECT_EXIT:-}" && -z "${YJ_CONNECT_RETRY_DELAYS:-}" ]] && exit 0 || exit 1
  fi
fi
# Remain alive even when the provider cannot recover. Real health remains false.
exit 0
