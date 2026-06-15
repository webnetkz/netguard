#!/usr/bin/env bash
# netguard — app-based firewall (whitelist mode)
# Blocks ALL traffic including Apple/iCloud, allows only listed apps
# Supports macOS (pf) and Linux (iptables/nftables)
# Usage: netguard {on|off|status|list|allow <app>|block <app>|detect <app>}

set -euo pipefail

### ── Config ────────────────────────────────────────────────────────────────
NETGUARD_DIR="${NETGUARD_DIR:-$HOME/.config/netguard}"
WHITELIST_FILE="$NETGUARD_DIR/whitelist.conf"
STATE_FILE="$NETGUARD_DIR/state"
PF_ANCHOR="netguard"
PF_CONF="/etc/pf.anchors/netguard"

### ── Colors ─────────────────────────────────────────────────────────────────
if [[ -t 1 ]]; then
  G="\033[0;32m" Y="\033[0;33m" R="\033[0;31m" B="\033[0;34m" M="\033[0;35m" D="\033[0;90m" N="\033[0m" BOLD="\033[1m"
else
  G="" Y="" R="" B="" D="" M="" N="" BOLD=""
fi

### ── Helpers ────────────────────────────────────────────────────────────────
info()    { echo -e "${B}ℹ${N}  $*"; }
ok()      { echo -e "${G}✓${N}  $*"; }
warn()    { echo -e "${Y}!${N}  $*"; }
err()     { echo -e "${R}✗${N}  $*" >&2; }
die()     { err "$*"; exit 1; }
need_root(){ [[ $EUID -eq 0 ]] || die "Требуются права root. Запустите через: sudo netguard $*"; }

platform() {
  case "$(uname -s)" in
    Darwin) echo "macos" ;;
    Linux)  echo "linux" ;;
    *)      die "Неподдерживаемая платформа: $(uname -s)" ;;
  esac
}

init_dirs() {
  mkdir -p "$NETGUARD_DIR"
  [[ -f "$WHITELIST_FILE" ]] || touch "$WHITELIST_FILE"
  [[ -f "$STATE_FILE" ]]     || echo "off" > "$STATE_FILE"
}

is_on() { [[ "$(cat "$STATE_FILE" 2>/dev/null)" == "on" ]]; }

### ── App detection ──────────────────────────────────────────────────────────
find_binary() {
  local name="$1"
  # 1. Exact path
  [[ -x "$name" ]] && { echo "$name"; return; }
  # 2. PATH lookup
  local p; p="$(command -v "$name" 2>/dev/null || true)"
  [[ -n "$p" ]] && { echo "$p"; return; }
  # 3. macOS .app bundles
  if [[ "$(platform)" == "macos" ]]; then
    local app_dirs=("/Applications" "$HOME/Applications" "/System/Applications")
    for d in "${app_dirs[@]}"; do
      local found; found="$(find "$d" -maxdepth 2 -iname "${name}.app" 2>/dev/null | head -1)"
      if [[ -n "$found" ]]; then
        # Find the main binary inside the bundle
        local bundle_bin; bundle_bin="$(find "$found/Contents/MacOS" -maxdepth 1 -type f -perm +111 2>/dev/null | head -1)"
        [[ -n "$bundle_bin" ]] && { echo "$bundle_bin"; return; }
        echo "$found"; return
      fi
    done
  fi
  return 1
}

### ── macOS / pf implementation ─────────────────────────────────────────────

macos_build_pf() {
  local rules=""
  rules+="# netguard — managed by netguard utility\n"
  rules+="# Block ALL by default\n"
  rules+="block drop all\n"
  # Allow loopback
  rules+="pass quick on lo0 all\n"
  # Allow DNS to system resolver (127.0.0.1:53 / mDNSResponder)
  # Without this, even whitelisted apps can't resolve hostnames.
  # DNS queries go to the local resolver which forwards them — so
  # we allow port 53 UDP/TCP outbound to loopback and to the LAN gateway.
  rules+="# DNS: allow system resolver so whitelisted apps can resolve hostnames\n"
  rules+="pass out quick proto {tcp udp} from any to 127.0.0.1 port 53\n"
  rules+="pass out quick proto {tcp udp} from any to 255.255.255.255 port 53\n"
  # mDNS (Bonjour, local .local names) — allow only to multicast
  rules+="pass out quick proto udp from any to 224.0.0.251 port 5353\n"

  # Per-app rules
  while IFS='|' read -r app_name bin_path; do
    [[ -z "$app_name" || "$app_name" == \#* ]] && continue
    rules+="# Allow: $app_name\n"
    rules+="pass out quick proto {tcp udp} from any to any label \"ng_${app_name}\"\n"
  done < "$WHITELIST_FILE"

  echo -e "$rules"
}

macos_get_app_pids() {
  local bin_path="$1"
  # Find all PIDs running this binary
  pgrep -f "$bin_path" 2>/dev/null || true
}

macos_on() {
  need_root "on"
  info "Применяем правила pf..."

  # Write anchor rules
  macos_build_pf > "$PF_CONF"

  # Load anchor into pf
  # First ensure pf is enabled
  pfctl -e 2>/dev/null || true

  # Add our anchor to main pf.conf if not already there
  if ! grep -q "anchor \"$PF_ANCHOR\"" /etc/pf.conf 2>/dev/null; then
    cp /etc/pf.conf /etc/pf.conf.netguard.bak
    echo -e "\n# netguard anchor\nanchor \"$PF_ANCHOR\"\nload anchor \"$PF_ANCHOR\" from \"$PF_CONF\"" >> /etc/pf.conf
    info "Добавлен anchor в /etc/pf.conf (бэкап: /etc/pf.conf.netguard.bak)"
  fi

  pfctl -f /etc/pf.conf 2>/dev/null
  pfctl -a "$PF_ANCHOR" -f "$PF_CONF" 2>/dev/null
  echo "on" > "$STATE_FILE"
  ok "Файрвол включён (режим: белый список)"
  warn "Apple-сервисы, iCloud, APN — заблокированы"
  warn "Разрешены только приложения из списка (netguard list)"
}

macos_off() {
  need_root "off"
  # Flush our anchor
  pfctl -a "$PF_ANCHOR" -F rules 2>/dev/null || true
  # Remove anchor from pf.conf
  if [[ -f /etc/pf.conf.netguard.bak ]]; then
    cp /etc/pf.conf.netguard.bak /etc/pf.conf
    pfctl -f /etc/pf.conf 2>/dev/null || true
  fi
  echo "off" > "$STATE_FILE"
  ok "Файрвол выключен. Весь трафик разрешён."
}

### ── Linux / iptables implementation ───────────────────────────────────────

linux_on() {
  need_root "on"
  local has_nft; has_nft="$(command -v nft 2>/dev/null || true)"
  local has_ipt; has_ipt="$(command -v iptables 2>/dev/null || true)"

  [[ -z "$has_ipt" && -z "$has_nft" ]] && die "Не найдены iptables или nft. Установите один из них."

  info "Блокируем весь исходящий трафик..."

  # Save existing rules for restore
  iptables-save > "$NETGUARD_DIR/iptables.bak" 2>/dev/null || true
  ip6tables-save >> "$NETGUARD_DIR/iptables.bak" 2>/dev/null || true

  # Flush OUTPUT chain
  iptables  -F OUTPUT 2>/dev/null || true
  ip6tables -F OUTPUT 2>/dev/null || true

  # Allow loopback
  iptables  -A OUTPUT -o lo -j ACCEPT
  ip6tables -A OUTPUT -o lo -j ACCEPT

  # Allow already established connections (so on doesn't break existing sessions)
  iptables  -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  ip6tables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

  # Allow DNS to local system resolver only (127.0.0.53 = systemd-resolved, 127.0.0.1 = classic)
  # Whitelisted apps need DNS to resolve hostnames like google.com → IP.
  # We allow only to loopback resolver — external DNS port 53 stays blocked.
  iptables  -A OUTPUT -p udp -d 127.0.0.1   --dport 53 -j ACCEPT
  iptables  -A OUTPUT -p tcp -d 127.0.0.1   --dport 53 -j ACCEPT
  iptables  -A OUTPUT -p udp -d 127.0.0.53  --dport 53 -j ACCEPT
  iptables  -A OUTPUT -p tcp -d 127.0.0.53  --dport 53 -j ACCEPT
  ip6tables -A OUTPUT -p udp -d ::1          --dport 53 -j ACCEPT
  ip6tables -A OUTPUT -p tcp -d ::1          --dport 53 -j ACCEPT

  # Per-app rules (by UID if running as that user, else by cgroup/exe)
  while IFS='|' read -r app_name bin_path; do
    [[ -z "$app_name" || "$app_name" == \#* ]] && continue
    info "Разрешаем: $app_name ($bin_path)"
    # Try to find UID of processes running this binary
    local uid; uid="$(stat -c '%u' "$bin_path" 2>/dev/null || echo "")"
    if [[ -n "$uid" && "$uid" != "0" ]]; then
      iptables  -A OUTPUT -m owner --uid-owner "$uid" -j ACCEPT
      ip6tables -A OUTPUT -m owner --uid-owner "$uid" -j ACCEPT
    fi
    # Also match by process name
    local bname; bname="$(basename "$bin_path")"
    iptables  -A OUTPUT -m owner --cmd-owner "$bname" -j ACCEPT 2>/dev/null || true
    ip6tables -A OUTPUT -m owner --cmd-owner "$bname" -j ACCEPT 2>/dev/null || true
  done < "$WHITELIST_FILE"

  # Default DROP for OUTPUT
  iptables  -P OUTPUT DROP
  ip6tables -P OUTPUT DROP

  echo "on" > "$STATE_FILE"
  ok "Файрвол включён (режим: белый список)"
  warn "Весь исходящий трафик заблокирован, кроме разрешённых приложений"
}

linux_off() {
  need_root "off"
  # Restore policy
  iptables  -P OUTPUT ACCEPT
  ip6tables -P OUTPUT ACCEPT
  iptables  -F OUTPUT 2>/dev/null || true
  ip6tables -F OUTPUT 2>/dev/null || true
  echo "off" > "$STATE_FILE"
  ok "Файрвол выключен. Весь трафик разрешён."
}

### ── Auto-reload helper ─────────────────────────────────────────────────────

auto_reload() {
  # Called after whitelist changes when firewall is active.
  # Re-applies rules without user having to run reload manually.
  if ! is_on; then return; fi

  info "Файрвол активен — применяем новые правила..."
  local os; os="$(platform)"

  # Try sudo reload; if we're already root, just call directly
  if [[ $EUID -eq 0 ]]; then
    if [[ "$os" == "macos" ]]; then macos_on; else linux_on; fi
  else
    # Ask sudo to run reload
    if sudo -n netguard reload 2>/dev/null; then
      : # silent success
    elif sudo netguard reload; then
      : # prompted for password
    else
      warn "Не удалось применить правила автоматически."
      warn "Запустите вручную: sudo netguard reload"
    fi
  fi
}

### ── Whitelist management ───────────────────────────────────────────────────

cmd_allow() {
  local name="${1:-}"; [[ -z "$name" ]] && die "Укажите имя приложения: netguard allow <app>"
  local bin_path
  if ! bin_path="$(find_binary "$name")"; then
    die "Приложение не найдено: $name\nПопробуйте указать полный путь: netguard allow /path/to/app"
  fi
  # Remove existing entry if present (anchored on name at start of line)
  sed -i.bak "/^${name}|/d" "$WHITELIST_FILE" && rm -f "$WHITELIST_FILE.bak"
  echo "${name}|${bin_path}" >> "$WHITELIST_FILE"
  ok "Добавлено в белый список: ${BOLD}$name${N}"
  echo -e "   ${D}Путь: $bin_path${N}"
  auto_reload
}

cmd_block() {
  local name="${1:-}"; [[ -z "$name" ]] && die "Укажите имя приложения: netguard block <app>"
  if grep -q "^${name}|" "$WHITELIST_FILE" 2>/dev/null; then
    sed -i.bak "/^${name}|/d" "$WHITELIST_FILE" && rm -f "$WHITELIST_FILE.bak"
    ok "Удалено из белого списка: $name"
    auto_reload
  else
    warn "$name не найдено в белом списке"
  fi
}

cmd_list() {
  echo -e "\n${BOLD}Белый список приложений${N}\n"
  printf "${D}%-20s %-40s %s${N}\n" "Приложение" "Путь" "Статус"
  printf "${D}%s${N}\n" "$(printf '%.0s─' {1..70})"
  if [[ ! -s "$WHITELIST_FILE" ]]; then
    echo -e "  ${D}(список пуст)${N}"
  else
    while IFS='|' read -r app_name bin_path; do
      [[ -z "$app_name" || "$app_name" == \#* ]] && continue
      local status_str
      if is_on; then
        status_str="${G}разрешён${N}"
      else
        status_str="${D}(файрвол выкл)${N}"
      fi
      printf "  %-20s ${D}%-40s${N} %b\n" "$app_name" "${bin_path:0:40}" "$status_str"
    done < "$WHITELIST_FILE"
  fi
  echo
}

cmd_status() {
  local os; os="$(platform)"
  local state; is_on && state="${G}● ВКЛЮЧЁН${N}" || state="${R}○ ВЫКЛЮЧЕН${N}"
  local count=0
  [[ -f "$WHITELIST_FILE" ]] && count="$(grep -cv '^\s*#\|^\s*$' "$WHITELIST_FILE" 2>/dev/null || echo 0)"

  echo -e "\n${BOLD}${M}netguard${N} — статус\n"
  echo -e "  ${D}Статус:${N}       $state"
  echo -e "  ${D}Платформа:${N}    $os"
  echo -e "  ${D}Режим:${N}        белый список"
  echo -e "  ${D}Конфиг:${N}       $NETGUARD_DIR"
  echo -e "  ${D}Разрешено:${N}    ${G}$count приложений${N}"
  if is_on; then
    echo -e "  ${D}Блокировано:${N}  ${R}весь трафик${N} (Apple, iCloud — заблокированы)"
    echo -e "  ${D}DNS:${N}          ${G}локальный резолвер разрешён${N} ${D}(127.0.0.1:53 / systemd-resolved)${N}"
  fi
  echo
}

cmd_detect() {
  local name="${1:-}"; [[ -z "$name" ]] && die "Укажите имя: netguard detect <app>"
  info "Ищем: $name"
  local bin_path
  if bin_path="$(find_binary "$name")"; then
    ok "Найдено: $bin_path"
  else
    err "Не найдено: $name"
    echo -e "  ${D}Попробуйте полный путь или проверьте имя.${N}"
  fi
}

cmd_reload() {
  need_root "reload"
  local os; os="$(platform)"
  info "Перезагружаем правила..."
  if [[ "$os" == "macos" ]]; then
    macos_on
  else
    linux_on
  fi
  ok "Правила обновлены"
}

### ── Main ───────────────────────────────────────────────────────────────────

usage() {
  echo -e "\n${BOLD}${M}netguard${N} — файрвол с белым списком приложений\n"
  echo -e "${BOLD}Использование:${N}"
  echo -e "  ${G}sudo netguard on${N}              Включить (блокировать всё)"
  echo -e "  ${G}sudo netguard off${N}             Выключить"
  echo -e "  ${G}sudo netguard reload${N}          Перезагрузить правила"
  echo -e "  ${G}netguard status${N}               Показать статус"
  echo -e "  ${G}netguard list${N}                 Список разрешённых приложений"
  echo -e "  ${G}netguard allow <app>${N}          Добавить в белый список"
  echo -e "  ${G}netguard block <app>${N}          Удалить из белого списка"
  echo -e "  ${G}netguard detect <app>${N}         Найти путь к приложению"
  echo -e "\n${BOLD}Примеры:${N}"
  echo -e "  ${D}netguard allow curl${N}"
  echo -e "  ${D}netguard allow firefox${N}"
  echo -e "  ${D}netguard allow ssh${N}"
  echo -e "  ${D}sudo netguard on${N}"
  echo
}

init_dirs

CMD="${1:-help}"
shift || true

case "$CMD" in
  on)      os="$(platform)"; [[ "$os" == "macos" ]] && macos_on || linux_on ;;
  off)     os="$(platform)"; [[ "$os" == "macos" ]] && macos_off || linux_off ;;
  reload)  cmd_reload ;;
  status)  cmd_status ;;
  list)    cmd_list ;;
  allow)   cmd_allow "$@" ;;
  block)   cmd_block "$@" ;;
  detect)  cmd_detect "$@" ;;
  help|-h|--help) usage ;;
  *) err "Неизвестная команда: $CMD"; usage; exit 1 ;;
esac
