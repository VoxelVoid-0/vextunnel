#!/usr/bin/env bash
set -euo pipefail

readonly INSTALL_BIN="/usr/local/bin/vextunnel"
readonly INSTALL_LINK="/usr/local/bin/vex"
readonly USR_BIN_VEX="/usr/bin/vex"
readonly USR_BIN_VEXTUNNEL="/usr/bin/vextunnel"
readonly SERVICE_USER="vextunnel"
readonly SERVICE_GROUP="vextunnel"
readonly CONFIG_DIR="/etc/vextunnel"
readonly DATA_DIR="/var/lib/vextunnel"
readonly RUN_DIR="/run/vextunnel"
readonly UNIT_MAIN="/etc/systemd/system/vextunnel.service"
readonly UNIT_QDISC="/etc/systemd/system/vextunnel-qdisc.service"
readonly UNIT_FIREWALL="/etc/systemd/system/vextunnel-firewall.service"
readonly SYSCTL_DROPIN="/etc/sysctl.d/99-vextunnel-tuning.conf"
readonly F2B_FILTER="/etc/fail2ban/filter.d/vextunnel.conf"
readonly F2B_JAIL="/etc/fail2ban/jail.d/vextunnel.conf"
readonly CERTBOT_DEPLOY_HOOK="/etc/letsencrypt/renewal-hooks/deploy/vextunnel-cert-sync.sh"

PURGE="false"

log_step() {
    printf '[STEP] %s\n' "$*"
}

log_info() {
    printf '[INFO] %s\n' "$*"
}

die() {
    printf '[ERROR] %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Usage: uninstall.sh [OPTIONS]

Uninstall VexTunnel v2 binary and systemd units.
Preserves /etc/vextunnel and /var/lib/vextunnel by default.

Options:
  --purge      Also remove config, SQLite DB/hostkeys, sysops drop-ins, and system user
  -h, --help   Show this help message and exit
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --purge)
                PURGE="true"
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                printf '[ERROR] Unknown argument: %s\n\n' "$1" >&2
                usage >&2
                exit 2
                ;;
        esac
    done
}

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        die "This uninstaller must run as root (try: sudo bash $0)."
    fi
}

stop_and_disable_units() {
    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        log_step "Stopping and disabling systemd services"
        systemctl stop vextunnel.service >/dev/null 2>&1 || true
        systemctl disable vextunnel.service >/dev/null 2>&1 || true
        systemctl stop vextunnel-qdisc.service >/dev/null 2>&1 || true
        systemctl disable vextunnel-qdisc.service >/dev/null 2>&1 || true
        systemctl stop vextunnel-firewall.service >/dev/null 2>&1 || true
        systemctl disable vextunnel-firewall.service >/dev/null 2>&1 || true
    fi

    log_step "Removing systemd unit files"
    rm -f -- "${UNIT_MAIN}" "${UNIT_QDISC}" "${UNIT_FIREWALL}"

    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl reset-failed >/dev/null 2>&1 || true
    fi
}

remove_binary_and_runtime() {
    log_step "Removing ${INSTALL_BIN}, ${INSTALL_LINK}, /usr/bin symlinks, and ${RUN_DIR}"
    rm -f -- "${INSTALL_BIN}" "${INSTALL_LINK}"
    if [[ -L "${USR_BIN_VEX}" ]]; then
        rm -f -- "${USR_BIN_VEX}"
    fi
    if [[ -L "${USR_BIN_VEXTUNNEL}" ]]; then
        rm -f -- "${USR_BIN_VEXTUNNEL}"
    fi
    rm -rf -- "${RUN_DIR}"
}

purge_data_and_user() {
    log_step "Purging configuration, database, hostkeys, and drop-in files"
    rm -rf -- "${CONFIG_DIR}" "${DATA_DIR}"
    rm -f -- "${SYSCTL_DROPIN}" "${F2B_FILTER}" "${F2B_JAIL}" "${CERTBOT_DEPLOY_HOOK}" "${UNIT_FIREWALL}"

    if command -v fail2ban-client >/dev/null 2>&1; then
        fail2ban-client reload >/dev/null 2>&1 || true
    fi

    if command -v iptables >/dev/null 2>&1; then
        log_step "Cleaning VEXTUNNEL_IN and VEXTUNNEL_OUT iptables chains"
        while iptables -C INPUT -j VEXTUNNEL_IN >/dev/null 2>&1; do
            iptables -D INPUT -j VEXTUNNEL_IN >/dev/null 2>&1 || break
        done
        iptables -F VEXTUNNEL_IN >/dev/null 2>&1 || true
        iptables -X VEXTUNNEL_IN >/dev/null 2>&1 || true

        while iptables -C OUTPUT -j VEXTUNNEL_OUT >/dev/null 2>&1; do
            iptables -D OUTPUT -j VEXTUNNEL_OUT >/dev/null 2>&1 || break
        done
        iptables -F VEXTUNNEL_OUT >/dev/null 2>&1 || true
        iptables -X VEXTUNNEL_OUT >/dev/null 2>&1 || true
    fi

    if id -u "${SERVICE_USER}" >/dev/null 2>&1; then
        userdel "${SERVICE_USER}" || true
        log_info "Removed system user '${SERVICE_USER}'"
    fi
    if getent group "${SERVICE_GROUP}" >/dev/null 2>&1; then
        groupdel "${SERVICE_GROUP}" || true
        log_info "Removed system group '${SERVICE_GROUP}'"
    fi
}

main() {
    parse_args "$@"
    require_root

    stop_and_disable_units
    remove_binary_and_runtime

    if [[ "${PURGE}" == "true" ]]; then
        purge_data_and_user
        log_info "VexTunnel v2 has been completely purged."
    else
        log_info "VexTunnel v2 binary and systemd units removed."
        log_info "Preserved ${CONFIG_DIR} and ${DATA_DIR} (re-run with --purge to delete all data)."
    fi
}

main "$@"
