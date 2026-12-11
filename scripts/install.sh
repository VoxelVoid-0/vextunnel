#!/usr/bin/env bash
set -euo pipefail

readonly REPO="VoxelVoid-0/vextunnel"
readonly INSTALL_BIN="/usr/local/bin/vextunnel"
readonly INSTALL_LINK="/usr/local/bin/vex"
readonly USR_BIN_DIR="/usr/bin"
readonly USR_BIN_VEX="/usr/bin/vex"
readonly USR_BIN_VEXTUNNEL="/usr/bin/vextunnel"
readonly SERVICE_USER="vextunnel"
readonly SERVICE_GROUP="vextunnel"
readonly CONFIG_DIR="/etc/vextunnel"
readonly CONFIG_FILE="/etc/vextunnel/config.json"
readonly DATA_DIR="/var/lib/vextunnel"
readonly HOSTKEY_DIR="/var/lib/vextunnel/hostkeys"
readonly BACKUP_DIR="/var/lib/vextunnel/backups"
readonly BACKUP_BIN="/var/lib/vextunnel/backups/vextunnel.prev"
readonly UNIT_FILE="/etc/systemd/system/vextunnel.service"

VERSION="latest"
LOCAL_BIN=""
NO_START="false"
ROLLBACK="false"
BACKUP_CREATED="false"
TMP_DIR=""

log_step() {
    printf '[STEP] %s\n' "$*"
}

log_info() {
    printf '[INFO] %s\n' "$*"
}

log_warn() {
    printf '[WARN] %s\n' "$*" >&2
}

die() {
    printf '[ERROR] %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Usage: install.sh [OPTIONS]

Install or upgrade VexTunnel v2 on Linux (amd64 / arm64).

Options:
  --version <tag|latest>   Release tag to install (default: latest)
  --local-bin <path>       Install from a local vextunnel binary instead of GitHub
  --no-start               Install unit without enabling or starting systemd service
  --rollback               Restore previous binary from backups/vextunnel.prev and restart
  -h, --help               Show this help message and exit
EOF
}

cleanup() {
    if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
        rm -rf -- "${TMP_DIR}"
    fi
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --version)
                [[ $# -ge 2 ]] || {
                    usage >&2
                    exit 2
                }
                VERSION="$2"
                shift 2
                ;;
            --local-bin)
                [[ $# -ge 2 ]] || {
                    usage >&2
                    exit 2
                }
                LOCAL_BIN="$2"
                shift 2
                ;;
            --no-start)
                NO_START="true"
                shift
                ;;
            --rollback)
                ROLLBACK="true"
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

    if [[ -z "${VERSION}" ]] || [[ "${VERSION}" == *".."* ]] || [[ ! "${VERSION}" =~ ^(latest|v?[0-9A-Za-z._-]+)$ ]]; then
        die "Invalid --version value: '${VERSION}'"
    fi
}

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        die "This installer must run as root (try: sudo bash $0)."
    fi
}

detect_platform() {
    local os_name machine
    os_name="$(uname -s)"
    if [[ "${os_name}" != "Linux" ]]; then
        die "Unsupported OS '${os_name}'. VexTunnel installer supports Linux only."
    fi

    machine="$(uname -m)"
    case "${machine}" in
        x86_64|amd64)
            ARCH="amd64"
            ;;
        aarch64|arm64)
            ARCH="arm64"
            ;;
        *)
            die "Unsupported architecture '${machine}'. Supported: x86_64/amd64, aarch64/arm64."
            ;;
    esac
    log_info "Detected platform: linux/${ARCH}"
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "Required command '$1' was not found in PATH."
}

acquire_binary() {
    if [[ -n "${LOCAL_BIN}" ]]; then
        log_step "Using local binary: ${LOCAL_BIN}"
        [[ -f "${LOCAL_BIN}" ]] || die "Local binary not found: ${LOCAL_BIN}"
        [[ -s "${LOCAL_BIN}" ]] || die "Local binary is empty: ${LOCAL_BIN}"
        cp -- "${LOCAL_BIN}" "${TMP_DIR}/vextunnel"
        return 0
    fi

    require_cmd curl
    require_cmd sha256sum

    local asset_name base_url checksum_line expected_sha
    asset_name="vextunnel-linux-${ARCH}"
    if [[ "${VERSION}" == "latest" ]]; then
        base_url="https://github.com/${REPO}/releases/latest/download"
    else
        base_url="https://github.com/${REPO}/releases/download/${VERSION}"
    fi

    log_step "Downloading ${asset_name} (${VERSION}) from GitHub Releases"
    curl -fsSL --retry 3 --retry-delay 2 --proto '=https' --tlsv1.2 \
        -o "${TMP_DIR}/${asset_name}" "${base_url}/${asset_name}" \
        || die "Failed to download ${base_url}/${asset_name}"

    curl -fsSL --retry 3 --retry-delay 2 --proto '=https' --tlsv1.2 \
        -o "${TMP_DIR}/checksums.txt" "${base_url}/checksums.txt" \
        || die "Failed to download ${base_url}/checksums.txt"

    log_step "Verifying SHA-256 checksum"
    checksum_line="$(grep -E "^[0-9a-fA-F]{64}[[:space:]]+(\\./)?${asset_name}\$" "${TMP_DIR}/checksums.txt" | head -n 1 || true)"
    [[ -n "${checksum_line}" ]] || die "Checksum entry for '${asset_name}' not found in checksums.txt"

    expected_sha="${checksum_line%%[[:space:]]*}"
    (
        cd "${TMP_DIR}"
        printf '%s  %s\n' "${expected_sha}" "${asset_name}" | sha256sum -c -
    ) || die "SHA-256 verification failed for ${asset_name}"

    mv -f -- "${TMP_DIR}/${asset_name}" "${TMP_DIR}/vextunnel"
}

atomic_install_file() {
    local src="$1" dst="$2" mode="$3" owner="$4" group="$5"
    local dst_dir stage_file
    dst_dir="$(dirname "${dst}")"
    install -d -m 0755 "${dst_dir}"
    stage_file="${dst_dir}/.$(basename "${dst}").tmp.$$"
    install -o "${owner}" -g "${group}" -m "${mode}" "${src}" "${stage_file}"
    mv -f -- "${stage_file}" "${dst}"
}

backup_existing_binary() {
    if [[ -f "${INSTALL_BIN}" ]] && [[ -s "${INSTALL_BIN}" ]]; then
        log_step "Backing up existing binary to ${BACKUP_BIN}"
        if [[ ! -d "${BACKUP_DIR}" ]]; then
            install -d -m 0700 "${BACKUP_DIR}"
        fi
        local stage_bak
        stage_bak="${BACKUP_DIR}/.vextunnel.prev.tmp.$$"
        install -o root -g root -m 0755 "${INSTALL_BIN}" "${stage_bak}"
        mv -f -- "${stage_bak}" "${BACKUP_BIN}"
        BACKUP_CREATED="true"
    fi
}

ensure_usr_bin_symlinks() {
    if [[ ! -d "${USR_BIN_DIR}" ]] || [[ ! -w "${USR_BIN_DIR}" ]]; then
        return 0
    fi
    local local_bin_dir local_real usr_real
    local_bin_dir="$(dirname "${INSTALL_BIN}")"
    if command -v realpath >/dev/null 2>&1; then
        local_real="$(realpath "${local_bin_dir}" 2>/dev/null || printf '%s' "${local_bin_dir}")"
        usr_real="$(realpath "${USR_BIN_DIR}" 2>/dev/null || printf '%s' "${USR_BIN_DIR}")"
    else
        local_real="$(readlink -f "${local_bin_dir}" 2>/dev/null || printf '%s' "${local_bin_dir}")"
        usr_real="$(readlink -f "${USR_BIN_DIR}" 2>/dev/null || printf '%s' "${USR_BIN_DIR}")"
    fi
    if [[ "${local_real}" == "${usr_real}" ]]; then
        return 0
    fi
    ln -sfn -- "${INSTALL_BIN}" "${USR_BIN_VEX}"
    ln -sfn -- "${INSTALL_BIN}" "${USR_BIN_VEXTUNNEL}"
    log_info "sudo secure_path symlinks ready: ${USR_BIN_VEX}, ${USR_BIN_VEXTUNNEL} -> ${INSTALL_BIN}"
}

install_binary() {
    backup_existing_binary
    log_step "Installing binary atomically to ${INSTALL_BIN}"
    atomic_install_file "${TMP_DIR}/vextunnel" "${INSTALL_BIN}" 0755 root root
    ln -sfn -- "${INSTALL_BIN}" "${INSTALL_LINK}"
    ensure_usr_bin_symlinks
    log_info "Installed: $("${INSTALL_BIN}" version 2>/dev/null || printf '%s' "${INSTALL_BIN}")"
    log_info "Shortcut ready: ${INSTALL_LINK} -> ${INSTALL_BIN}"
}

rollback_binary() {
    [[ -f "${BACKUP_BIN}" ]] || die "Previous binary backup not found: ${BACKUP_BIN}"
    [[ -s "${BACKUP_BIN}" ]] || die "Previous binary backup is empty: ${BACKUP_BIN}"

    log_step "Restoring ${BACKUP_BIN} atomically to ${INSTALL_BIN}"
    atomic_install_file "${BACKUP_BIN}" "${INSTALL_BIN}" 0755 root root
    ln -sfn -- "${INSTALL_BIN}" "${INSTALL_LINK}"
    ensure_usr_bin_symlinks

    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        systemctl restart vextunnel.service \
            || die "Failed to restart vextunnel.service after rollback."
        sleep 2
        systemctl is-active --quiet vextunnel.service \
            || die "vextunnel.service is not active after rollback. Check: journalctl -u vextunnel.service -n 50 --no-pager"
        log_info "Rollback complete; vextunnel.service is active and running."
    else
        log_info "Rollback complete (systemd not running; binary restored to ${INSTALL_BIN})."
    fi
}

resolve_nologin_shell() {
    if [[ -x /usr/sbin/nologin ]]; then
        printf '%s' "/usr/sbin/nologin"
    elif [[ -x /sbin/nologin ]]; then
        printf '%s' "/sbin/nologin"
    else
        printf '%s' "/bin/false"
    fi
}

ensure_user_and_dirs() {
    local nologin_shell
    nologin_shell="$(resolve_nologin_shell)"

    log_step "Ensuring system group/user '${SERVICE_USER}' and FHS directories"
    if ! getent group "${SERVICE_GROUP}" >/dev/null 2>&1; then
        groupadd --system "${SERVICE_GROUP}"
        log_info "Created system group '${SERVICE_GROUP}'"
    fi

    if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
        useradd --system \
            --gid "${SERVICE_GROUP}" \
            --home-dir "${DATA_DIR}" \
            --no-create-home \
            --shell "${nologin_shell}" \
            --comment "VexTunnel VPN Daemon" \
            "${SERVICE_USER}"
        log_info "Created system user '${SERVICE_USER}'"
    fi

    install -d -o root -g "${SERVICE_GROUP}" -m 0750 "${CONFIG_DIR}"
    install -d -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" -m 0700 "${DATA_DIR}"
    install -d -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" -m 0700 "${HOSTKEY_DIR}"
    install -d -o "${SERVICE_USER}" -g "${SERVICE_GROUP}" -m 0700 "${BACKUP_DIR}"
}

is_valid_ipv4() {
    local ip="$1"
    local octet
    local -a octets=()

    [[ "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS='.' read -r -a octets <<< "${ip}"
    [[ "${#octets[@]}" -eq 4 ]] || return 1
    for octet in "${octets[@]}"; do
        [[ "${octet}" =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
        (( octet >= 0 && octet <= 255 )) || return 1
    done
    return 0
}

detect_public_ipv4() {
    local candidate=""
    if command -v curl >/dev/null 2>&1; then
        for url in "https://api.ipify.org" "https://ifconfig.me/ip"; do
            candidate="$(curl -4fsS --max-time 3 "${url}" 2>/dev/null | tr -d '[:space:]' || true)"
            if is_valid_ipv4 "${candidate}"; then
                printf '%s' "${candidate}"
                return 0
            fi
        done
    fi
    return 0
}

ensure_default_config() {
    if [[ -f "${CONFIG_FILE}" ]]; then
        log_info "Preserving existing ${CONFIG_FILE}"
        return 0
    fi

    log_step "Generating default production config at ${CONFIG_FILE}"
    local public_host tmp_cfg
    public_host="$(detect_public_ipv4)"
    if [[ -n "${public_host}" ]]; then
        log_info "Detected public IPv4 for portal.public_host: ${public_host}"
    else
        log_warn "Could not auto-detect public IPv4; leaving portal.public_host empty"
    fi

    tmp_cfg="${TMP_DIR}/config.json"
    cat > "${tmp_cfg}" <<EOF
{
  "listeners": [
    {
      "addr": ":80",
      "mode": "ws",
      "enabled": true
    }
  ],
  "allow_non_ws_payloads": true,
  "send_100_continue": true,
  "legacy_ssh_compat": false,
  "hostkey_dir": "/var/lib/vextunnel/hostkeys",
  "db_path": "/var/lib/vextunnel/vextunnel.db",
  "accounting_flush_sec": 15,
  "auth_max_failures": 10,
  "auth_ban_sec": 300,
  "block_torrent": true,
  "udpgw_enabled": true,
  "udpgw_port": 7300,
  "udpgw_max_conns_per_client": 512,
  "udpgw_idle_timeout_sec": 90,
  "udpgw_dns_timeout_sec": 15,
  "admin_api": {
    "enabled": true,
    "socket_path": "/run/vextunnel/admin.sock",
    "socket_mode": "0660",
    "backup_dir": "/var/lib/vextunnel/backups"
  },
  "portal": {
    "enabled": true,
    "listen_addr": "127.0.0.1:8088",
    "title": "VexTunnel",
    "rate_limit_per_min": 30,
    "public_host": "${public_host}",
    "public_port": 80
  },
  "notify": {
    "enabled": false,
    "timeout_sec": 10,
    "cooldown_sec": 300,
    "queue_size": 64,
    "events": {
      "daemon_lifecycle": true,
      "brute_force_ban": true,
      "quota_alerts": true,
      "user_expired": true
    }
  }
}
EOF
    install -o root -g "${SERVICE_GROUP}" -m 0640 "${tmp_cfg}" "${CONFIG_FILE}"
}

compute_gomemlimit() {
    local mem_kb="" mem_mib=512
    if [[ -r /proc/meminfo ]]; then
        mem_kb="$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || true)"
    fi
    if [[ "${mem_kb}" =~ ^[0-9]+$ ]] && [[ "${mem_kb}" -gt 0 ]]; then
        mem_mib="$(( (mem_kb * 70) / 100 / 1024 ))"
        if [[ "${mem_mib}" -lt 256 ]]; then
            mem_mib=256
        elif [[ "${mem_mib}" -gt 8192 ]]; then
            mem_mib=8192
        fi
    fi
    printf '%sMiB' "${mem_mib}"
}

install_systemd_unit() {
    local gomemlimit tmp_unit
    gomemlimit="$(compute_gomemlimit)"
    log_step "Installing systemd unit ${UNIT_FILE} (GOMEMLIMIT=${gomemlimit})"

    tmp_unit="${TMP_DIR}/vextunnel.service"
    cat > "${tmp_unit}" <<EOF
[Unit]
Description=VexTunnel v2 SSH-over-WebSocket Core
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_GROUP}
ExecStart=${INSTALL_BIN} serve --config ${CONFIG_FILE}
RuntimeDirectory=vextunnel
RuntimeDirectoryMode=0750

AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

ProtectSystem=strict
ReadWritePaths=/var/lib/vextunnel /run/vextunnel
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_UNIX
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

# Dynamic GOMEMLIMIT (~70% of host RAM, templated by install.sh; e.g., 512MiB..8GiB)
Environment=GOMEMLIMIT=${gomemlimit}
LimitNOFILE=1000000
LimitNPROC=65535
Restart=always
RestartSec=3s
TimeoutStopSec=15s

[Install]
WantedBy=multi-user.target
EOF
    install -o root -g root -m 0644 "${tmp_unit}" "${UNIT_FILE}"

    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        systemctl daemon-reload
        if [[ "${NO_START}" == "true" ]]; then
            log_info "Skipping service enable/start (--no-start requested)."
            return 0
        fi
        log_step "Enabling and starting vextunnel.service"
        systemctl enable vextunnel.service
        local start_ok="true"
        if ! systemctl restart vextunnel.service; then
            start_ok="false"
        else
            sleep 2
            if ! systemctl is-active --quiet vextunnel.service; then
                start_ok="false"
            fi
        fi

        if [[ "${start_ok}" != "true" ]]; then
            if [[ "${BACKUP_CREATED}" == "true" ]] && [[ -s "${BACKUP_BIN}" ]]; then
                log_warn "vextunnel.service failed to stay active after upgrade; rolling back to ${BACKUP_BIN}"
                atomic_install_file "${BACKUP_BIN}" "${INSTALL_BIN}" 0755 root root
                ln -sfn -- "${INSTALL_BIN}" "${INSTALL_LINK}"
                systemctl restart vextunnel.service || true
                die "Upgrade failed to start vextunnel.service; automatic rollback restored ${BACKUP_BIN}. Check: journalctl -u vextunnel.service -n 50 --no-pager"
            fi
            die "vextunnel.service failed to start. Check: journalctl -u vextunnel.service -n 50 --no-pager"
        fi
        log_info "vextunnel.service is active and running."
    else
        log_warn "systemd does not appear to be running; installed ${UNIT_FILE} without starting."
    fi
}

print_next_steps() {
    cat <<'EOF'

VexTunnel v2 installation complete!

Next steps:
  1. Launch the interactive admin CLI (manage users, service control, tuning, firewall, fail2ban):
       sudo vex
     Tip: Choose Option 15 (Domain, SSL & Access Setup) to enable public HTTPS Sub Links & WSS.

  2. Run the built-in environment & security audit:
       sudo vextunnel doctor

  3. View live daemon logs:
       sudo journalctl -u vextunnel.service -f
EOF
}

main() {
    parse_args "$@"
    require_root
    detect_platform

    if [[ "${ROLLBACK}" == "true" ]]; then
        rollback_binary
        return 0
    fi

    TMP_DIR="$(mktemp -d)"
    trap cleanup EXIT

    acquire_binary
    ensure_user_and_dirs
    install_binary
    ensure_default_config
    install_systemd_unit
    print_next_steps
}

main "$@"
