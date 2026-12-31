#!/usr/bin/env bash
# install.sh — sys-bootstrap installer
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/frankwei98/SysBootstrap/main/scripts/install.sh | bash
#
# Supports: Debian 11+ / Ubuntu 22+

set -euo pipefail

REPO="frankwei98/SysBootstrap"
BINARY="sys-bootstrap"
INSTALL_DIR="/usr/local/bin"
GITHUB_API="https://api.github.com/repos/${REPO}/releases/latest"
REGION="overseas"
VERSION=""
LANG_CHOICE="en"
APT_MIRROR=""
RUN_MODE=""
DOWNLOAD_DIR=""
DOWNLOAD_PATH=""
CHECKSUM_PATH=""
VERIFIED_SHA256=""
ROOT_STAGE_DIR=""
ROOT_STAGE_PATH=""
CHILD_PID=""

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()    { echo -e "${GREEN}[INFO]${NC} $*" >&2; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*" >&2; }
error()   { echo -e "${RED}[ERROR]${NC} $*" >&2; }
die()     { error "$@"; exit 1; }

has_tty() {
    [[ -r /dev/tty && -w /dev/tty ]] && ( : < /dev/tty ) 2>/dev/null
}

current_euid() {
    echo "$EUID"
}

prompt_read() {
    local __var_name="$1"
    local __prompt="$2"
    local __value=""

    if has_tty; then
        read -r -p "$__prompt" __value < /dev/tty
    else
        read -r -p "$__prompt" __value
    fi

    printf -v "$__var_name" '%s' "$__value"
}

require_tty() {
    local message="${1:-This installer requires an interactive terminal.}"
    has_tty || die "$message"
}

run_with_tty() {
    local env_path status=0
    env_path=$(trusted_system_command env) || die "Trusted env is unavailable."
    if "$env_path" --default-signal=INT,QUIT /bin/true 2>/dev/null; then
        # Bash otherwise starts asynchronous jobs with SIGINT ignored.
        if has_tty; then
            "$env_path" --default-signal=INT,QUIT -- "$@" < /dev/tty &
        else
            "$env_path" --default-signal=INT,QUIT -- "$@" <&0 &
        fi
        CHILD_PID=$!
        wait "$CHILD_PID" || status=$?
        CHILD_PID=""
        return "$status"
    fi

    if has_tty; then
        "$@" < /dev/tty
        return
    fi
    "$@"
}

terminate_install() {
    local signal="$1" status="$2"
    trap '' HUP INT TERM
    if [[ -n "$CHILD_PID" ]]; then
        kill -s "$signal" "$CHILD_PID" 2>/dev/null || true
        wait "$CHILD_PID" || true
    fi
    exit "$status"
}

shell_reload_command() {
    local shell_path="${SHELL:-}"
    if [[ -z "$shell_path" || ! -x "$shell_path" ]]; then
        shell_path="/bin/bash"
    fi
    printf 'exec %q -l' "$shell_path"
}

reload_current_shell() {
    local shell_path="${SHELL:-}"
    if [[ -z "$shell_path" || ! -x "$shell_path" ]]; then
        shell_path="/bin/bash"
    fi
    if has_tty; then
        exec "$shell_path" -l < /dev/tty
    else
        exec "$shell_path" -l
    fi
}

maybe_reload_shell_after_temp_run() {
    local choice reload_cmd

    has_tty || return 0
    reload_cmd="$(shell_reload_command)"

    echo ""
    if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
        echo "如果刚安装了 Node.js、bun、Claude Code 或 Codex，当前 Shell 需要重新加载后才能立即使用。"
        prompt_read choice "现在重新加载登录 Shell？[Y/n]: "
    else
        echo "If you just installed Node.js, bun, Claude Code, or Codex, reload the current shell to use them immediately."
        prompt_read choice "Reload the login shell now? [Y/n]: "
    fi

    case "${choice:-Y}" in
        [Nn]*)
            if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
                info "稍后可手动运行：${reload_cmd}"
            else
                info "You can reload later with: ${reload_cmd}"
            fi
            ;;
        *)
            if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
                info "正在重新加载登录 Shell..."
            else
                info "Reloading login shell..."
            fi
            reload_current_shell
            ;;
    esac
}

init_download_paths() {
    local tmp_base="${TMPDIR:-/tmp}"
    local mktemp_path
    mktemp_path=$(trusted_system_command mktemp) || die "Trusted mktemp is unavailable."
    trap cleanup_download_dir EXIT
    trap 'terminate_install HUP 129' HUP
    trap 'terminate_install INT 130' INT
    trap 'terminate_install TERM 143' TERM
    DOWNLOAD_DIR=$("$mktemp_path" -d "${tmp_base%/}/${BINARY}.XXXXXX") || die "Failed to create temporary download directory."
    DOWNLOAD_PATH="${DOWNLOAD_DIR}/${BINARY}"
    CHECKSUM_PATH="${DOWNLOAD_DIR}/${BINARY}.sha256"
}

cleanup_download_dir() {
    local dir="${DOWNLOAD_DIR:-}"
    local rm_path

    cleanup_root_stage || true
    if [[ -n "$dir" && -d "$dir" ]]; then
        rm_path=$(trusted_system_command rm) || return 1
        "$rm_path" -rf -- "$dir"
    fi
}

can_use_sudo() {
    trusted_system_command sudo >/dev/null
}

can_run_as_root() {
    [[ $(current_euid) -eq 0 ]] || can_use_sudo
}

root_access_label() {
    if [[ $(current_euid) -eq 0 ]]; then
        if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
            echo "已具备（当前为 root）"
        else
            echo "granted (running as root)"
        fi
    elif can_use_sudo; then
        if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
            echo "可尝试（检测到 sudo，可能需要认证）"
        else
            echo "can attempt via sudo (may require authentication)"
        fi
    else
        if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
            echo "不可用（未找到 sudo）"
        else
            echo "unavailable (sudo not found)"
        fi
    fi
}

root_required_label() {
    if [[ $(current_euid) -eq 0 ]]; then
        if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
            echo "需要 root：当前为 root"
        else
            echo "requires root: running as root"
        fi
    elif can_use_sudo; then
        if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
            echo "需要 root：将尝试 sudo"
        else
            echo "requires root: will attempt sudo"
        fi
    else
        if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
            echo "需要 root：不可用，未找到 sudo"
        else
            echo "requires root: unavailable, sudo not found"
        fi
    fi
}

run_as_root() {
    local sudo_path
    local -a sudo_command

    if [[ $(current_euid) -eq 0 ]]; then
        "$@"
        return
    fi
    if sudo_path=$(trusted_system_command sudo); then
        sudo_command=("$sudo_path")
        if [[ "${ROOT_CLEANUP_NONINTERACTIVE:-}" == 1 ]]; then
            sudo_command+=(-n)
        fi
        "${sudo_command[@]}" -- "$@"
        return
    fi
    if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
        die "此操作需要 root 权限，但当前用户不是 root，且未找到 sudo。"
    else
        die "This operation requires root, but the current user is not root and sudo was not found."
    fi
}

trusted_system_command() {
    local name="$1"
    local candidate
    local -a candidates=()

    case "$name" in
        mktemp) candidates=(/usr/bin/mktemp /bin/mktemp) ;;
        install) candidates=(/usr/bin/install /bin/install) ;;
        chmod) candidates=(/usr/bin/chmod /bin/chmod) ;;
        mkdir) candidates=(/usr/bin/mkdir /bin/mkdir) ;;
        rm) candidates=(/usr/bin/rm /bin/rm) ;;
        mv) candidates=(/usr/bin/mv /bin/mv) ;;
        sudo) candidates=(/usr/bin/sudo /bin/sudo) ;;
        env) candidates=(/usr/bin/env /bin/env) ;;
        bash) candidates=(/bin/bash /usr/bin/bash) ;;
        apt-get) candidates=(/usr/bin/apt-get /bin/apt-get) ;;
        sha256sum) candidates=(/usr/bin/sha256sum /bin/sha256sum) ;;
        shasum) candidates=(/usr/bin/shasum) ;;
        *) return 1 ;;
    esac

    for candidate in "${candidates[@]}"; do
        if [[ -x "$candidate" ]]; then
            builtin printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

cleanup_root_stage() {
    local dir="${ROOT_STAGE_DIR:-}"
    local rm_path

    [[ -n "$dir" ]] || return 0
    case "$dir" in
        /tmp/sys-bootstrap.root.??????) ;;
        *)
            warn "Refusing to clean unexpected privileged staging path: ${dir}"
            return 1
            ;;
    esac

    if [[ ! -d "$dir" ]]; then
        ROOT_STAGE_PATH=""
        ROOT_STAGE_DIR=""
        return 0
    fi
    if ! rm_path=$(trusted_system_command rm); then
        warn "Cannot clean privileged staging: trusted coreutils are unavailable."
        return 1
    fi
    if ! ROOT_CLEANUP_NONINTERACTIVE=1 run_as_root "$rm_path" -rf -- "$dir"; then
        warn "Could not remove privileged staging directory ${dir} without asking for credentials."
        return 1
    fi
    ROOT_STAGE_PATH=""
    ROOT_STAGE_DIR=""
}

verify_root_staged_sha256() {
    local file="$1"
    local expected_hash="$2"
    local hash_path

    if hash_path=$(trusted_system_command sha256sum); then
        builtin printf '%s  %s\n' "$expected_hash" "$file" \
            | run_as_root "$hash_path" --check --status -
        return $?
    fi
    if hash_path=$(trusted_system_command shasum); then
        builtin printf '%s  %s\n' "$expected_hash" "$file" \
            | run_as_root "$hash_path" -a 256 --check --status -
        return $?
    fi
    return 1
}

stage_verified_binary_as_root() {
    local install_path mktemp_path

    if [[ ! "$VERIFIED_SHA256" =~ ^[[:xdigit:]]{64}$ ]]; then
        die "Cannot stage binary: no valid verified SHA256 is available."
    fi
    mktemp_path=$(trusted_system_command mktemp) \
        || die "Cannot stage binary: trusted mktemp is unavailable."
    install_path=$(trusted_system_command install) \
        || die "Cannot stage binary: trusted install is unavailable."

    ROOT_STAGE_DIR=$(run_as_root "$mktemp_path" -d "/tmp/${BINARY}.root.XXXXXX") \
        || die "Failed to create privileged staging directory."
    case "$ROOT_STAGE_DIR" in
        /tmp/sys-bootstrap.root.??????) ;;
        *)
            ROOT_STAGE_DIR=""
            die "Privileged staging returned an unexpected path."
            ;;
    esac
    ROOT_STAGE_PATH="${ROOT_STAGE_DIR}/${BINARY}"

    if ! run_as_root "$install_path" -m 0700 -- "$DOWNLOAD_PATH" "$ROOT_STAGE_PATH"; then
        cleanup_root_stage
        die "Failed to copy the verified binary into privileged staging."
    fi
    if ! verify_root_staged_sha256 "$ROOT_STAGE_PATH" "$VERIFIED_SHA256"; then
        cleanup_root_stage
        die "Root-side checksum verification failed; refusing privileged use."
    fi
}

expose_root_stage_for_user_execution() {
    local chmod_path

    case "${ROOT_STAGE_DIR:-}" in
        /tmp/sys-bootstrap.root.??????) ;;
        *) die "Cannot expose unexpected privileged staging path." ;;
    esac
    if [[ "${ROOT_STAGE_PATH:-}" != "${ROOT_STAGE_DIR}/${BINARY}" ]]; then
        die "Cannot expose unexpected privileged staging binary path."
    fi
    chmod_path=$(trusted_system_command chmod) \
        || die "Cannot expose binary: trusted chmod is unavailable."

    # Keep the directory private until the verified root-owned file is executable.
    run_as_root "$chmod_path" 0755 "$ROOT_STAGE_PATH" \
        || die "Failed to make the staged binary executable by target users."
    run_as_root "$chmod_path" 0711 "$ROOT_STAGE_DIR" \
        || die "Failed to make the staging directory traversable by target users."
}

run_full_provisioning() {
    local env_path bash_path sudo_path rm_path
    env_path=$(trusted_system_command env) || die "Trusted env is unavailable."
    if [[ $(current_euid) -eq 0 ]]; then
        run_with_tty "$env_path" "$@" "$ROOT_STAGE_PATH"
        return
    fi

    sudo_path=$(trusted_system_command sudo) || die "Trusted sudo is unavailable."
    bash_path=$(trusted_system_command bash) || die "Trusted bash is unavailable."
    rm_path=$(trusted_system_command rm) || die "Trusted rm is unavailable."
    # Clean up in the same sudo invocation so a long provisioning run does
    # not need another authentication prompt.
    # shellcheck disable=SC2016
    run_with_tty "$sudo_path" -- "$bash_path" -p -c '
        set -eu
        stage_dir=$1 rm_path=$2 env_path=$3
        shift 3
        trap '\''"$rm_path" -rf -- "$stage_dir"'\'' EXIT
        if ! "$env_path" --default-signal=INT,QUIT /bin/true 2>/dev/null; then
            "$@"
            exit
        fi
        terminate_child() {
            trap "" HUP INT TERM
            kill -s "$1" "$child" 2>/dev/null || true
            wait "$child" || true
            exit "$2"
        }
        "$env_path" --default-signal=INT,QUIT -- "$@" <&0 &
        child=$!
        trap '\''terminate_child HUP 129'\'' HUP
        trap '\''terminate_child INT 130'\'' INT
        trap '\''terminate_child TERM 143'\'' TERM
        wait "$child"
    ' sys-bootstrap "$ROOT_STAGE_DIR" "$rm_path" "$env_path" "$env_path" "$@" "$ROOT_STAGE_PATH"
}

persist_settings() {
    local config_dir="$1"
    local bash_path mktemp_path mkdir_path chmod_path mv_path rm_path
    bash_path=$(trusted_system_command bash) || die "Trusted bash is unavailable."
    mktemp_path=$(trusted_system_command mktemp) || die "Trusted mktemp is unavailable."
    mkdir_path=$(trusted_system_command mkdir) || die "Trusted mkdir is unavailable."
    chmod_path=$(trusted_system_command chmod) || die "Trusted chmod is unavailable."
    mv_path=$(trusted_system_command mv) || die "Trusted mv is unavailable."
    rm_path=$(trusted_system_command rm) || die "Trusted rm is unavailable."

    # Variables inside the script are expanded by the privileged shell.
    # shellcheck disable=SC2016
    run_as_root "$bash_path" -p -c '
        set -eu
        config_dir=$1 lang_choice=$2 apt_mirror=$3
        mktemp_path=$4 mkdir_path=$5 chmod_path=$6 mv_path=$7 rm_path=$8
        umask 077
        "$mkdir_path" -m 0755 -p -- "$config_dir"
        if [[ -L "$config_dir" ]]; then
            printf "Refusing a symlinked settings directory: %s\n" "$config_dir" >&2
            exit 1
        fi
        tmp_config=""
        trap '\''[[ -z "$tmp_config" ]] || "$rm_path" -f -- "$tmp_config"'\'' EXIT
        tmp_config=$("$mktemp_path" "${config_dir}/.config.env.XXXXXX")
        printf "lang=%s\napt_mirror=%s\n" "$lang_choice" "$apt_mirror" > "$tmp_config"
        "$chmod_path" -- 0644 "$tmp_config"
        "$mv_path" -fT -- "$tmp_config" "${config_dir}/config.env"
        tmp_config=""
    ' sys-bootstrap "$config_dir" "$LANG_CHOICE" "${APT_MIRROR:-default}" \
        "$mktemp_path" "$mkdir_path" "$chmod_path" "$mv_path" "$rm_path"
}

# --- Language Selection ---
choose_language() {
    local choice

    require_tty "This installer requires an interactive terminal when run via curl | bash."
    echo ""
    echo "Language / 语言:"
    echo "  1) English (default)"
    echo "  2) 中文"
    echo ""
    prompt_read choice "Selection / 选择 [1/2]: "

    case "${choice:-1}" in
        1)
            LANG_CHOICE="en"
            ;;
        2)
            LANG_CHOICE="zh-CN"
            ;;
        *)
            die "Invalid selection"
            ;;
    esac
}

# --- APT Mirror ---
ask_apt_mirror() {
    local choice

    echo ""
    if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
        echo "是否切换 APT 镜像到 CERNET（mirrors.cernet.edu.cn）？"
        echo "  仅影响 Debian/Ubuntu 官方 APT 源，不影响 nvm/bun/npm 等其他下载源。"
        echo "  安全更新源保持不变。"
    else
        echo "Switch APT mirror to CERNET (mirrors.cernet.edu.cn)?"
        echo "  Only affects Debian/Ubuntu official APT sources."
        echo "  Security sources remain unchanged."
    fi
    echo ""
    prompt_read choice "[y/N]: "

    case "${choice:-N}" in
        [Yy]*)
            APT_MIRROR="cernet"
            info "APT 镜像将切换到 CERNET / APT mirror will be switched to CERNET"
            ;;
        *)
            info "保持默认 APT 源 / Using default APT sources"
            ;;
    esac
}

# --- Region Selection ---
choose_region() {
    local choice

    echo ""
    if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
        echo "下载区域："
        echo "  1) 海外（默认）"
        echo "  2) 中国大陆（优先使用镜像/代理 CDN）"
        echo "  两种模式均需访问 GitHub 以获取官方版本信息和校验和。"
        echo ""
        prompt_read choice "选择 [1/2]: "
    else
        echo "Download region:"
        echo "  1) Overseas (default)"
        echo "  2) China mainland (prefer mirror/proxy CDN)"
        echo "  Both modes require GitHub access for official release metadata and checksums."
        echo ""
        prompt_read choice "Selection [1/2]: "
    fi

    case "${choice:-1}" in
        1)
            REGION="overseas"
            ;;
        2)
            REGION="china"
            ;;
        *)
            die "Invalid selection"
            ;;
    esac

    info "Using region: ${REGION}"
}

# Detect OS and architecture
detect_platform() {
    local os arch

    case "$(uname -s)" in
        Linux*)  os="linux" ;;
        *)       die "Unsupported OS: $(uname -s). Only Linux is supported." ;;
    esac

    case "$(uname -m)" in
        x86_64|amd64)  arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        *)             die "Unsupported architecture: $(uname -m)" ;;
    esac

    echo "${os}_${arch}"
}

# Check for required tools
check_deps() {
    if ! command -v curl &>/dev/null; then
        warn "curl not found, attempting to install..."
        local apt_get_path
        if ! apt_get_path=$(trusted_system_command apt-get); then
            die "curl is required. Please install it manually."
        fi
        run_as_root "$apt_get_path" update -qq
        run_as_root "$apt_get_path" install -y -qq curl ca-certificates
    fi
}

resolve_version() {
    local github_version github_metadata

    github_metadata=$(curl -fsSL --connect-timeout 10 --max-time 20 --retry 1 "$GITHUB_API") \
        || die "Could not fetch authoritative release metadata from GitHub API."
    github_version=$(awk -F '"' '/"tag_name"[[:space:]]*:/ { for (i = 1; i <= NF; i++) if ($i == "tag_name") { print $(i + 2); exit } }' <<< "$github_metadata")
    [[ -n "${github_version:-}" ]] || die "Could not determine latest release version from GitHub API."
    printf '%s\n' "$github_version"
}

download_from_url() {
    local url="$1"
    local tmp_file="${DOWNLOAD_PATH}.download"

    rm -f "$tmp_file"
    info "Downloading from: $url"
    curl -fsSL --connect-timeout 15 --max-time 90 --retry 2 "$url" -o "$tmp_file" || return 1
    [[ -s "$tmp_file" ]] || return 1
    chmod 0755 "$tmp_file"
    mv "$tmp_file" "$DOWNLOAD_PATH"
}

sha256_command() {
    if command -v sha256sum &>/dev/null; then
        echo "sha256sum"
        return 0
    fi
    if command -v shasum &>/dev/null; then
        echo "shasum -a 256"
        return 0
    fi
    return 1
}

file_sha256() {
    local file="$1"
    local cmd

    cmd=$(sha256_command) || return 1
    $cmd "$file" | awk '{print $1}'
}

verify_download() {
    local platform="$1"
    local checksum_url expected_hash actual_hash

    actual_hash=$(file_sha256 "$DOWNLOAD_PATH") || die "No SHA256 tool available (sha256sum/shasum). Cannot verify download integrity."

    checksum_url="https://github.com/${REPO}/releases/download/${VERSION}/${BINARY}_${platform}.sha256"
    rm -f "$CHECKSUM_PATH"
    curl -fsSL --connect-timeout 15 --max-time 30 --retry 2 "$checksum_url" -o "$CHECKSUM_PATH" || die "Failed to fetch checksum from ${checksum_url} — cannot verify download without checksum."

    expected_hash=$(awk '{print $1}' "$CHECKSUM_PATH")
    [[ -n "${expected_hash:-}" ]] || die "Checksum file is empty or malformed: ${checksum_url}"

    if [[ "$actual_hash" != "$expected_hash" ]]; then
        error "Checksum mismatch for ${DOWNLOAD_PATH}"
        error "Expected: ${expected_hash}"
        error "Actual:   ${actual_hash}"
        die "Refusing to continue with an untrusted binary."
    fi

    VERIFIED_SHA256="$actual_hash"
    info "Checksum verified: ${actual_hash}"
}

download() {
    local platform="$1"
    local github_url ghproxy_url ghfast_url

    VERSION=$(resolve_version)
    github_url="https://github.com/${REPO}/releases/download/${VERSION}/${BINARY}_${platform}"

    if [[ "$REGION" == "china" ]]; then
        ghproxy_url="https://gh-proxy.org/${github_url}"
        ghfast_url="https://ghfast.top/${github_url}"
        if download_from_url "$ghproxy_url"; then
            :
        elif download_from_url "$ghfast_url"; then
            :
        else
            warn "China mirrors/proxies failed, falling back to GitHub release"
            download_from_url "$github_url" || die "All download sources failed for ${BINARY}_${platform}"
        fi
    else
        download_from_url "$github_url" || die "Failed to download ${BINARY}_${platform} from GitHub"
    fi

    verify_download "$platform"
}

# --- Run Mode Selection ---
choose_run_mode() {
    local choice

    echo ""
    if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
        echo "选择运行模式："
        echo "  1) 仅用户级工具（node、AI、SSH 密钥生成）— 无需 root"
        echo "  2) 完整初始化（系统包、SSH、用户管理）— 需要 root"
        echo ""
        prompt_read choice "选择 [1/2]: "
    else
        echo "Select run mode:"
        echo "  1) User-level tools only (node, AI, SSH keygen) — no root needed"
        echo "  2) Full initialization (system packages, SSH, users) — requires root"
        echo ""
        prompt_read choice "Selection [1/2]: "
    fi

    case "${choice:-1}" in
        1)
            RUN_MODE="user"
            ;;
        2)
            RUN_MODE="full"
            ;;
        *)
            die "Invalid selection"
            ;;
    esac
}

# Install or run
install_or_run() {
    local choice env_path

    echo ""
    if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
        echo "sys-bootstrap 安装程序"
        echo "======================="
        echo ""
        echo "选择安装方式："
        echo "  1) 临时运行（默认，可选用户级工具模式，无需 root）"
        echo "  2) 安装到 ${INSTALL_DIR}（$(root_required_label)）"
        echo ""
        echo "Root 权限：$(root_access_label)"
        echo ""
        prompt_read choice "选择 [1/2]: "
    else
        echo "sys-bootstrap installer"
        echo "======================="
        echo ""
        echo "Choose installation method:"
        echo "  1) Run temporarily (default, user-level tools mode available, no root needed)"
        echo "  2) Install to ${INSTALL_DIR} ($(root_required_label))"
        echo ""
        echo "Root access: $(root_access_label)"
        echo ""
        prompt_read choice "Selection [1/2]: "
    fi

    # Build environment variables for the binary
    local env_args=("SYS_BOOTSTRAP_LANG=${LANG_CHOICE}" "SYS_BOOTSTRAP_APT_MIRROR=${APT_MIRROR:-default}")

    case "${choice:-1}" in
        1)
            choose_run_mode
            if [[ "$RUN_MODE" == "user" ]]; then
                # User-level tools: no sudo needed
                if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
                    info "正在以用户级工具模式运行（无需 sudo）..."
                else
                    info "Running in user-level tools mode (no sudo needed)..."
                fi
                env_args+=("SYS_BOOTSTRAP_RUN_MODE=user")
                env_path=$(trusted_system_command env) || die "Trusted env is unavailable."
                run_with_tty "$env_path" "${env_args[@]}" "$DOWNLOAD_PATH"
                cleanup_download_dir
                maybe_reload_shell_after_temp_run
            else
                # Full initialization: needs root
                if ! can_run_as_root; then
                    if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
                        die "完整初始化需要 root 权限，但当前无法使用 sudo。"
                    else
                        die "Full initialization requires root, but sudo is not available."
                    fi
                fi
                env_args+=("SYS_BOOTSTRAP_RUN_MODE=full")
                if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
                    if [[ $(current_euid) -eq 0 ]]; then
                        info "正在以完整初始化模式运行..."
                    else
                        info "正在使用 sudo 以完整初始化模式运行..."
                    fi
                else
                    if [[ $(current_euid) -eq 0 ]]; then
                        info "Running in full initialization mode..."
                    else
                        info "Running in full initialization mode with sudo..."
                    fi
                fi
                stage_verified_binary_as_root
                expose_root_stage_for_user_execution
                run_full_provisioning "${env_args[@]}"
                cleanup_download_dir
                maybe_reload_shell_after_temp_run
            fi
            ;;
        2)
            local install_path
            if ! can_run_as_root; then
                if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
                    die "安装到 ${INSTALL_DIR} 需要 root 权限，但当前无法使用 sudo。"
                else
                    die "Installing to ${INSTALL_DIR} requires root, but sudo is not available."
                fi
            fi
            if [[ $(current_euid) -ne 0 ]]; then
                if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
                    info "正在使用 sudo 安装到 ${INSTALL_DIR}..."
                else
                    info "Installing to ${INSTALL_DIR} with sudo..."
                fi
            fi
            stage_verified_binary_as_root
            install_path=$(trusted_system_command install) \
                || die "Cannot install binary: trusted install is unavailable."
            run_as_root "$install_path" -d -m 0755 -- "${INSTALL_DIR}"
            run_as_root "$install_path" -m 0755 -- "$ROOT_STAGE_PATH" "${INSTALL_DIR}/${BINARY}"
            cleanup_root_stage

            # Persist settings to system config
            local config_dir="/etc/sys-bootstrap"
            persist_settings "$config_dir"
            local config_file="${config_dir}/config.env"

            if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
                info "已安装到 ${INSTALL_DIR}/${BINARY}"
                info "设置已保存到 ${config_file}"
                info "运行：sys-bootstrap --help"
            else
                info "Installed to ${INSTALL_DIR}/${BINARY}"
                info "Settings saved to ${config_file}"
                info "Run: sys-bootstrap --help"
            fi
            ;;
        *)
            die "Invalid selection"
            ;;
    esac
}

main() {
    choose_language
    check_deps
    init_download_paths
    choose_region
    ask_apt_mirror

    local platform
    platform=$(detect_platform)
    if [[ "$LANG_CHOICE" == "zh-CN" ]]; then
        info "检测到平台：$platform"
    else
        info "Detected platform: $platform"
    fi

    download "$platform"
    install_or_run
}

if [[ "${BASH_SOURCE[0]-$0}" == "$0" ]]; then
    main "$@"
fi
