#!/usr/bin/env bash
# ╔══════════════════════════════════════════════════════════════╗
# ║          pikascan — Installer Script                         ║
# ║                                                              ║
# ║  Installs all Python dependencies and external security      ║
# ║  tools used by pikascan across macOS (Homebrew) and          ║
# ║  Linux (apt / Kali).                                         ║
# ║                                                              ║
# ║  Python packages go into an isolated venv to avoid           ║
# ║  PEP 668 / externally-managed-environment errors.            ║
# ╚══════════════════════════════════════════════════════════════╝
set -euo pipefail

# ── Colours ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

info()    { echo -e "${CYAN}[*]${RESET} $*"; }
ok()      { echo -e "${GREEN}[+]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; }
err()     { echo -e "${RED}[-]${RESET} $*"; }
section() { echo -e "\n${BOLD}${CYAN}══ $* ══${RESET}"; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/venv"
VENV_PYTHON=""   # set by setup_venv()
VENV_PIP=""      # set by setup_venv()
FAILED_TOOLS=()

# ── OS detection ──────────────────────────────────────────────────────────────
detect_os() {
    if [[ "$(uname -s)" == "Darwin" ]]; then
        OS="macos"
    elif grep -qi "kali" /etc/os-release 2>/dev/null; then
        OS="kali"
    elif [[ -f /etc/debian_version ]]; then
        OS="debian"
    elif [[ -f /etc/redhat-release ]]; then
        OS="rhel"
    else
        OS="linux"
    fi
    info "Detected OS: ${OS}"
}

# ── Helpers ───────────────────────────────────────────────────────────────────
cmd_exists() { command -v "$1" &>/dev/null; }

# Also check inside the venv bin (for Python-based CLI tools like wafw00f)
venv_or_exists() {
    cmd_exists "$1" || [[ -x "$VENV_DIR/bin/$1" ]]
}

require_sudo() {
    if [[ $EUID -ne 0 ]] && ! sudo -n true 2>/dev/null; then
        warn "Some installs require sudo — you may be prompted for your password."
    fi
}

go_install() {
    local name="$1" path="$2"
    if cmd_exists "$name"; then
        ok "$name already installed"
        return
    fi
    info "Installing $name via go install …"
    if go install "$path" 2>/dev/null; then
        ok "$name installed"
    else
        err "Failed to install $name"
        FAILED_TOOLS+=("$name")
    fi
}

npm_install() {
    local name="$1" pkg="$2"
    if cmd_exists "$name"; then
        ok "$name already installed"
        return
    fi
    info "Installing $name via npm …"
    if npm install -g "$pkg" 2>/dev/null; then
        ok "$name installed"
    else
        err "Failed to install $name"
        FAILED_TOOLS+=("$name")
    fi
}

# ── pip_install: always uses the venv pip ─────────────────────────────────────
pip_install() {
    local name="$1" pkg="$2"
    if venv_or_exists "$name"; then
        ok "$name already installed"
        return
    fi
    info "Installing $name into venv …"
    if "$VENV_PIP" install "$pkg" --quiet; then
        ok "$name installed"
    else
        err "Failed to install $name"
        FAILED_TOOLS+=("$name")
    fi
}

brew_install() {
    local name="$1" formula="${2:-$1}"
    if cmd_exists "$name"; then
        ok "$name already installed"
        return
    fi
    info "Installing $name via brew …"
    if brew install "$formula" 2>/dev/null; then
        ok "$name installed"
    else
        err "Failed to install $name"
        FAILED_TOOLS+=("$name")
    fi
}

apt_install() {
    local name="$1" pkg="${2:-$1}"
    if cmd_exists "$name"; then
        ok "$name already installed"
        return
    fi
    info "Installing $name via apt …"
    if sudo apt-get install -y "$pkg" -qq 2>/dev/null; then
        ok "$name installed"
    else
        err "Failed to install $name"
        FAILED_TOOLS+=("$name")
    fi
}

# ── Python: find best interpreter, create venv, install requirements ──────────
setup_venv() {
    section "Python — Virtual Environment"

    # Find best available Python (prefer newer)
    local PYTHON=""
    for py in python3.13 python3.12 python3.11 python3.10 python3.9 python3 python; do
        if cmd_exists "$py"; then
            PYTHON="$(command -v "$py")"
            ok "Using Python: $PYTHON  ($($PYTHON --version 2>&1))"
            break
        fi
    done

    if [[ -z "$PYTHON" ]]; then
        err "No Python 3 interpreter found. Install Python 3.9+ and re-run this script."
        if [[ "$OS" == "macos" ]]; then
            info "  brew install python3"
        else
            info "  sudo apt install python3"
        fi
        exit 1
    fi

    # Create venv if it doesn't already exist
    if [[ -d "$VENV_DIR" ]]; then
        ok "Venv already exists at $VENV_DIR"
    else
        info "Creating virtual environment at $VENV_DIR …"
        "$PYTHON" -m venv "$VENV_DIR"
        ok "Venv created"
    fi

    VENV_PYTHON="$VENV_DIR/bin/python"
    VENV_PIP="$VENV_DIR/bin/pip"

    # Upgrade pip inside the venv (no --break-system-packages needed)
    info "Upgrading pip inside venv …"
    "$VENV_PIP" install --upgrade pip --quiet

    info "Installing Python requirements …"
    "$VENV_PIP" install -r "$SCRIPT_DIR/requirements.txt" --quiet
    ok "Python requirements installed into venv"
}

# ── Go runtime ────────────────────────────────────────────────────────────────
install_go() {
    if cmd_exists go; then
        ok "Go already installed: $(go version)"
        return
    fi

    section "Go runtime (required for nuclei, dalfox, httpx, katana, …)"
    if [[ "$OS" == "macos" ]]; then
        brew_install go
    elif [[ "$OS" == "kali" || "$OS" == "debian" || "$OS" == "linux" ]]; then
        local GO_VERSION="1.22.5"
        local GO_TAR="go${GO_VERSION}.linux-amd64.tar.gz"
        info "Downloading Go ${GO_VERSION} for Linux …"
        wget -q "https://go.dev/dl/${GO_TAR}" -O "/tmp/${GO_TAR}"
        sudo rm -rf /usr/local/go
        sudo tar -C /usr/local -xzf "/tmp/${GO_TAR}"
        export PATH="$PATH:/usr/local/go/bin"
        echo 'export PATH="$PATH:/usr/local/go/bin"' >> ~/.bashrc
        echo 'export PATH="$PATH:/usr/local/go/bin"' >> ~/.zshrc 2>/dev/null || true
        ok "Go ${GO_VERSION} installed"
    else
        warn "Install Go manually from https://go.dev/dl/ then re-run."
        FAILED_TOOLS+=("go")
    fi
}

setup_gopath() {
    local gopath
    gopath="$(go env GOPATH 2>/dev/null || echo "$HOME/go")"
    export PATH="$PATH:${gopath}/bin"

    local line="export PATH=\"\$PATH:${gopath}/bin\""
    grep -q "${gopath}/bin" ~/.bashrc 2>/dev/null || echo "$line" >> ~/.bashrc
    [[ -f ~/.zshrc ]] && grep -q "${gopath}/bin" ~/.zshrc 2>/dev/null || echo "$line" >> ~/.zshrc 2>/dev/null || true
}

# ── Node / npm ────────────────────────────────────────────────────────────────
install_node() {
    if cmd_exists npm; then
        ok "npm already installed"
        return
    fi

    section "Node.js / npm (required for retire.js)"
    if [[ "$OS" == "macos" ]]; then
        brew_install node
    elif [[ "$OS" == "kali" || "$OS" == "debian" ]]; then
        apt_install nodejs nodejs
        apt_install npm npm
    else
        warn "Install Node.js manually from https://nodejs.org/ then re-run."
        FAILED_TOOLS+=("node")
    fi
}

# ── Tier-1 Go tools ───────────────────────────────────────────────────────────
install_go_tools_tier1() {
    section "Tier-1 Go Tools"
    go_install nuclei     "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    go_install dalfox     "github.com/hahwul/dalfox/v2@latest"
    go_install katana     "github.com/projectdiscovery/katana/cmd/katana@latest"
    go_install gau        "github.com/lc/gau/v2/cmd/gau@latest"
    go_install httpx      "github.com/projectdiscovery/httpx/cmd/httpx@latest"
    go_install subfinder  "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
}

# ── retire.js ─────────────────────────────────────────────────────────────────
install_retire() {
    section "retire.js (npm)"
    npm_install retire retire
}

# ── Tier-2 tools ──────────────────────────────────────────────────────────────
install_tier2() {
    section "Tier-2 Tools"

    # amass
    if ! cmd_exists amass; then
        if [[ "$OS" == "macos" ]]; then
            brew_install amass
        else
            go_install amass "github.com/owasp-amass/amass/v4/...@master"
        fi
    else
        ok "amass already installed"
    fi

    # wafw00f — Python CLI tool → installed into venv
    pip_install wafw00f wafw00f

    # testssl.sh
    if ! cmd_exists testssl.sh && ! cmd_exists testssl; then
        if [[ "$OS" == "macos" ]]; then
            brew_install testssl.sh testssl
        else
            if ! sudo apt-get install -y testssl.sh -qq 2>/dev/null; then
                info "apt fallback: cloning testssl.sh from GitHub …"
                sudo git clone --depth 1 https://github.com/drwetter/testssl.sh.git /opt/testssl.sh 2>/dev/null \
                    && sudo ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh \
                    && ok "testssl.sh installed from GitHub" \
                    || { err "Failed to install testssl.sh"; FAILED_TOOLS+=("testssl.sh"); }
            else
                ok "testssl.sh installed via apt"
            fi
        fi
    else
        ok "testssl.sh already installed"
    fi
}

# ── Tier-3 tools ──────────────────────────────────────────────────────────────
install_tier3() {
    section "Tier-3 Tools"
    go_install dnsx       "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    go_install ffuf       "github.com/ffuf/ffuf/v2@latest"
    go_install trufflehog "github.com/trufflesecurity/trufflehog/v3@latest"

    # wapiti — Python CLI tool → installed into venv
    pip_install wapiti3 wapiti3
}

# ── SecLists wordlists (for ffuf) ─────────────────────────────────────────────
install_seclists() {
    section "SecLists (wordlists for ffuf)"
    if [[ -d /usr/share/seclists || -d /opt/seclists || -d ~/SecLists ]]; then
        ok "SecLists already present"
        return
    fi
    if [[ "$OS" == "macos" ]]; then
        brew install seclists 2>/dev/null && ok "SecLists installed via brew" || {
            warn "brew install seclists failed — cloning from GitHub …"
            git clone --depth 1 https://github.com/danielmiessler/SecLists.git ~/SecLists 2>/dev/null \
                && ok "SecLists cloned to ~/SecLists" || FAILED_TOOLS+=("seclists")
        }
    else
        sudo apt-get install -y seclists -qq 2>/dev/null && ok "SecLists installed via apt" || {
            warn "apt install seclists failed — cloning from GitHub (may take a while) …"
            sudo git clone --depth 1 https://github.com/danielmiessler/SecLists.git /usr/share/seclists 2>/dev/null \
                && ok "SecLists cloned to /usr/share/seclists" || FAILED_TOOLS+=("seclists")
        }
    fi
}

# ── Nuclei templates ──────────────────────────────────────────────────────────
update_nuclei_templates() {
    cmd_exists nuclei || return
    section "Nuclei Templates"
    info "Updating nuclei templates …"
    nuclei -update-templates -silent 2>/dev/null \
        && ok "Templates updated" \
        || warn "Could not update templates (network issue?)"
}

# ── macOS Homebrew ────────────────────────────────────────────────────────────
ensure_brew() {
    [[ "$OS" != "macos" ]] && return
    if ! cmd_exists brew; then
        info "Installing Homebrew …"
        /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
    else
        ok "Homebrew already installed"
    fi
}

# ── apt update (Linux) ────────────────────────────────────────────────────────
apt_update() {
    [[ "$OS" == "macos" ]] && return
    info "Running apt-get update …"
    sudo apt-get update -qq 2>/dev/null || warn "apt-get update had warnings (continuing)"
}

# ── Create run.sh wrapper ─────────────────────────────────────────────────────
create_wrapper() {
    section "Creating run.sh wrapper"
    cat > "$SCRIPT_DIR/run.sh" << 'WRAPPER'
#!/usr/bin/env bash
# pikascan wrapper — activates venv and runs pikascan.py
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Ensure venv exists
if [[ ! -d "$SCRIPT_DIR/venv" ]]; then
    echo "[-] Venv not found. Run: bash install.sh"
    exit 1
fi

# Activate venv so Python CLI tools (wafw00f, wapiti3, …) are on PATH
source "$SCRIPT_DIR/venv/bin/activate"

# Pass all arguments through to pikascan
"$SCRIPT_DIR/venv/bin/python" "$SCRIPT_DIR/pikascan.py" "$@"
WRAPPER
    chmod +x "$SCRIPT_DIR/run.sh"
    ok "run.sh created"
}

# ── Final summary ─────────────────────────────────────────────────────────────
print_summary() {
    section "Installation Summary"
    echo ""

    # Add venv/bin to PATH for this check
    export PATH="$PATH:$VENV_DIR/bin"

    local ALL_TOOLS=(nuclei dalfox retire katana gau httpx subfinder amass
                     wafw00f dnsx ffuf trufflehog
                     wapiti3 testssl.sh)

    for t in "${ALL_TOOLS[@]}"; do
        if cmd_exists "$t" || [[ -x "$VENV_DIR/bin/$t" ]]; then
            echo -e "  ${GREEN}✓${RESET}  $t"
        else
            echo -e "  ${RED}✗${RESET}  $t  ${YELLOW}(not found)${RESET}"
        fi
    done

    if [[ "${#FAILED_TOOLS[@]}" -gt 0 ]]; then
        echo ""
        warn "The following failed and need manual installation:"
        for t in "${FAILED_TOOLS[@]}"; do
            echo "    - $t"
        done
    fi

    echo ""
    echo -e "${BOLD}Python venv:${RESET}  $VENV_DIR"
    echo -e "${BOLD}Run script :${RESET}  $SCRIPT_DIR/run.sh"
    echo ""
    echo -e "${BOLD}Usage:${RESET}"
    echo "  bash run.sh example.com                 # all built-in modules (default)"
    echo "  bash run.sh example.com --all           # everything (built-in + external tools)"
    echo "  bash run.sh example.com --lite          # built-in modules only"
    echo "  bash run.sh example.com --tools         # add external tools"
    echo "  bash run.sh example.com --frontend --headers"
    echo ""
    echo -e "${BOLD}Or activate venv and run directly:${RESET}"
    echo "  source venv/bin/activate"
    echo "  python pikascan.py example.com --all"
    echo ""
}

# ── Main ──────────────────────────────────────────────────────────────────────
main() {
    echo ""
    echo -e "${BOLD}${CYAN}╔════════════════════════════════════════════════════════════╗"
    echo -e "║         pikascan installer — all tools + dependencies      ║"
    echo -e "╚════════════════════════════════════════════════════════════╝${RESET}"
    echo ""

    detect_os
    require_sudo

    if [[ "$OS" == "macos" ]]; then
        ensure_brew
    else
        apt_update
    fi

    # Python venv first — sets VENV_PYTHON / VENV_PIP used by pip_install
    setup_venv

    install_go
    setup_gopath
    install_node

    install_go_tools_tier1
    install_retire
    install_tier2
    install_tier3
    install_seclists
    update_nuclei_templates

    create_wrapper
    print_summary
}

main "$@"
