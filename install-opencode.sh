#!/usr/bin/env bash
# RTOPS one-liner: set up OpenCode for autonomous red-team operations.
#
#   curl -fsSL https://raw.githubusercontent.com/Jamesjaq/RTOPS/main/install-opencode.sh | bash
#
# It clones (or updates) RTOPS and installs the OpenCode integration: the ARTEX
# MCP server, the artex-pentester agent, the /pentest and /artex-status commands,
# the artex-guard plugin and the ARTEX skills.
#
# Environment:
#   RTOPS_DIR            clone location     (default ~/.local/share/rtops)
#   RTOPS_REPO_URL       git remote         (default the GitHub repo)
#   ARTEX_URL            local ARTEX       (default http://127.0.0.1:8787)
#   RTOPS_PROJECT_DIR    install into this project's .opencode + opencode.json
#                        instead of the global OpenCode config
#   RTOPS_REF            branch/tag to clone (default the remote default branch)
#
# Prerequisites: git, OpenCode. The ARTEX backend must be running for the MCP
# tools to work (the installer checks and tells you how to start it).

set -euo pipefail

REPO_URL="${RTOPS_REPO_URL:-https://github.com/Jamesjaq/RTOPS.git}"
INSTALL_DIR="${RTOPS_DIR:-$HOME/.local/share/rtops}"
ARTEX_URL="${ARTEX_URL:-http://127.0.0.1:8787}"
ARTEX_URL="${ARTEX_URL%/}"
PROJECT_DIR="${RTOPS_PROJECT_DIR:-}"
REF="${RTOPS_REF:-}"

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
info() { printf '  %s\n' "$*"; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

command -v git >/dev/null 2>&1 || die "git is required"
command -v opencode >/dev/null 2>&1 || warn "opencode is not on PATH - install it before running the TUI"

bold "1/3  Fetching RTOPS into $INSTALL_DIR"
if [ -d "$INSTALL_DIR/.git" ]; then
  git -C "$INSTALL_DIR" pull --ff-only --quiet || warn "could not update $INSTALL_DIR (continuing with the existing checkout)"
else
  mkdir -p "$(dirname "$INSTALL_DIR")"
  if [ -n "$REF" ]; then
    git clone --depth 1 --branch "$REF" "$REPO_URL" "$INSTALL_DIR"
  else
    git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
  fi
fi

bold "2/3  Installing the OpenCode integration"
if [ -n "$PROJECT_DIR" ]; then
  mkdir -p "$PROJECT_DIR"
  CONFIG_DIR="$PROJECT_DIR"
  OC_JSON="$CONFIG_DIR/opencode.json"
  DEST_ROOT="$CONFIG_DIR/.opencode"
else
  CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/opencode"
  OC_JSON="$CONFIG_DIR/opencode.json"
  DEST_ROOT="$CONFIG_DIR"
fi
mkdir -p "$DEST_ROOT"

# Agents, commands, the guard plugin and the skills (global skills are
# discovered under <config>/skills; project ones under .opencode/skills).
for sub in agents commands plugins; do
  if [ -d "$INSTALL_DIR/.opencode/$sub" ]; then
    mkdir -p "$DEST_ROOT/$sub"
    cp -R "$INSTALL_DIR/.opencode/$sub/." "$DEST_ROOT/$sub/"
  fi
done
if [ -d "$INSTALL_DIR/skills" ]; then
  mkdir -p "$DEST_ROOT/skills"
  cp -R "$INSTALL_DIR/skills/." "$DEST_ROOT/skills/"
fi

PLUGIN_PATH="$DEST_ROOT/plugins/artex-guard"
command -v python3 >/dev/null 2>&1 || die "python3 is required to merge $OC_JSON"
python3 - "$OC_JSON" "$ARTEX_URL" "$PLUGIN_PATH" <<'PY'
import json, os, sys

path, url, plugin = sys.argv[1], sys.argv[2], sys.argv[3]
data = {}
if os.path.exists(path) and os.path.getsize(path) > 0:
    try:
        with open(path) as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        sys.exit(f"{path} is not plain JSON ({e}); merge the ARTEX MCP server manually")

servers = data.setdefault("mcp", {}).setdefault("servers", {})
servers["artex"] = {
    "type": "remote",
    "url": url + "/mcp",
    "protocol": "legacy",
    "oauth": False,
}
plugins = data.setdefault("plugins", [])
if plugin not in plugins:
    plugins.append(plugin)

with open(path, "w") as f:
    json.dump(data, f, indent=2, ensure_ascii=False)
    f.write("\n")
PY
info "config:  $OC_JSON"
info "content: $DEST_ROOT"

# Optional C2: Sliver server/client binaries. Opt in with RTOPS_WITH_SLIVER=1
# (they are large), then create an operator config from the server console.
if [ "${RTOPS_WITH_SLIVER:-0}" = "1" ]; then
  bold "3/4  Installing Sliver C2 binaries"
  SLIVER_DIR="${SLIVER_DIR:-$HOME/.local/bin}"
  SLIVER_VERSION="${SLIVER_VERSION:-v1.7.9}"
  mkdir -p "$SLIVER_DIR"
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) SLIVER_ASSET_SUFFIX=linux-amd64 ;;
    Darwin-arm64) SLIVER_ASSET_SUFFIX=macos-arm64 ;;
    Darwin-x86_64) SLIVER_ASSET_SUFFIX=macos-amd64 ;;
    *) SLIVER_ASSET_SUFFIX="" ;;
  esac
  if [ -z "$SLIVER_ASSET_SUFFIX" ]; then
    warn "no Sliver asset mapping for $(uname -s)-$(uname -m); download it manually from github.com/BishopFox/sliver/releases"
  else
    for b in sliver-server sliver-client; do
      if [ -x "$SLIVER_DIR/$b" ]; then
        info "$b already installed"
        continue
      fi
      info "downloading $b ($SLIVER_VERSION/$SLIVER_ASSET_SUFFIX)..."
      if curl -fL --retry 10 --retry-delay 5 -o "$SLIVER_DIR/$b" \
        "https://github.com/BishopFox/sliver/releases/download/$SLIVER_VERSION/${b}_${SLIVER_ASSET_SUFFIX}"; then
        chmod +x "$SLIVER_DIR/$b"
      else
        warn "failed to download $b - the structured C2 tools stay hidden until it is installed"
      fi
    done
    if [ -x "$SLIVER_DIR/sliver-server" ]; then
      info "create an operator config once:"
      info "  $SLIVER_DIR/sliver-server operator --name opencode --lhost 127.0.0.1 --save ~/.sliver-client/configs/opencode.cfg"
    fi
  fi
  bold "4/4  Checking the ARTEX backend"
else
  bold "3/3  Checking the ARTEX backend"
fi
if curl -fsS --max-time 3 "$ARTEX_URL/api/health" >/dev/null 2>&1; then
  info "ARTEX is up at $ARTEX_URL"
else
  warn "ARTEX is not reachable at $ARTEX_URL"
  info "start it first, then run opencode:"
  info "  cd $INSTALL_DIR && docker compose up -d    # or ./start.sh with PostgreSQL configured"
fi

bold "Done. Run 'opencode' and pick the artex-pentester agent (or /pentest <target>)."
