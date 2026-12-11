#!/bin/sh
# Run the GitHub leak demo with one command: no clone, no Rust toolchain, nothing installed.
#
#   curl -fsSL https://raw.githubusercontent.com/attenuo-dev/attenuo/main/scripts/try.sh | sh
#
# It downloads the five files of examples/github-leak-demo that the Docker demo needs into a
# temporary directory, runs run-docker.sh there, and removes the directory again. The demo
# pulls the release image and the stock Python image, plays the scenario, stops its containers
# and exits non-zero if any step comes out differently (examples/github-leak-demo/README.md).
#
# The files come from one fixed commit of this repository, named by its full hash, so the
# script always runs the same demo against the same release image. The same commit's files
# are what `git clone` plus examples/github-leak-demo/run-docker.sh ran at that release.
#
# Needs: curl, bash, docker with the compose plugin (v2.20 or later), a free port on 127.0.0.1.
#
# Environment:
#   ATTENUO_DEMO_REF       commit or tag to take the demo files from (default: the commit below)
#   ATTENUO_DEMO_BASE_URL  where the files are served from (default:
#                          https://raw.githubusercontent.com/attenuo-dev/attenuo); for a mirror,
#                          and for this script's test
#   ATTENUO_IMAGE, ATTENUO_HOST_PORT, KEEP   passed on to run-docker.sh; with KEEP=1 the
#                          containers and the temporary directory are left in place
#                          when the demo passes

set -eu

# The commit that moved the demo to the 0.3.0 image.
DEFAULT_REF=3e98b79ea6bbea6dca1eb61e25213bcbb495b0e4
REF="${ATTENUO_DEMO_REF:-$DEFAULT_REF}"
BASE_URL="${ATTENUO_DEMO_BASE_URL:-https://raw.githubusercontent.com/attenuo-dev/attenuo}"
FILES="compose.image.yml config.docker.toml policy.cedar fake_github_mcp.py run-docker.sh"

die() {
    printf 'try.sh: %s\n' "$*" >&2
    exit 1
}

need() {
    command -v "$1" >/dev/null 2>&1 || die "this script needs \`$1\`, which was not found"
}

# The whole script is one function, called on the last line, so a download that is cut off
# part way runs nothing.
main() {
    need curl
    need bash
    need mktemp
    need docker
    docker compose version >/dev/null 2>&1 ||
        die "the docker compose plugin is not installed (https://docs.docker.com/compose/install/)"
    docker info >/dev/null 2>&1 ||
        die "docker is installed but its daemon does not answer; start Docker and run this again"

    case "$REF" in
        *[!A-Za-z0-9._-]* | .* | -*) die "ATTENUO_DEMO_REF must be a commit hash or a tag name" ;;
    esac

    dir=$(mktemp -d "${TMPDIR:-/tmp}/attenuo-demo.XXXXXX") || die "could not make a temporary directory"
    keep_dir=0
    # shellcheck disable=SC2317  # reached through the trap
    cleanup() {
        rc=$?
        if [ "$keep_dir" = 1 ] && [ "$rc" -eq 0 ]; then
            printf '\nThe demo files are in %s; remove the directory when you are done.\n' "$dir"
        else
            rm -rf "$dir"
        fi
        exit "$rc"
    }
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    printf 'Fetching the demo files (%s) ...\n' "$REF"
    for f in $FILES; do
        curl -fsSL --proto '=https,file' --proto-redir '=https' --retry 2 -o "$dir/$f" "$BASE_URL/$REF/examples/github-leak-demo/$f" ||
            die "could not download $f from $BASE_URL/$REF"
        [ -s "$dir/$f" ] || die "$f came back empty"
    done

    if [ "${KEEP:-0}" = 1 ]; then
        keep_dir=1
        # A fixed project name, so the commands run-docker.sh prints for KEEP=1 work from anywhere.
        COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-attenuo-leak-demo}"
        export COMPOSE_PROJECT_NAME
    fi

    # stdin may be the pipe this script came through; the demo does not read it.
    bash "$dir/run-docker.sh" </dev/null
}

main "$@"
