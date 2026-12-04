#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$script_dir")
environment=$root/.conda
install_dir=${MINICONDA_INSTALL_DIR:-"$HOME/miniconda3"}

find_conda() {
    if command -v conda >/dev/null 2>&1; then
        command -v conda
    elif [ -x "$install_dir/bin/conda" ]; then
        printf '%s\n' "$install_dir/bin/conda"
    elif [ -x "$HOME/anaconda3/bin/conda" ]; then
        printf '%s\n' "$HOME/anaconda3/bin/conda"
    else
        return 1
    fi
}

if conda_path=$(find_conda); then
    :
else
    case "$(uname -m)" in
        x86_64) installer_arch=x86_64 ;;
        aarch64|arm64) installer_arch=aarch64 ;;
        *)
            printf '%s\n' "Unsupported Linux architecture: $(uname -m)" >&2
            exit 1
            ;;
    esac

    installer_url="https://repo.anaconda.com/miniconda/Miniconda3-latest-Linux-$installer_arch.sh"
    installer=$(mktemp "${TMPDIR:-/tmp}/miniconda.XXXXXX.sh")
    trap 'rm -f "$installer"' EXIT HUP INT TERM

    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$installer_url" -o "$installer"
    elif command -v wget >/dev/null 2>&1; then
        wget -q "$installer_url" -O "$installer"
    else
        printf '%s\n' 'curl or wget is required to install Miniconda.' >&2
        exit 1
    fi

    sh "$installer" -b -p "$install_dir"
    conda_path=$install_dir/bin/conda
fi

history=$environment/conda-meta/history
if [ ! -f "$history" ]; then
    if [ -e "$environment" ]; then
        printf '%s\n' "$environment already exists but is not a conda environment." >&2
        exit 1
    fi
    "$conda_path" create --yes --prefix "$environment" --override-channels \
        --channel conda-forge python=3.12 pip
fi

"$conda_path" run --no-capture-output --prefix "$environment" \
    python -m pip install -r "$root/requirements.txt"

printf '%s\n' "Setup complete. Run: ./scripts/run.sh"
