#!/usr/bin/env bash
set -euo pipefail

repo_root=$(git rev-parse --show-toplevel)
base_sha=$(git rev-parse HEAD)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

git archive --format=tar HEAD | tar \
    --exclude='.env*' --exclude='*/.env*' \
    --exclude='*.pem' --exclude='*.p12' --exclude='*.pfx' --exclude='*.key' \
    --exclude='*.crt' --exclude='*.cer' --exclude='*.der' --exclude='*.p8' \
    --exclude='*.ppk' --exclude='*.jks' --exclude='*.keystore' \
    --exclude='id_rsa' --exclude='id_ed25519' --exclude='id_ecdsa' --exclude='id_dsa' \
    --exclude='credentials.json' --exclude='secrets.json' --exclude='auth.json' --exclude='config.json' \
    --exclude='*.sqlite' --exclude='*.sqlite3' --exclude='*.db' \
    --exclude='.aws' --exclude='*/.aws' --exclude='.ssh' --exclude='*/.ssh' \
    --exclude='.config' --exclude='*/.config' \
    --exclude='.git' --exclude='*/.git' --exclude='.venv' --exclude='*/.venv' \
    --exclude='venv' --exclude='*/venv' --exclude='env' --exclude='*/env' \
    --exclude='.virtualenv' --exclude='*/.virtualenv' --exclude='ENV' --exclude='*/ENV' \
    --exclude='node_modules' --exclude='*/node_modules' \
    --exclude='__pycache__' --exclude='*/__pycache__' \
    --exclude='.pytest_cache' --exclude='*/.pytest_cache' \
    --exclude='.mypy_cache' --exclude='*/.mypy_cache' \
    --exclude='.ruff_cache' --exclude='*/.ruff_cache' --exclude='.cache' --exclude='*/.cache' \
    --exclude='.tox' --exclude='*/.tox' --exclude='.nox' --exclude='*/.nox' \
    --exclude='dist' --exclude='*/dist' --exclude='build' --exclude='*/build' \
    --exclude='outputs' --exclude='*/outputs' \
    --exclude='cracking_outputs' --exclude='*/cracking_outputs' \
    --exclude='cracking-output' --exclude='*/cracking-output' \
    --exclude='.smartcrack' --exclude='*/.smartcrack' \
    --exclude='*.hash' --exclude='*.pot' --exclude='*.wordlist' \
    --exclude='wordlist*' --exclude='example_hashes.txt' \
    --exclude='*.dump' --exclude='*.cracked' --exclude='*cracked*' \
    --exclude='*.restore' --exclude='*.rec' --exclude='*.session' --exclude='*.log' \
    --exclude='*.tmp' --exclude='*.temp' --exclude='*.out' \
    -xf - -C "$stage"

if find "$stage" -type l -print -quit | grep -q .; then
    echo "Committed base contains symlinks; refusing to package the snapshot" >&2
    exit 2
fi
manifest="$stage/.codex-review-manifest.txt"
included=()
deleted=()

for path in "$@"; do
    case "$path" in
        ''|/*|../*|*/../*|*/..|./*|*/./*|*/.|*//*|*\\*|*$'\n'*|*$'\r'*)
            echo "Rejected non-relative or unsafe path: $path" >&2
            exit 2
            ;;
    esac

    case "/$path/" in
        */.git/*|*/.venv/*|*/venv/*|*/env/*|*/.virtualenv/*|*/ENV/*|*/node_modules/*|*/.aws/*|*/.ssh/*|*/.config/*|*/__pycache__/*|*/.pytest_cache/*|*/.mypy_cache/*|*/.ruff_cache/*|*/.cache/*|*/.tox/*|*/.nox/*|*/dist/*|*/build/*|*/outputs/*|*/cracking_outputs/*|*/cracking-output/*|*/.smartcrack/*)
            echo "Rejected generated or environment path: $path" >&2
            exit 2
            ;;
    esac

    name=${path##*/}
    lower_name=${name,,}
    case "$lower_name" in
        .env|.env.*|*.pem|*.p12|*.pfx|*.key|*.crt|*.cer|*.der|*.p8|*.ppk|*.jks|*.keystore|id_rsa|id_ed25519|id_ecdsa|id_dsa|credentials.json|secrets.json|auth.json|config.json|*.sqlite|*.sqlite3|*.db|*.hash|*.pot|*.wordlist|wordlist*|example_hashes.txt|*.dump|*.cracked|cracked*|*cracked*|hashcat.potfile|john.pot|*.restore|*.rec|*.session|*.log|*.tmp|*.temp|*.out)
            echo "Rejected sensitive or audit-data file: $path" >&2
            exit 2
            ;;
    esac

    source="$repo_root/$path"
    resolved=$(realpath -m -- "$source")
    component_path="$repo_root"
    has_symlink=false
    IFS='/' read -r -a components <<< "$path"
    for component in "${components[@]}"; do
        component_path="$component_path/$component"
        if [[ -L "$component_path" ]]; then
            has_symlink=true
            break
        fi
    done
    if [[ "$resolved" != "$repo_root/"* || "$has_symlink" == true ]]; then
        echo "Rejected missing, symlink, or non-file path: $path" >&2
        exit 2
    fi
    if [[ -z $(git status --porcelain --untracked-files=all -- "$path") ]]; then
        echo "Path is not an uncommitted change: $path" >&2
        exit 2
    fi

    if [[ ! -e "$source" ]]; then
        if git diff --name-only --diff-filter=D HEAD -- "$path" | grep -Fxq -- "$path"; then
            rm -f -- "$stage/$path"
            deleted+=("$path")
            continue
        fi
        echo "Rejected missing or non-file path: $path" >&2
        exit 2
    fi
    if [[ ! -f "$source" ]]; then
        echo "Rejected non-file path: $path" >&2
        exit 2
    fi

    mkdir -p "$stage/$(dirname "$path")"
    cp -- "$source" "$stage/$path"
    included+=("$path")
done

{
    printf 'base_sha %s\nincluded_files\n' "$base_sha"
    printf '%s\n' "${included[@]}"
    printf 'deleted_files\n'
    printf '%s\n' "${deleted[@]}"
    printf 'sha256\n'
    for path in "${included[@]}"; do
        sha256sum -- "$stage/$path" | sed "s#  $stage/#  #"
    done
} > "$manifest"

tar -C "$stage" -cf - .
