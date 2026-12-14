#!/usr/bin/env bash

set -euo pipefail

offline=0
worktree=""
boring_sys_version=""
boring_version=""
tokio_boring_version=""
hyper_boring_version=""

usage() {
  cat >&2 <<'EOF'
Usage: scripts/release.sh [--offline] [--worktree PATH]
       [--boring-sys-version VERSION] [--boring-version VERSION]
       [--tokio-boring-version VERSION] [--hyper-boring-version VERSION]
EOF
  exit 2
}

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --offline)
      offline=1
      shift
      ;;
    --worktree)
      [[ "$#" -ge 2 ]] || usage
      worktree="$2"
      shift 2
      ;;
    --boring-sys-version)
      [[ "$#" -ge 2 ]] || usage
      boring_sys_version="${2#v}"
      shift 2
      ;;
    --boring-version)
      [[ "$#" -ge 2 ]] || usage
      boring_version="${2#v}"
      shift 2
      ;;
    --tokio-boring-version)
      [[ "$#" -ge 2 ]] || usage
      tokio_boring_version="${2#v}"
      shift 2
      ;;
    --hyper-boring-version)
      [[ "$#" -ge 2 ]] || usage
      hyper_boring_version="${2#v}"
      shift 2
      ;;
    *)
      usage
      ;;
  esac
done

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
script_workspace_root="$(cd -- "${script_dir}/.." && pwd)"
if [[ -z "${worktree}" ]]; then
  worktree="${script_workspace_root}"
fi
if ! workspace_root="$(cd -- "${worktree}" && git rev-parse --show-toplevel)"; then
  echo "Worktree path is not in a Git worktree: ${worktree}" >&2
  exit 1
fi

script_common_dir="$(cd -- "${script_workspace_root}" && cd -- "$(git rev-parse --git-common-dir)" && pwd -P)"
workspace_common_dir="$(cd -- "${workspace_root}" && cd -- "$(git rev-parse --git-common-dir)" && pwd -P)"
if [[ "${workspace_common_dir}" != "${script_common_dir}" ]]; then
  echo "Worktree path does not belong to this repository: ${worktree}" >&2
  exit 1
fi
cd "${workspace_root}"

for command in cargo git python3; do
  if ! command -v "${command}" >/dev/null 2>&1; then
    echo "Required command not found: ${command}" >&2
    exit 1
  fi
done
if ! cargo release --version >/dev/null 2>&1; then
  echo "cargo-release is required; install it with 'cargo install cargo-release'." >&2
  exit 1
fi

packages=(boring-sys boring tokio-boring hyper-boring)
requested_versions=(
  "${boring_sys_version}"
  "${boring_version}"
  "${tokio_boring_version}"
  "${hyper_boring_version}"
)
old_versions=()
selected_packages=()
selected_versions=()
selected_old_versions=()
plan_args=()
for ((index = 0; index < ${#packages[@]}; index++)); do
  package="${packages[index]}"
  package_id="$(cargo pkgid --offline --package "${package}")"
  package_id="${package_id##*#}"
  old_versions[index]="${package_id##*@}"
  plan_args+=(--old "${package}=${old_versions[index]}")
  if [[ -n "${requested_versions[index]}" ]]; then
    selected_packages+=("${package}")
    selected_versions+=("${requested_versions[index]}")
    selected_old_versions+=("${old_versions[index]}")
    plan_args+=(--new "${package}=${requested_versions[index]}")
  fi
done

current_branch="$(git symbolic-ref --quiet --short HEAD)"
if [[ "${current_branch}" != "master" && "${current_branch}" != "v4.x" ]]; then
  echo "Run this script against master or v4.x, not ${current_branch}." >&2
  exit 1
fi
shared_workspace_version="$(sed -n '/^\[workspace\.package\]$/,/^\[/ {
  s/^version = "\([^"]*\)"$/\1/p
}' Cargo.toml)"
shared_workspace=0
if [[ -n "${shared_workspace_version}" ]]; then
  shared_workspace=1
  plan_args+=(--shared)
fi
if [[ "${current_branch}" == "v4.x" ]]; then
  plan_args+=(--required-major 4)
fi
python3 "${script_dir}/release-versions.py" plan "${plan_args[@]}" >/dev/null

if [[ -n "$(git status --porcelain=v1)" ]]; then
  echo "The worktree must be clean before preparing a release." >&2
  exit 1
fi
if [[ ! -f Cargo.lock ]] || ! git ls-files --error-unmatch Cargo.lock >/dev/null 2>&1; then
  echo "Cargo.lock must be present and tracked before preparing a release." >&2
  exit 1
fi
check_args=()
if (( shared_workspace )); then
  check_args+=(--allow-shared)
fi
python3 "${script_dir}/release-versions.py" check-workspace "${workspace_root}" "${check_args[@]}"

primary_package="${selected_packages[0]}"
primary_version="${selected_versions[0]}"
release_branch="release/${primary_package}-${primary_version}"
base_commit="$(git rev-parse HEAD)"
repository_url=""
if (( ! offline )); then
  repository_url="$(sed -n '/^\[workspace\.package\]$/,/^\[/ {
    s/^repository = "\([^"]*\)"$/\1/p
  }' Cargo.toml)"
  if [[ -z "${repository_url}" ]]; then
    echo "Could not read the canonical repository URL from Cargo.toml." >&2
    exit 1
  fi
  if ! git fetch --no-tags "${repository_url}" "refs/heads/${current_branch}"; then
    echo "Could not fetch canonical ${current_branch} from ${repository_url}." >&2
    exit 1
  fi
  base_commit="$(git rev-parse FETCH_HEAD)"
  if [[ "$(git rev-parse HEAD)" != "${base_commit}" ]]; then
    echo "Local ${current_branch} must match canonical ${current_branch} at ${repository_url}." >&2
    exit 1
  fi
fi

resolve_previous_tag() {
  local package="$1" version="$2" candidate
  for candidate in "${package}-v${version}" "v${version}"; do
    if git rev-parse --verify --quiet "${candidate}^{commit}" >/dev/null; then
      printf '%s\n' "${candidate}"
      return
    fi
    if (( ! offline )) && git ls-remote --exit-code --refs "${repository_url}" "refs/tags/${candidate}" >/dev/null 2>&1; then
      git fetch --no-tags "${repository_url}" "refs/tags/${candidate}:refs/tags/${candidate}"
      printf '%s\n' "${candidate}"
      return
    fi
  done
  echo "Previous release tag for ${package} ${version} is unavailable." >&2
  exit 1
}

previous_tags=()
for ((index = 0; index < ${#selected_packages[@]}; index++)); do
  package="${selected_packages[index]}"
  previous_tags[index]="$(resolve_previous_tag "${package}" "${selected_old_versions[index]}")"
  previous_tag_commit="$(git rev-parse "${previous_tags[index]}^{commit}")"
  if ! git merge-base --is-ancestor "${previous_tag_commit}" "${base_commit}"; then
    echo "Previous release tag ${previous_tags[index]} is not an ancestor of the release base." >&2
    exit 1
  fi
done

if (( ! offline )); then
  remote_patterns=("refs/heads/${release_branch}")
  for ((index = 0; index < ${#selected_packages[@]}; index++)); do
    remote_patterns+=("refs/tags/${selected_packages[index]}-v${selected_versions[index]}")
  done
  if ! remote_refs="$(git ls-remote --refs "${repository_url}" "${remote_patterns[@]}")"; then
    echo "Could not check canonical release refs at ${repository_url}." >&2
    exit 1
  fi
  if grep -Fq $'\t'"refs/heads/${release_branch}" <<<"${remote_refs}"; then
    echo "Canonical branch ${release_branch} already exists." >&2
    exit 1
  fi
  for ((index = 0; index < ${#selected_packages[@]}; index++)); do
    tag="${selected_packages[index]}-v${selected_versions[index]}"
    if grep -Fq $'\t'"refs/tags/${tag}" <<<"${remote_refs}"; then
      echo "Canonical tag ${tag} already exists." >&2
      exit 1
    fi
  done
fi

temporary_branch="release-preparation-$$"
git switch -c "${temporary_branch}"

export CARGO_NET_OFFLINE=true
release_args=(
  --execute
  --no-confirm
  --allow-branch "${temporary_branch}"
)
if (( shared_workspace )); then
  if ! cargo release version "${selected_versions[0]}" --workspace "${release_args[@]}"; then
    echo "Release preparation failed on ${temporary_branch}; inspect the worktree before retrying." >&2
    exit 1
  fi
  if ! cargo release replace --workspace "${release_args[@]}"; then
    echo "Release preparation failed on ${temporary_branch}; inspect the worktree before retrying." >&2
    exit 1
  fi
else
  for ((index = 0; index < ${#selected_packages[@]}; index++)); do
    package="${selected_packages[index]}"
    if ! cargo release version "${selected_versions[index]}" --package "${package}" "${release_args[@]}"; then
      echo "Release preparation failed on ${temporary_branch}; inspect the worktree before retrying." >&2
      exit 1
    fi
  done
  for package in "${selected_packages[@]}"; do
    if ! cargo release replace --package "${package}" "${release_args[@]}"; then
      echo "Release preparation failed on ${temporary_branch}; inspect the worktree before retrying." >&2
      exit 1
    fi
  done
fi

cargo metadata --offline --format-version 1 >/dev/null
cargo metadata --locked --offline --format-version 1 >/dev/null
python3 "${script_dir}/release-versions.py" check-workspace "${workspace_root}" "${check_args[@]}"

release_notes="$(mktemp)"
trap 'rm -f "${release_notes}"' EXIT
for ((index = 0; index < ${#selected_packages[@]}; index++)); do
  package="${selected_packages[index]}"
  version="${selected_versions[index]}"
  printf '# %s %s\n\n' "${package}" "${version}" >>"${release_notes}"

  if (( index > 0 )); then
    dependencies=()
    for ((dependency_index = index - 1; dependency_index >= 0; dependency_index--)); do
      dependency="${selected_packages[dependency_index]}"
      dependencies+=("\`${dependency}\` to ${selected_versions[dependency_index]}")
    done
    if (( ${#dependencies[@]} == 1 )); then
      printf 'Updated dependency %s.\n\n' "${dependencies[0]}" >>"${release_notes}"
    elif (( ${#dependencies[@]} == 2 )); then
      printf 'Updated dependencies: %s and %s.\n\n' \
        "${dependencies[0]}" "${dependencies[1]}" >>"${release_notes}"
    else
      for ((dependency_index = 0; dependency_index < ${#dependencies[@]}; dependency_index++)); do
        if (( dependency_index == 0 )); then
          printf 'Updated dependencies: %s' "${dependencies[dependency_index]}" >>"${release_notes}"
        elif (( dependency_index == ${#dependencies[@]} - 1 )); then
          printf ', and %s.\n\n' "${dependencies[dependency_index]}" >>"${release_notes}"
        else
          printf ', %s' "${dependencies[dependency_index]}" >>"${release_notes}"
        fi
      done
    fi
  fi

  changes="$(git log --format='- %as %s' --date=short --perl-regexp --invert-grep \
    --grep='^(Merge|Pull request|Release)' \
    "${previous_tags[index]}..${base_commit}" -- "${package}")"
  if [[ -n "${changes}" ]]; then
    printf '%s\n\n' "${changes}" >>"${release_notes}"
  elif (( index == 0 )); then
    echo "No crate-specific changes found for ${package} since ${previous_tags[index]}" >&2
    exit 1
  fi
done

commit_body="$(cat "${release_notes}")"
cat RELEASE_NOTES >>"${release_notes}"
mv "${release_notes}" RELEASE_NOTES
trap - EXIT

git add --update
if ! git commit -m "Release ${primary_package} ${primary_version}" -m "${commit_body}"; then
  echo "Release preparation failed on ${temporary_branch}; inspect the worktree before retrying." >&2
  exit 1
fi

git branch -m "${release_branch}"

if [[ -n "$(git status --porcelain=v1)" ]]; then
  echo "Release preparation left uncommitted changes behind." >&2
  exit 1
fi
required_paths=(Cargo.lock RELEASE_NOTES)
for package in "${selected_packages[@]}"; do
  required_paths+=("${package}/Cargo.toml")
  if [[ "${package}" == "tokio-boring" ]]; then
    required_paths+=(tokio-boring/README.md)
  fi
done
if [[ "${primary_package}" != "hyper-boring" ]]; then
  required_paths+=(Cargo.toml)
fi
for path in "${required_paths[@]}"; do
  if ! git diff --name-only "${base_commit}..HEAD" | grep -Fxq "${path}"; then
    echo "The release commit did not update ${path}." >&2
    exit 1
  fi
done

if (( offline )); then
  preparation_summary="without network access"
else
  preparation_summary="from canonical ${current_branch}"
fi

cat <<EOF
Prepared ${release_branch} ${preparation_summary}. Inspect the release commit,
then publish the branch and open its PR manually:

  git push --set-upstream origin ${release_branch}
  gh pr create --base ${current_branch} --head ${release_branch} --title "Release ${primary_package} ${primary_version}" --body ""
EOF
