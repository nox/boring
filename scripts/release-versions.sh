#!/usr/bin/env bash

set -euo pipefail

packages=(boring-sys boring tokio-boring hyper-boring)
semver_pattern='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?(\+([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?$'

fail() {
  echo "error: $*" >&2
  return 1
}

parse_version() {
  local value="${1#v}"
  if [[ ! "${value}" =~ ${semver_pattern} ]]; then
    fail "invalid semantic version: ${value}"
    return
  fi
  version_text="${value}"
  version_major="${BASH_REMATCH[1]}"
  version_minor="${BASH_REMATCH[2]}"
  version_patch="${BASH_REMATCH[3]}"
  version_prerelease="${BASH_REMATCH[5]:-}"
}

compare_prerelease() {
  local left="$1" right="$2" index left_part right_part left_numeric right_numeric
  local -a left_parts right_parts
  IFS='.' read -r -a left_parts <<<"${left}"
  IFS='.' read -r -a right_parts <<<"${right}"
  if [[ -z "${left}" || -z "${right}" ]]; then
    if [[ -z "${left}" && -z "${right}" ]]; then
      echo 0
    elif [[ -z "${left}" ]]; then
      echo 1
    else
      echo -1
    fi
    return
  fi
  for ((index = 0; index < ${#left_parts[@]} || index < ${#right_parts[@]}; index++)); do
    if (( index >= ${#left_parts[@]} )); then
      echo -1
      return
    fi
    if (( index >= ${#right_parts[@]} )); then
      echo 1
      return
    fi
    left_part="${left_parts[index]}"
    right_part="${right_parts[index]}"
    [[ "${left_part}" == "${right_part}" ]] && continue
    left_numeric=0
    right_numeric=0
    [[ "${left_part}" =~ ^[0-9]+$ ]] && left_numeric=1
    [[ "${right_part}" =~ ^[0-9]+$ ]] && right_numeric=1
    if (( left_numeric && right_numeric )); then
      if (( 10#${left_part} > 10#${right_part} )); then echo 1; else echo -1; fi
    elif (( left_numeric != right_numeric )); then
      if (( left_numeric )); then echo -1; else echo 1; fi
    elif [[ "${left_part}" > "${right_part}" ]]; then
      echo 1
    else
      echo -1
    fi
    return
  done
  echo 0
}

bump_level() {
  local old="$1" new="$2" old_major old_minor old_patch old_prerelease comparison
  parse_version "${old}"
  old_major="${version_major}"
  old_minor="${version_minor}"
  old_patch="${version_patch}"
  old_prerelease="${version_prerelease}"
  parse_version "${new}"
  if (( version_major != old_major )); then
    (( version_major > old_major )) || fail "new version ${version_text} must be newer than ${old}"
    echo major
    return
  fi
  if (( version_minor != old_minor )); then
    (( version_minor > old_minor )) || fail "new version ${version_text} must be newer than ${old}"
    echo minor
    return
  fi
  if (( version_patch != old_patch )); then
    (( version_patch > old_patch )) || fail "new version ${version_text} must be newer than ${old}"
    echo patch
    return
  fi
  comparison="$(compare_prerelease "${version_prerelease}" "${old_prerelease}")"
  (( comparison > 0 )) || fail "new version ${version_text} must be newer than ${old}"
  if [[ -n "${old_prerelease}" && -z "${version_prerelease}" ]]; then
    echo release
  else
    echo prerelease
  fi
}

bump_version() {
  local old="$1" level="$2"
  parse_version "${old}"
  case "${level}" in
    major) echo "$((version_major + 1)).0.0" ;;
    minor) echo "${version_major}.$((version_minor + 1)).0" ;;
    patch)
      if [[ -n "${version_prerelease}" ]]; then
        echo "${version_major}.${version_minor}.${version_patch}"
      else
        echo "${version_major}.${version_minor}.$((version_patch + 1))"
      fi
      ;;
    *) fail "unsupported relative version: ${level}" ;;
  esac
}

set_old() {
  local package="$1" version="$2"
  case "${package}" in
    boring-sys) old_boring_sys="${version}" ;;
    boring) old_boring="${version}" ;;
    tokio-boring) old_tokio_boring="${version}" ;;
    hyper-boring) old_hyper_boring="${version}" ;;
    *) fail "unknown crate: ${package}" ;;
  esac
}

set_new() {
  local package="$1" version="$2"
  case "${package}" in
    boring-sys) new_boring_sys="${version}" ;;
    boring) new_boring="${version}" ;;
    tokio-boring) new_tokio_boring="${version}" ;;
    hyper-boring) new_hyper_boring="${version}" ;;
    *) fail "unknown crate: ${package}" ;;
  esac
}

old_for() {
  case "$1" in
    boring-sys) echo "${old_boring_sys}" ;;
    boring) echo "${old_boring}" ;;
    tokio-boring) echo "${old_tokio_boring}" ;;
    hyper-boring) echo "${old_hyper_boring}" ;;
  esac
}

new_for() {
  case "$1" in
    boring-sys) echo "${new_boring_sys}" ;;
    boring) echo "${new_boring}" ;;
    tokio-boring) echo "${new_tokio_boring}" ;;
    hyper-boring) echo "${new_hyper_boring}" ;;
  esac
}

parse_assignment() {
  local kind="$1" assignment="$2" package version
  package="${assignment%%=*}"
  version="${assignment#*=}"
  [[ "${package}" != "${assignment}" && -n "${version}" ]] || fail "expected PACKAGE=VERSION, got: ${assignment}"
  parse_version "${version}"
  if [[ "${kind}" == old ]]; then
    set_old "${package}" "${version_text}"
  else
    set_new "${package}" "${version_text}"
  fi
}

reset_versions() {
  old_boring_sys=""
  old_boring=""
  old_tokio_boring=""
  old_hyper_boring=""
  new_boring_sys=""
  new_boring=""
  new_tokio_boring=""
  new_hyper_boring=""
  required_major=""
}

validate_plan() {
  local package old new level first=-1 index
  selected_packages=()
  selected_levels=()
  for ((index = 0; index < ${#packages[@]}; index++)); do
    package="${packages[index]}"
    old="$(old_for "${package}")"
    new="$(new_for "${package}")"
    [[ -n "${old}" ]] || fail "missing old version for ${package}"
    if [[ -n "${new}" ]]; then
      (( first < 0 )) && first="${index}"
      selected_packages+=("${package}")
      level="$(bump_level "${old}" "${new}")"
      selected_levels+=("${level}")
      if [[ -n "${required_major}" ]]; then
        parse_version "${new}"
        [[ "${version_major}" == "${required_major}" ]] || fail "${package} ${new} must have major version ${required_major}"
      fi
    elif (( first >= 0 )); then
      fail "released crates must form a downstream suffix"
    fi
  done
  (( first >= 0 )) || fail "at least one crate version is required"
  for ((index = first; index < ${#packages[@]}; index++)); do
    [[ -n "$(new_for "${packages[index]}")" ]] || fail "released crates must form a downstream suffix"
  done
  for level in "${selected_levels[@]}"; do
    [[ "${level}" == "${selected_levels[0]}" ]] || fail "released crates must use the same semantic bump level"
  done
}

emit_plan() {
  local format="$1" package old new separator="" prerelease=false
  if [[ "${format}" == tsv ]]; then
    for package in "${selected_packages[@]}"; do
      printf '%s\t%s\t%s\n' "${package}" "$(old_for "${package}")" "$(new_for "${package}")"
    done
    return
  fi
  for package in "${selected_packages[@]}"; do
    parse_version "$(new_for "${package}")"
    [[ -z "${version_prerelease}" ]] || prerelease=true
  done
  printf '{"packages":['
  for package in "${selected_packages[@]}"; do
    printf '%s"%s"' "${separator}" "${package}"
    separator=,
  done
  primary_package="${selected_packages[0]}"
  primary_version="$(new_for "${primary_package}")"
  printf '],"primary_package":"%s","primary_version":"%s","bump_level":"%s","is_prerelease":%s' \
    "${primary_package}" "${primary_version}" "${selected_levels[0]}" "${prerelease}"
  for map in old_versions versions tags; do
    printf ',"%s":{' "${map}"
    separator=""
    for package in "${selected_packages[@]}"; do
      if [[ "${map}" == old_versions ]]; then value="$(old_for "${package}")"
      elif [[ "${map}" == versions ]]; then value="$(new_for "${package}")"
      else value="${package}-v$(new_for "${package}")"
      fi
      printf '%s"%s":"%s"' "${separator}" "${package}" "${value}"
      separator=,
    done
    printf '}'
  done
  printf '}\n'
}

plan_command() {
  reset_versions
  while [[ "$#" -gt 0 ]]; do
    case "$1" in
      --old) parse_assignment old "$2"; shift 2 ;;
      --new) parse_assignment new "$2"; shift 2 ;;
      --required-major) required_major="$2"; shift 2 ;;
      *) fail "unknown plan argument: $1" ;;
    esac
  done
  validate_plan
  emit_plan json
}

resolve_command() {
  local release="" format=json package target level candidate old target_version
  reset_versions
  while [[ "$#" -gt 0 ]]; do
    case "$1" in
      --old) parse_assignment old "$2"; shift 2 ;;
      --release) release="$2"; shift 2 ;;
      --required-major) required_major="$2"; shift 2 ;;
      --format) format="$2"; shift 2 ;;
      *) fail "unknown resolve argument: $1" ;;
    esac
  done
  package="${release%%@*}"
  target="${release#*@}"
  [[ -n "${release}" && "${package}" != "${release}" && "${target}" != *"@"* ]] || fail "expected CRATE@VERSION, got: ${release}"
  case " ${packages[*]} " in *" ${package} "*) ;; *) fail "unknown crate: ${package}" ;; esac
  old="$(old_for "${package}")"
  [[ -n "${old}" ]] || fail "missing old version for ${package}"
  case "${target}" in
    major|minor|patch)
      level="${target}"
      target_version="$(bump_version "${old}" "${level}")"
      ;;
    *)
      parse_version "${target}"
      target_version="${version_text}"
      level="$(bump_level "${old}" "${target_version}")"
      case "${level}" in major|minor|patch) ;; *) fail "an exact version must represent a major, minor, or patch bump" ;; esac
      ;;
  esac
  found=0
  for candidate in "${packages[@]}"; do
    [[ "${candidate}" == "${package}" ]] && found=1
    (( found )) || continue
    if [[ "${candidate}" == "${package}" ]]; then
      set_new "${candidate}" "${target_version}"
    else
      set_new "${candidate}" "$(bump_version "$(old_for "${candidate}")" "${level}")"
    fi
  done
  validate_plan
  emit_plan "${format}"
}

workspace_version() {
  sed -n '/^\[workspace\.package\]$/,/^\[/ { s/^version = "\([^"]*\)"$/\1/p; }' "$1/Cargo.toml"
}

manifest_version() {
  sed -n '/^\[package\]$/,/^\[/ { s/^version = "\([^"]*\)"$/\1/p; }' "$1/$2/Cargo.toml"
}

dependency_version() {
  local root="$1" package="$2"
  sed -n "/^\[workspace\.dependencies\]$/,/^\[/ { s/^${package} = { version = \"\([^\"]*\)\".*$/\1/p; }" "$root/Cargo.toml"
}

check_workspace_command() {
  local root="" allow_shared=0 shared package version dependency
  while [[ "$#" -gt 0 ]]; do
    case "$1" in
      --allow-shared) allow_shared=1; shift ;;
      *) [[ -z "${root}" ]] || fail "unexpected check-workspace argument: $1"; root="$1"; shift ;;
    esac
  done
  [[ -n "${root}" ]] || fail "workspace path is required"
  shared="$(workspace_version "${root}")"
  if [[ -n "${shared}" ]]; then
    (( allow_shared )) || fail "workspace.package.version must not be set"
    grep -Fxq 'shared-version = true' "${root}/Cargo.toml" || fail "shared workspace must enable shared-version"
  elif grep -Fxq 'shared-version = true' "${root}/Cargo.toml"; then
    fail "workspace releases must not use shared-version"
  fi
  for package in "${packages[@]}"; do
    version="$(manifest_version "${root}" "${package}")"
    if [[ -n "${shared}" ]]; then
      grep -Fxq 'version = { workspace = true }' "${root}/${package}/Cargo.toml" || fail "${package} must inherit the workspace version"
      version="${shared}"
    else
      [[ -n "${version}" ]] || fail "${package} must have an explicit package version"
    fi
    parse_version "${version}"
    if [[ "${package}" != hyper-boring ]]; then
      dependency="$(dependency_version "${root}" "${package}")"
      [[ "${dependency}" == "${version_text}" ]] || fail "workspace dependency ${package} must use version ${version_text}"
    fi
  done
}

rewrite_file() {
  local source="$1" temporary
  temporary="$(mktemp)"
  cat >"${temporary}"
  cat "${temporary}" >"${source}"
  rm -f "${temporary}"
}

migrate_workspace_command() {
  local root="$1" shared package
  shared="$(workspace_version "${root}")"
  [[ -n "${shared}" ]] || fail "workspace does not use an inherited shared version"
  grep -Fxq 'shared-version = true' "${root}/Cargo.toml" || fail "workspace does not use an inherited shared version"
  awk '
    /^\[/ { section = $0 }
    section == "[workspace.package]" && /^version = / { next }
    section == "[workspace.metadata.release]" && $0 == "shared-version = true" {
      print "dependent-version = \"upgrade\""
      next
    }
    { print }
  ' "${root}/Cargo.toml" | rewrite_file "${root}/Cargo.toml"
  for package in "${packages[@]}"; do
    sed "s/^version = { workspace = true }$/version = \"${shared}\"/" \
      "${root}/${package}/Cargo.toml" | rewrite_file "${root}/${package}/Cargo.toml"
  done
  awk '
    $0 == "      - name: Cargo.toml boring versions consistency" {
      print "      - name: Check Cargo metadata"
      print "        run: cargo metadata --locked --no-deps --format-version 1 >/dev/null"
      skipping = 1
      next
    }
    skipping && ($0 ~ /^      - name:/ || $0 ~ /^  [^ ]/) { skipping = 0 }
    !skipping { print }
  ' "${root}/.github/workflows/ci.yml" | rewrite_file "${root}/.github/workflows/ci.yml"
  sed 's|^tag_pattern = "\[v0-9\]\*"$|tag_pattern = "^(v\|(?:boring-sys\|boring\|tokio-boring\|hyper-boring)-v)[0-9].*$"|' \
    "${root}/cliff.toml" | rewrite_file "${root}/cliff.toml"
}

command="${1:-}"
[[ -n "${command}" ]] || fail "command is required"
shift
case "${command}" in
  plan) plan_command "$@" ;;
  resolve) resolve_command "$@" ;;
  check-workspace) check_workspace_command "$@" ;;
  migrate-workspace) migrate_workspace_command "$@" ;;
  *) fail "unknown command: ${command}" ;;
esac
