#!/usr/bin/env python3

import argparse
import json
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path


PACKAGES = ("boring-sys", "boring", "tokio-boring", "hyper-boring")
SEMVER = re.compile(
    r"^(0|[1-9][0-9]*)\."
    r"(0|[1-9][0-9]*)\."
    r"(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


@dataclass(frozen=True)
class Version:
    text: str
    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...]

    @classmethod
    def parse(cls, value: str) -> "Version":
        value = value.removeprefix("v")
        match = SEMVER.fullmatch(value)
        if match is None:
            raise ValueError(f"invalid semantic version: {value}")
        prerelease = tuple(match.group(4).split(".")) if match.group(4) else ()
        return cls(value, int(match.group(1)), int(match.group(2)), int(match.group(3)), prerelease)

    def precedence(self, other: "Version") -> int:
        left_core = (self.major, self.minor, self.patch)
        right_core = (other.major, other.minor, other.patch)
        if left_core != right_core:
            return (left_core > right_core) - (left_core < right_core)
        if not self.prerelease or not other.prerelease:
            return (not self.prerelease) - (not other.prerelease)
        for left, right in zip(self.prerelease, other.prerelease):
            if left == right:
                continue
            left_numeric = left.isdigit()
            right_numeric = right.isdigit()
            if left_numeric and right_numeric:
                return (int(left) > int(right)) - (int(left) < int(right))
            if left_numeric != right_numeric:
                return -1 if left_numeric else 1
            return (left > right) - (left < right)
        return (len(self.prerelease) > len(other.prerelease)) - (
            len(self.prerelease) < len(other.prerelease)
        )


def assignments(values: list[str]) -> dict[str, str]:
    result = {}
    for value in values:
        name, separator, version = value.partition("=")
        if not separator or name not in PACKAGES or not version:
            raise ValueError(f"expected PACKAGE=VERSION, got: {value}")
        if name in result:
            raise ValueError(f"duplicate version for {name}")
        result[name] = Version.parse(version).text
    return result


def bump_level(old: Version, new: Version) -> str:
    if new.precedence(old) <= 0:
        raise ValueError(f"new version {new.text} must be newer than {old.text}")
    if new.major != old.major:
        return "major"
    if new.minor != old.minor:
        return "minor"
    if new.patch != old.patch:
        return "patch"
    if old.prerelease and not new.prerelease:
        return "release"
    return "prerelease"


def bump_version(old: Version, level: str) -> str:
    if level == "major":
        return f"{old.major + 1}.0.0"
    if level == "minor":
        return f"{old.major}.{old.minor + 1}.0"
    if level == "patch":
        if old.prerelease:
            return f"{old.major}.{old.minor}.{old.patch}"
        return f"{old.major}.{old.minor}.{old.patch + 1}"
    raise ValueError(f"unsupported relative version: {level}")


def plan(old_values: list[str], new_values: list[str], required_major: int | None) -> dict:
    old = assignments(old_values)
    new = assignments(new_values)
    missing = [package for package in PACKAGES if package not in old]
    if missing:
        raise ValueError(f"missing old versions for: {', '.join(missing)}")
    if not new:
        raise ValueError("at least one crate version is required")

    selected = [package for package in PACKAGES if package in new]
    first = PACKAGES.index(selected[0])
    expected = list(PACKAGES[first:])
    if selected != expected:
        raise ValueError(
            "released crates must form a downstream suffix; expected: "
            + ", ".join(expected)
        )
    levels = {}
    for package in selected:
        old_version = Version.parse(old[package])
        new_version = Version.parse(new[package])
        if required_major is not None and new_version.major != required_major:
            raise ValueError(
                f"{package} {new_version.text} must have major version {required_major}"
            )
        levels[package] = bump_level(old_version, new_version)
    if len(set(levels.values())) != 1:
        details = ", ".join(f"{package}: {levels[package]}" for package in selected)
        raise ValueError(f"released crates must use the same semantic bump level ({details})")

    primary = selected[0]
    return {
        "packages": selected,
        "primary_package": primary,
        "primary_version": new[primary],
        "bump_level": levels[primary],
        "is_prerelease": any(Version.parse(new[package]).prerelease for package in selected),
        "old_versions": {package: old[package] for package in selected},
        "versions": {package: new[package] for package in selected},
        "tags": {package: f"{package}-v{new[package]}" for package in selected},
    }


def resolve(old_values: list[str], release: str, required_major: int | None) -> dict:
    package, separator, target = release.partition("@")
    if not separator or package not in PACKAGES or not target or "@" in target:
        raise ValueError(f"expected CRATE@VERSION, got: {release}")
    old = assignments(old_values)
    missing = [candidate for candidate in PACKAGES if candidate not in old]
    if missing:
        raise ValueError(f"missing old versions for: {', '.join(missing)}")

    selected = PACKAGES[PACKAGES.index(package) :]
    if target in ("major", "minor", "patch"):
        level = target
        target_version = bump_version(Version.parse(old[package]), level)
    else:
        target_version = Version.parse(target).text
        level = bump_level(Version.parse(old[package]), Version.parse(target_version))
        if level not in ("major", "minor", "patch"):
            raise ValueError(
                "an exact version must represent a major, minor, or patch bump"
            )

    new_values = []
    for candidate in selected:
        version = (
            target_version
            if candidate == package
            else bump_version(Version.parse(old[candidate]), level)
        )
        new_values.append(f"{candidate}={version}")
    return plan(old_values, new_values, required_major)


def load_toml(path: Path) -> dict:
    with path.open("rb") as file:
        return tomllib.load(file)


def check_workspace(root: Path, allow_shared: bool) -> None:
    root_manifest = load_toml(root / "Cargo.toml")
    workspace_package = root_manifest.get("workspace", {}).get("package", {})
    release = root_manifest.get("workspace", {}).get("metadata", {}).get("release", {})
    shared_version = workspace_package.get("version")
    if shared_version is not None:
        if not allow_shared or release.get("shared-version") is not True:
            raise ValueError("workspace.package.version must not be set")
        shared_version = Version.parse(shared_version).text
    elif release.get("shared-version"):
        raise ValueError("workspace releases must not use shared-version")

    versions = {}
    for package in PACKAGES:
        package_data = load_toml(root / package / "Cargo.toml").get("package", {})
        version = package_data.get("version")
        if shared_version is not None and version == {"workspace": True}:
            versions[package] = shared_version
        elif isinstance(version, str):
            versions[package] = Version.parse(version).text
        else:
            raise ValueError(f"{package} must have an explicit package version")

    dependencies = root_manifest.get("workspace", {}).get("dependencies", {})
    for package in PACKAGES[:-1]:
        dependency = dependencies.get(package)
        if not isinstance(dependency, dict) or dependency.get("version") != versions[package]:
            raise ValueError(
                f"workspace dependency {package} must use version {versions[package]}"
            )


def migrate_workspace(root: Path) -> None:
    root_path = root / "Cargo.toml"
    root_manifest = load_toml(root_path)
    workspace = root_manifest.get("workspace", {})
    version = workspace.get("package", {}).get("version")
    release = workspace.get("metadata", {}).get("release", {})
    if not isinstance(version, str) or release.get("shared-version") is not True:
        raise ValueError("workspace does not use an inherited shared version")
    version = Version.parse(version).text

    section = ""
    removed_version = False
    replaced_shared = False
    root_lines = []
    for line in root_path.read_text().splitlines(keepends=True):
        if line.startswith("["):
            section = line.strip()
        if section == "[workspace.package]" and re.fullmatch(
            r'version = "[^"]*"\n?', line
        ):
            removed_version = True
            continue
        if section == "[workspace.metadata.release]" and line == "shared-version = true\n":
            root_lines.append('dependent-version = "upgrade"\n')
            replaced_shared = True
            continue
        root_lines.append(line)
    if not removed_version or not replaced_shared:
        raise ValueError("could not migrate workspace release configuration")
    root_path.write_text("".join(root_lines))

    for package in PACKAGES:
        manifest_path = root / package / "Cargo.toml"
        manifest = manifest_path.read_text()
        old = "version = { workspace = true }"
        if manifest.count(old) != 1:
            raise ValueError(f"could not migrate {package} package version")
        manifest_path.write_text(manifest.replace(old, f'version = "{version}"'))

    ci_path = root / ".github/workflows/ci.yml"
    ci_lines = ci_path.read_text().splitlines(keepends=True)
    step_name = "      - name: Cargo.toml boring versions consistency\n"
    try:
        start = ci_lines.index(step_name)
    except ValueError as error:
        raise ValueError("could not find the shared-version CI check") from error
    end = start + 1
    while end < len(ci_lines):
        line = ci_lines[end]
        if line.startswith("      - name:") or (
            line.startswith("  ") and not line.startswith("       ") and line.strip()
        ):
            break
        end += 1
    ci_lines[start:end] = [
        "      - name: Check Cargo metadata\n",
        "        run: cargo metadata --locked --no-deps --format-version 1 >/dev/null\n",
    ]
    ci_path.write_text("".join(ci_lines))

    cliff_path = root / "cliff.toml"
    cliff = cliff_path.read_text()
    old_pattern = 'tag_pattern = "[v0-9]*"'
    new_pattern = (
        'tag_pattern = "^(v|(?:boring-sys|boring|tokio-boring|hyper-boring)-v)'
        '[0-9].*$"'
    )
    if cliff.count(old_pattern) != 1:
        raise ValueError("could not migrate git-cliff tag pattern")
    cliff_path.write_text(cliff.replace(old_pattern, new_pattern))


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)

    plan_parser = subparsers.add_parser("plan")
    plan_parser.add_argument("--old", action="append", default=[])
    plan_parser.add_argument("--new", action="append", default=[])
    plan_parser.add_argument("--required-major", type=int)

    resolve_parser = subparsers.add_parser("resolve")
    resolve_parser.add_argument("--old", action="append", default=[])
    resolve_parser.add_argument("--release", required=True)
    resolve_parser.add_argument("--required-major", type=int)
    resolve_parser.add_argument("--format", choices=("json", "tsv"), default="json")

    check_parser = subparsers.add_parser("check-workspace")
    check_parser.add_argument("root", type=Path)
    check_parser.add_argument("--allow-shared", action="store_true")

    migrate_parser = subparsers.add_parser("migrate-workspace")
    migrate_parser.add_argument("root", type=Path)

    args = parser.parse_args()
    try:
        if args.command == "plan":
            print(
                json.dumps(
                    plan(args.old, args.new, args.required_major),
                    separators=(",", ":"),
                )
            )
        elif args.command == "resolve":
            result = resolve(args.old, args.release, args.required_major)
            if args.format == "json":
                print(json.dumps(result, separators=(",", ":")))
            else:
                for package in result["packages"]:
                    print(
                        "\t".join(
                            (
                                package,
                                result["old_versions"][package],
                                result["versions"][package],
                            )
                        )
                    )
        elif args.command == "check-workspace":
            check_workspace(args.root, args.allow_shared)
        else:
            migrate_workspace(args.root)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
