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


def plan(
    old_values: list[str],
    new_values: list[str],
    required_major: int | None,
    shared: bool,
) -> dict:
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
    if shared and (selected != list(PACKAGES) or len(set(new.values())) != 1):
        raise ValueError(
            "shared-version branches require the same new version for all four crates"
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


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)

    plan_parser = subparsers.add_parser("plan")
    plan_parser.add_argument("--old", action="append", default=[])
    plan_parser.add_argument("--new", action="append", default=[])
    plan_parser.add_argument("--required-major", type=int)
    plan_parser.add_argument("--shared", action="store_true")

    check_parser = subparsers.add_parser("check-workspace")
    check_parser.add_argument("root", type=Path)
    check_parser.add_argument("--allow-shared", action="store_true")

    args = parser.parse_args()
    try:
        if args.command == "plan":
            print(
                json.dumps(
                    plan(args.old, args.new, args.required_major, args.shared),
                    separators=(",", ":"),
                )
            )
        else:
            check_workspace(args.root, args.allow_shared)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
