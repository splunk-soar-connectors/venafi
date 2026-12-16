#!/usr/bin/env python3
# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Prepare Dependabot PRs and classify whether runtime review is required."""

from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path


ROOT = Path.cwd()
BASE_ROOT = ROOT / ".workflow-base"


def toml_at_base(path: str) -> dict:
    if path not in {"pyproject.toml", "uv.lock"}:
        raise ValueError(f"Unsupported base file: {path}")
    return tomllib.loads((BASE_ROOT / path).read_text())


def lock_packages(lock: dict) -> dict[str, list[dict]]:
    packages: dict[str, list[dict]] = {}
    for package in lock.get("package", []):
        packages.setdefault(package["name"], []).append(package)
    return packages


def runtime_package_names(lock: dict) -> set[str]:
    packages = lock_packages(lock)
    roots = packages.get("venafi", [])
    if not roots:
        raise RuntimeError("uv.lock does not contain the Venafi project package")

    reachable: set[str] = set()
    pending = [
        dependency["name"]
        for root in roots
        for dependency in root.get("dependencies", [])
    ]
    while pending:
        name = pending.pop()
        if name in reachable:
            continue
        reachable.add(name)
        for package in packages.get(name, []):
            pending.extend(
                dependency["name"] for dependency in package.get("dependencies", [])
            )
    return reachable


def package_versions(lock: dict) -> dict[str, tuple[str, ...]]:
    return {
        name: tuple(sorted(package["version"] for package in records))
        for name, records in lock_packages(lock).items()
    }


def version_bump(version: str) -> str:
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", version)
    if not match:
        raise RuntimeError(f"Expected a stable three-part app version, got {version!r}")
    major, minor, patch = (int(part) for part in match.groups())
    return f"{major}.{minor}.{patch + 1}"


def  set_project_version(path: Path, version: str) -> None:
    contents = path.read_text()
    updated, count = re.subn(
        r'(?m)^version\s*=\s*"[^"]+"$',
        f'version = "{version}"',
        contents,
        count=1,
    )
    if count != 1:
        raise RuntimeError("Could not find [project].version in pyproject.toml")
    path.write_text(updated)


def changed_packages(
    base_lock: dict, head_lock: dict
) -> dict[str, tuple[tuple[str, ...], tuple[str, ...]]]:
    before = package_versions(base_lock)
    after = package_versions(head_lock)
    changed = {}
    for name in sorted(before.keys() | after.keys()):
        old, new = before.get(name, ()), after.get(name, ())
        if old != new and name != "venafi":
            changed[name] = (old, new)
    return changed


def has_major_change(
    changed: dict[str, tuple[tuple[str, ...], tuple[str, ...]]],
) -> bool:
    for old_versions, new_versions in changed.values():
        old_majors = {
            match.group(1)
            for version in old_versions
            if (match := re.match(r"^v?(\d+)", version))
        }
        new_majors = {
            match.group(1)
            for version in new_versions
            if (match := re.match(r"^v?(\d+)", version))
        }
        if old_majors and new_majors and old_majors != new_majors:
            return True
    return False


def main() -> None:
    pr_number = os.environ["PR_NUMBER"]
    base_project = toml_at_base("pyproject.toml")["project"]
    head_project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    base_lock = toml_at_base("uv.lock")
    head_lock = tomllib.loads(Path("uv.lock").read_text())

    base_requirements = sorted(base_project.get("dependencies", []))
    head_requirements = sorted(head_project.get("dependencies", []))
    pr_title = os.environ.get("PR_TITLE", "")
    updates_uv = base_requirements != head_requirements or bool(
        changed_packages(base_lock, head_lock)
    )

    changed = changed_packages(base_lock, head_lock)
    runtime = runtime_package_names(base_lock) | runtime_package_names(head_lock)
    action_major = re.search(
        r"\bfrom\s+v?(\d+)(?:\.\d+){0,2}\s+to\s+v?(\d+)(?:\.\d+){0,2}\b",
        pr_title,
    )
    important = (
        bool(runtime.intersection(changed))
        or base_requirements != head_requirements
        or has_major_change(changed)
        or bool(action_major and action_major.group(1) != action_major.group(2))
    )

    if updates_uv:
        base_version = base_project["version"]
        current_version = head_project["version"]
        if current_version == base_version:
            current_version = version_bump(base_version)
            set_project_version(Path("pyproject.toml"), current_version)

        details = []
        for name, (old, new) in changed.items():
            if old and new:
                details.append(f"{name} {', '.join(old)} → {', '.join(new)}")
            elif new:
                details.append(f"add {name} {', '.join(new)}")
        description = "; ".join(details) or pr_title or "Update Python dependencies"
        notes_path = Path("release_notes/unreleased.md")
        notes = notes_path.read_text().rstrip()
        marker = f"<!-- dependabot-pr-{pr_number} -->"
        if marker not in notes:
            notes_path.write_text(
                f"{notes}\n\n{marker}\n* Update Python dependencies: {description}.\n"
            )
    else:
        notes_path = Path("release_notes/unreleased.md")
        notes = notes_path.read_text().rstrip()
        marker = f"<!-- dependabot-pr-{pr_number} -->"
        if marker not in notes:
            notes_path.write_text(
                f"{notes}\n\n{marker}\n* Update GitHub Actions dependencies.\n"
            )

    risk = "important" if important else "low"
    summary = ", ".join(changed) if changed else "no Python package version changes"
    output = Path(os.environ["GITHUB_OUTPUT"])
    with output.open("a") as stream:
        stream.write(f"risk={risk}\n")
        stream.write(f"updates_uv={str(updates_uv).lower()}\n")
        stream.write(f"summary={summary}\n")
    print(f"Risk: {risk}; changed packages: {summary}")


if __name__ == "__main__":
    main()
