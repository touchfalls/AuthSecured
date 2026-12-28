#!/usr/bin/env python3
"""Upload AuthSecured release JARs to CurseForge using the CurseForge Upload API.

Each upload carries the full changelog from MODRINTH_CHANGELOG_<version>.md (or --changelog).
Fabric JARs upload to the CurseForge Mods project (CURSEFORGE_PROJECT_ID). If
CURSEFORGE_PAPER_PROJECT_ID is also set, the Paper/Purpur/Folia JAR uploads to the
separate Bukkit/Paper CurseForge project on dev.bukkit.org.

Token: CURSEFORGE_TOKEN environment variable, or the file named by
CURSEFORGE_TOKEN_FILE (default ~/.config/authsecured/curseforge-token). Create an
API token at https://legacy.curseforge.com/account/api-tokens. It is never printed.

Usage:
    scripts/publish_curseforge.py            # dry run: show what would be uploaded
    scripts/publish_curseforge.py --publish  # upload
"""

import argparse
import json
import os
import pathlib
import re
import sys
import urllib.error
import urllib.request
import uuid

FABRIC_API_BASE = "https://minecraft.curseforge.com/api"
BUKKIT_API_BASE = "https://dev.bukkit.org/api"
USER_AGENT = "touchfalls/AuthSecured release script (github.com/touchfalls/AuthSecured)"
ROOT = pathlib.Path(__file__).resolve().parent.parent

PAPER_GAME_VERSIONS = [
    "1.21", "1.21.1", "1.21.2", "1.21.3", "1.21.4", "1.21.5", "1.21.6", "1.21.7", "1.21.8",
    "1.21.9", "1.21.10", "1.21.11", "26.1", "26.1.1", "26.1.2", "26.2", "26.3", "26.4", "26.4.1",
]


def project_version() -> str:
    match = re.search(r'version = "([^"]+)"', (ROOT / "build.gradle.kts").read_text())
    if not match:
        sys.exit("Cannot read the project version from build.gradle.kts")
    return match.group(1)


def fabric_targets() -> list[str]:
    text = (ROOT / "build_fabric_matrix.sh").read_text()
    block = re.search(r"versions=\((.*?)\)", text, re.DOTALL)
    if not block:
        sys.exit("Cannot read Fabric versions from build_fabric_matrix.sh")
    return re.findall(r'"([^"]+)"', block.group(1))


def load_token(required: bool = True) -> str | None:
    token = os.environ.get("CURSEFORGE_TOKEN", "").strip()
    if token:
        return token
    path = pathlib.Path(os.environ.get(
        "CURSEFORGE_TOKEN_FILE", "~/.config/authsecured/curseforge-token")).expanduser()
    if path.is_file():
        return path.read_text().strip()
    if required:
        sys.exit(f"No CurseForge token: set CURSEFORGE_TOKEN or create {path}")
    return None


def request(method: str, url: str, token: str, body: bytes = None, content_type: str = None):
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("User-Agent", USER_AGENT)
    req.add_header("X-Api-Token", token)
    if content_type:
        req.add_header("Content-Type", content_type)
    try:
        with urllib.request.urlopen(req, timeout=120) as response:
            return json.loads(response.read() or b"null")
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", "replace")[:500]
        raise RuntimeError(f"{method} {url} failed: HTTP {error.code} {detail}") from None


def multipart(metadata: dict, file_path: pathlib.Path):
    boundary = uuid.uuid4().hex
    parts = [
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"\r\n"
        f"Content-Type: application/json\r\n\r\n".encode() + json.dumps(metadata).encode() + b"\r\n",
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{file_path.name}\"\r\n"
        f"Content-Type: application/java-archive\r\n\r\n".encode() + file_path.read_bytes() + b"\r\n",
        f"--{boundary}--\r\n".encode(),
    ]
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def index_game_versions(version_types: list[dict], versions: list[dict]) -> dict[str, dict[str, int]]:
    """Groups CurseForge version IDs into minecraft, loader, java, and environment lookups."""
    type_slugs = {entry["id"]: entry.get("slug", "") for entry in version_types}
    minecraft: dict[str, int] = {}
    loaders: dict[str, int] = {}
    java: dict[str, int] = {}
    env: dict[str, int] = {}

    for entry in versions:
        type_slug = type_slugs.get(entry.get("gameVersionTypeID"), "")
        name = entry.get("name", "")
        slug = entry.get("slug", "")
        vid = entry["id"]
        if type_slug == "modloader":
            loaders[slug.lower()] = vid
            loaders[name.lower()] = vid
        elif type_slug == "java":
            java[slug.lower()] = vid
            java[name.lower()] = vid
        elif type_slug == "environment":
            env[slug.lower()] = vid
            env[name.lower()] = vid
        elif type_slug.startswith("minecraft-"):
            minecraft[name] = vid
            minecraft[slug] = vid
    return {"minecraft": minecraft, "loaders": loaders, "java": java, "env": env}


def resolve_fabric_version_ids(mc_versions: list[str], catalog: dict[str, dict[str, int]]) -> list[int]:
    ids = []
    for mc_version in mc_versions:
        mc_id = catalog["minecraft"].get(mc_version)
        if mc_id is None:
            raise ValueError(f"CurseForge has no Minecraft version entry for '{mc_version}'")
        ids.append(mc_id)
    fabric_id = catalog["loaders"].get("fabric")
    if fabric_id is not None:
        ids.append(fabric_id)
    server_id = catalog["env"].get("server")
    if server_id is not None:
        ids.append(server_id)
    java_key = "java-25" if mc_versions[0].startswith("26.") else "java-21"
    java_id = catalog["java"].get(java_key)
    if java_id is not None:
        ids.append(java_id)
    return ids


def resolve_paper_version_ids(mc_versions: list[str], catalog: dict[str, dict[str, int]]) -> list[int]:
    ids = [catalog["minecraft"][v] for v in mc_versions if v in catalog["minecraft"]]
    if not ids:
        raise ValueError("No supported Minecraft versions matched the CurseForge Bukkit catalog")
    return ids


def build_plan(version: str, changelog: str, fabric_project: str, paper_project: str) -> list[dict]:
    libs = ROOT / "build" / "libs"
    uploads: list[dict] = []
    if fabric_project:
        targets = fabric_targets()
        exact = [mc for mc in targets if not mc.startswith("26.")]
        mc26 = [mc for mc in targets if mc.startswith("26.")]
        for mc in exact:
            uploads.append({
                "kind": "fabric",
                "api_base": FABRIC_API_BASE,
                "project_id": fabric_project,
                "mc_versions": [mc],
                "file": libs / f"authsecured-fabric-{version}+mc{mc}.jar",
                "metadata": {
                    "changelog": changelog,
                    "changelogType": "markdown",
                    "displayName": f"AuthSecured {version} (Fabric {mc})",
                    "releaseType": "release",
                    "relations": {
                        "projects": [{"slug": "fabric-api", "type": "requiredDependency"}],
                    },
                },
            })
        if mc26:
            uploads.append({
                "kind": "fabric",
                "api_base": FABRIC_API_BASE,
                "project_id": fabric_project,
                "mc_versions": mc26,
                "file": libs / f"authsecured-fabric-{version}+mc26.x.jar",
                "metadata": {
                    "changelog": changelog,
                    "changelogType": "markdown",
                    "displayName": f"AuthSecured {version} (Fabric {mc26[0]}-{mc26[-1]})",
                    "releaseType": "release",
                    "relations": {
                        "projects": [{"slug": "fabric-api", "type": "requiredDependency"}],
                    },
                },
            })
    if paper_project:
        uploads.append({
            "kind": "paper",
            "api_base": BUKKIT_API_BASE,
            "project_id": paper_project,
            "mc_versions": list(PAPER_GAME_VERSIONS),
            "file": libs / f"authsecured-paper-{version}.jar",
            "metadata": {
                "changelog": changelog,
                "changelogType": "markdown",
                "displayName": f"AuthSecured {version} (Paper/Purpur/Folia)",
                "releaseType": "release",
            },
        })
    return uploads


def fetch_catalog(api_base: str, token: str) -> dict[str, dict[str, int]]:
    version_types = request("GET", f"{api_base}/game/version-types", token)
    versions = request("GET", f"{api_base}/game/versions", token)
    return index_game_versions(version_types, versions)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--publish", action="store_true", help="upload instead of a dry run")
    parser.add_argument("--project-id", default=os.environ.get("CURSEFORGE_PROJECT_ID", "").strip(),
                        help="CurseForge Fabric mod project ID (or CURSEFORGE_PROJECT_ID)")
    parser.add_argument("--paper-project-id", default=os.environ.get("CURSEFORGE_PAPER_PROJECT_ID", "").strip(),
                        help="Optional CurseForge Bukkit/Paper project ID (or CURSEFORGE_PAPER_PROJECT_ID)")
    parser.add_argument("--changelog", default="", help="Override changelog markdown path")
    args = parser.parse_args()

    if not args.project_id and not args.paper_project_id:
        sys.exit("Set CURSEFORGE_PROJECT_ID (or --project-id) and/or CURSEFORGE_PAPER_PROJECT_ID")

    version = project_version()
    changelog_path = pathlib.Path(args.changelog) if args.changelog else ROOT / f"MODRINTH_CHANGELOG_{version}.md"
    if not changelog_path.is_file():
        sys.exit(f"Missing {changelog_path}")
    changelog = changelog_path.read_text().strip()

    uploads = build_plan(version, changelog, args.project_id, args.paper_project_id)
    missing = [str(u["file"].relative_to(ROOT)) for u in uploads if not u["file"].is_file()]
    if missing:
        sys.exit("Missing release files:\n  " + "\n  ".join(missing))

    token = load_token(required=args.publish)
    catalogs: dict[str, dict[str, dict[str, int]]] = {}
    if token:
        for base in {u["api_base"] for u in uploads}:
            catalogs[base] = fetch_catalog(base, token)

    for upload in uploads:
        label = f"{upload['kind']:<6} project={upload['project_id']} {upload['file'].name}"
        if token:
            catalog = catalogs[upload["api_base"]]
            game_versions = (
                resolve_fabric_version_ids(upload["mc_versions"], catalog)
                if upload["kind"] == "fabric"
                else resolve_paper_version_ids(upload["mc_versions"], catalog)
            )
            upload["metadata"]["gameVersions"] = game_versions
        if not args.publish:
            ids = upload["metadata"].get("gameVersions", "unresolved (no token)")
            print(f"would   {label} gameVersions={ids}")
            continue
        body, content_type = multipart(upload["metadata"], upload["file"])
        created = request("POST", f"{upload['api_base']}/projects/{upload['project_id']}/upload-file",
                          token, body, content_type)
        print(f"created {label} id={created.get('id')}")

    if not args.publish:
        print("Dry run only. Re-run with --publish to upload.")


if __name__ == "__main__":
    main()
