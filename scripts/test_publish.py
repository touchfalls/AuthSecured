import pathlib
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import publish_curseforge
import publish_modrinth


class PublishScriptsTest(unittest.TestCase):
    def test_modrinth_and_curseforge_share_fabric_matrix_targets(self):
        targets = publish_modrinth.fabric_targets()
        self.assertIn("1.21.1", targets)
        self.assertIn("26.4.1", targets)

        modrinth_plan = publish_modrinth.plan("1.4.1", "notes")
        self.assertEqual(4, len(modrinth_plan))
        self.assertEqual([u["data"]["version_number"] for u in modrinth_plan],
                         ["1.4.1", "1.4.1+mc1.21.1", "1.4.1+mc1.21.11", "1.4.1+mc26.x"])
        self.assertIn("26.4.1", modrinth_plan[-1]["data"]["game_versions"])

        cf_plan = publish_curseforge.build_plan("1.4.1", "notes", "12345", "67890")
        self.assertEqual(4, len(cf_plan))
        self.assertEqual(cf_plan[2]["file"].name, "authsecured-fabric-1.4.1+mc26.x.jar")
        self.assertEqual(cf_plan[2]["mc_versions"], modrinth_plan[-1]["data"]["game_versions"])

    def test_curseforge_catalog_accepts_mod_loaders_slug_and_bukkit(self):
        version_types = [
            {"id": 68441, "slug": "mod-loaders"},
            {"id": 75208, "slug": "environment"},
            {"id": 2, "slug": "java"},
            {"id": 77777, "slug": "minecraft-26"},
            {"id": 42, "slug": "bukkit"},
        ]
        versions = [
            {"id": 7499, "gameVersionTypeID": 68441, "name": "Fabric", "slug": "fabric"},
            {"id": 9639, "gameVersionTypeID": 75208, "name": "Server", "slug": "server"},
            {"id": 12000, "gameVersionTypeID": 2, "name": "Java 25", "slug": "java-25"},
            {"id": 26001, "gameVersionTypeID": 77777, "name": "26.1", "slug": "26-1"},
            {"id": 26041, "gameVersionTypeID": 77777, "name": "26.4.1", "slug": "26-4-1"},
            {"id": 31021, "gameVersionTypeID": 42, "name": "1.21.11", "slug": "1-21-11"},
        ]
        catalog = publish_curseforge.index_game_versions(version_types, versions)
        self.assertEqual(
            [26001, 26041, 7499, 9639, 12000],
            publish_curseforge.resolve_fabric_version_ids(["26.1", "26.4.1"], catalog),
        )
        self.assertEqual([31021], publish_curseforge.resolve_paper_version_ids(["1.21.11"], catalog))

    def test_curseforge_rejects_missing_fabric_loader_instead_of_silent_upload(self):
        catalog = publish_curseforge.index_game_versions(
            [{"id": 77777, "slug": "minecraft-26"}],
            [{"id": 26001, "gameVersionTypeID": 77777, "name": "26.1", "slug": "26-1"}],
        )
        with self.assertRaises(ValueError):
            publish_curseforge.resolve_fabric_version_ids(["26.1"], catalog)

    def test_curseforge_uses_its_own_token_header_and_metadata_field(self):
        body, content_type = publish_modrinth.multipart({}, pathlib.Path(__file__), "metadata")
        self.assertIn(b'name="metadata"', body)
        self.assertIn(b'name="data"', publish_modrinth.multipart({}, pathlib.Path(__file__))[0])
        with patch("urllib.request.urlopen") as send:
            send.return_value.__enter__.return_value.read.return_value = b"{}"
            publish_curseforge.curseforge_request("POST", "https://example.org", "test-token", body, content_type)
            headers = dict(send.call_args.args[0].header_items())
            self.assertEqual(headers["X-api-token"], "test-token")
            self.assertNotIn("Authorization", headers)

    def test_workflows_upload_artifacts_before_running_downloaded_smoke_server(self):
        for rel in (".github/workflows/release.yml", ".github/workflows/build.yml"):
            text = (publish_modrinth.ROOT / rel).read_text()
            self.assertLess(
                text.index("actions/upload-artifact@"),
                text.index("scripts/smoke_fabric.sh"),
                f"{rel} must upload artifacts before running downloaded server JARs",
            )


if __name__ == "__main__":
    unittest.main()
