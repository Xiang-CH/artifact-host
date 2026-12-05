import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import test_service
from artifact_host import storage
from artifact_host.app import create_app
from artifact_host.icons import link_tags
from artifact_host.maintenance import backup,restore,backfill

class Maintenance(unittest.TestCase):
    setUp = test_service.Service.setUp
    headers = test_service.Service.headers
    upload = test_service.Service.upload
    get = test_service.Service.get
    # Inherit helpers only, not duplicate the entire suite.
    def test_backup_restore_and_tamper(self):
        value=self.upload('report.md',b'# Backup survives').json
        with tempfile.TemporaryDirectory() as temporary:
            snapshot=Path(temporary)/'snapshot';restored=Path(temporary)/'restored'
            backup(snapshot)
            self.private.delete('/api/artifacts/'+value['id'],headers=self.headers())
            restore(snapshot,restored)
            with patch.object(storage,'ROOT',restored):
                result=self.get(value);self.assertEqual(result.status_code,200);self.assertIn(b'Backup survives',result.data);result.close()
                self.assertEqual(self.private.get('/api/artifacts',headers=self.headers()).status_code,200)
            (snapshot/value['id']/'report.md').write_text('changed')
            with self.assertRaises(ValueError):restore(snapshot,Path(temporary)/'corrupt')

    def test_legacy_markdown_backfill(self):
        value=self.upload('legacy.md',b'# Old report').json
        import shutil
        shutil.rmtree(storage.ROOT/value['id']/'.artifact-render')
        self.assertEqual(self.get(value).mimetype,'application/octet-stream')
        backfill()
        self.assertEqual(self.get(value).mimetype,'text/html')
        self.assertIn(b'<h1>Old report</h1>',self.get(value).data)

    def test_refreshed_markdown_uses_listener_mount_for_icons(self):
        value = self.upload('report.md', b'# Report').json
        cache = storage.ROOT / value['id'] / '.artifact-render' / 'report.md'
        env = dict(os.environ, ARTIFACT_DATA=str(storage.ROOT))
        env.pop('PUBLIC_PATH', None)
        cache.write_bytes(cache.read_bytes().replace(b'</head>', link_tags('').encode() + b'</head>'))
        self.assertIn(b'href="/favicon.svg"', cache.read_bytes())

        result = subprocess.run(
            [sys.executable, '-m', 'artifact_host.maintenance', 'backfill', '--refresh'],
            env=env, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(b'rel="icon"', cache.read_bytes())

        for prefix in ('/a', ''):
            with self.subTest(prefix=prefix):
                with patch('artifact_host.app.PUBLIC_PATH', prefix):
                    app = create_app(False)
                app.config["SERVER_NAME"] = "127.0.0.1"
                path = f"{prefix}/s/{value['id']}/{value['slug']}/"
                with app.test_client().get(path) as response:
                    self.assertEqual(response.status_code, 200)
                    self.assertIn(link_tags(prefix).encode(), response.data)
                    if prefix:
                        self.assertNotIn(b'href="/favicon.svg"', response.data)
