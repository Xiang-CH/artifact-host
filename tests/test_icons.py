import os
import struct
import unittest
from unittest.mock import patch
import test_service
from artifact_host import storage
from artifact_host.app import PUBLIC, create_app
from artifact_host.icons import link_tags


class Icons(unittest.TestCase):
    setUp = test_service.Service.setUp
    headers = test_service.Service.headers
    upload = test_service.Service.upload
    get = test_service.Service.get

    def test_icon_files_and_dashboard_links(self):
        for client in (self.private, self.public):
            svg = client.get('/favicon.svg', headers={'Sec-Fetch-Dest': 'image'})
            self.assertEqual(svg.status_code, 200)
            self.assertEqual(svg.mimetype, 'image/svg+xml')
            self.assertNotIn('attachment', svg.headers.get('Content-Disposition', ''))
            for color in (b'#202e43', b'#f7f8fa', b'#a9c3e7'):
                self.assertIn(color, svg.data)
            lowered = svg.data.lower()
            self.assertNotIn(b'<script', lowered)
            self.assertNotIn(b'href=', lowered)
            self.assertNotIn(b'xlink', lowered)
            self.assertNotIn(b'foreignobject', lowered)
            svg.close()
            ico = client.get('/favicon.ico', headers={'Sec-Fetch-Dest': 'image'})
            self.assertEqual(ico.status_code, 200)
            self.assertEqual(ico.mimetype, 'image/x-icon')
            self.assertEqual(ico.data[:4], b'\x00\x00\x01\x00')
            count = struct.unpack_from('<H', ico.data, 4)[0]
            widths = sorted(ico.data[6 + 16 * index] or 256 for index in range(count))
            self.assertEqual(widths, [16, 32, 48])
            apple = client.get('/apple-touch-icon.png', headers={'Sec-Fetch-Dest': 'image'})
            self.assertEqual(apple.status_code, 200)
            self.assertEqual(apple.mimetype, 'image/png')
            self.assertEqual(apple.data[12:16], b'IHDR')
            self.assertEqual(struct.unpack('>II', apple.data[16:24]), (180, 180))
            ico.close()
            apple.close()
        page = self.private.get('/')
        self.assertIn(link_tags('').encode(), page.data)
        self.assertLess(page.data.index(b'rel="icon"'), page.data.index(b'</head>'))
        policy = page.headers['Content-Security-Policy']
        self.assertIn("img-src 'self'", policy)
        self.assertNotIn('sandbox', policy)
        with patch.dict(os.environ, {'PUBLIC_PATH': '/a'}):
            mounted_page = self.private.get('/')
        self.assertIn(b'href="/favicon.svg"', mounted_page.data)
        self.assertNotIn(b'href="/a/favicon.svg"', mounted_page.data)

    def test_rendered_pages_link_icons_without_rewriting_uploads(self):
        value = self.upload(data=b'# Notes\n').json
        response = self.get(value)
        icons = link_tags('').encode()
        self.assertIn(icons, response.data)
        self.assertLess(response.data.index(b'rel="icon"'), response.data.index(b'</head>'))
        policy = response.headers['Content-Security-Policy']
        for name in ('favicon.svg', 'favicon.ico', 'apple-touch-icon.png'):
            self.assertIn(PUBLIC + '/' + name, policy)
        self.assertNotIn("'self'", policy)
        uploaded = b'<!doctype html><title>User page</title><p>Hello</p>'
        item = self.upload('index.html', uploaded).json
        self.assertEqual(self.get(item).data, uploaded)
        protected = self.upload('secret.txt', b'SECRET').json
        self.assertEqual(self.private.post('/api/artifacts/' + protected['id'] + '/access', json={'password': 'correct-password'}, headers=self.headers()).status_code, 200)
        locked = self.public.get('/s/' + protected['id'] + '/' + protected['slug'] + '/')
        self.assertEqual(locked.status_code, 401)
        self.assertIn(link_tags('').encode(), locked.data)
        self.assertIn(b'id="password"', locked.data)
        self.assertIn(PUBLIC + '/favicon.svg', locked.headers['Content-Security-Policy'])
        self.assertIn("form-action 'self'", locked.headers['Content-Security-Policy'])
        locked.close()

    def test_public_mount_prefixes_icon_urls(self):
        value = self.upload(data=b'# Mounted notes\n').json
        cached = (storage.ROOT / value['id'] / '.artifact-render' / 'README.md').read_bytes()
        self.assertNotIn(b'rel="icon"', cached)
        with patch('artifact_host.app.PUBLIC_PATH', '/a'):
            mounted = create_app(False)
        mounted.config['SERVER_NAME'] = '127.0.0.1'
        client = mounted.test_client()
        icon = client.get('/a/favicon.svg', headers={'Sec-Fetch-Dest': 'image'})
        self.assertEqual(icon.status_code, 200)
        self.assertEqual(icon.mimetype, 'image/svg+xml')
        self.assertNotIn('Location', icon.headers)
        icon.close()
        missing = client.get('/favicon.svg')
        self.assertEqual(missing.status_code, 404)
        missing.close()
        rendered = client.get('/a/s/' + value['id'] + '/' + value['slug'] + '/')
        self.assertIn(link_tags('/a').encode(), rendered.data)
        self.assertLess(rendered.data.index(b'rel="icon"'), rendered.data.index(b'</head>'))
        self.assertIn(PUBLIC + '/a/favicon.svg', rendered.headers['Content-Security-Policy'])
        self.assertNotIn("'self'", rendered.headers['Content-Security-Policy'])
        rendered.close()
        item = self.upload('notes.txt', b'secret').json
        self.assertEqual(self.private.post('/api/artifacts/' + item['id'] + '/access', json={'password': 'mount-password'}, headers=self.headers()).status_code, 200)
        locked = client.get('/a/s/' + item['id'] + '/' + item['slug'] + '/')
        self.assertEqual(locked.status_code, 401)
        self.assertIn(link_tags('/a').encode(), locked.data)
        self.assertIn(PUBLIC + '/a/apple-touch-icon.png', locked.headers['Content-Security-Policy'])
        self.assertIn("form-action 'self'", locked.headers['Content-Security-Policy'])
        locked.close()
        self.assertEqual(link_tags('//evil.example'), link_tags(''))
        self.assertEqual(link_tags('/a/../x'), link_tags(''))
