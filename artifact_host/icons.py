"""Fixed site icons for HTML this service renders."""
import os
import re
from html import escape
from urllib.parse import quote

TYPES = {
    'favicon.svg': 'image/svg+xml',
    'favicon.ico': 'image/x-icon',
    'apple-touch-icon.png': 'image/png',
}


def mount_prefix(value=None):
    if value is None:
        value = os.environ.get('PUBLIC_PATH', '')
    if value and not re.fullmatch(r'(?:/[A-Za-z0-9_-]+)+', value):
        return ''
    return value


def link_tags(prefix=''):
    prefix = mount_prefix(prefix)
    parts = (
        ('icon', prefix + '/favicon.svg', ' type="image/svg+xml"'),
        ('icon', prefix + '/favicon.ico', ' sizes="16x16 32x32 48x48"'),
        ('apple-touch-icon', prefix + '/apple-touch-icon.png', ''),
    )
    return ''.join('<link rel="' + rel + '" href="' + escape(href, quote=True) + '"' + extra + '>' for rel, href, extra in parts)


def csp_sources(origin, prefix=''):
    prefix = mount_prefix(prefix)
    return ' '.join(origin + quote(prefix + '/' + name, safe='/') for name in TYPES)
