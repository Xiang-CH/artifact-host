"""Artifact-scoped browser resource policies and remembered-read context checks."""
from urllib.parse import quote

from artifact_host.icons import csp_sources, mount_prefix


DENY_CSP = "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"


def resource_paths(row, alias=None, prefix=''):
    # Both URL forms stay within the same owning artifact.
    paths = ['/s/' + row['id'] + '/']
    if alias:
        paths.append('/' + alias + '/')
    return [prefix + path for path in paths]


def content_policy(origin, paths, resource_base=False, icon_prefix=None):
    sources = ' '.join(origin + quote(path, safe='/') for path in paths)
    # Sandbox makes the document origin opaque, so 'self' would not match these files.
    icons = csp_sources(origin, mount_prefix() if icon_prefix is None else icon_prefix)
    return ("sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline' " + sources
            + "; style-src 'unsafe-inline' " + sources + '; img-src data: ' + sources + ' ' + icons
            + '; font-src ' + sources
            + "; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri " + (sources if resource_base else "'none'")
            + "; form-action 'none'; frame-ancestors 'none'")


def remembered_read_context(headers):
    # HttpOnly protects the cookie value, not authenticated classic-script loads.
    # Fetch Metadata is browser-controlled. A top-level navigation may use its
    # cookie. Resource endpoints require a separate scoped grant, even if a
    # remembered cookie is automatically attached by the browser.
    return headers.get('Sec-Fetch-Dest') == 'document' and headers.get('Sec-Fetch-Mode') == 'navigate'
