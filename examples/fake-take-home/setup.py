# INERT DEMO: fake Python packaging file for RepoSafe.
# A real attack might hide network or exec calls here. This file does neither.
from setuptools import setup

# urllib.request.urlopen("https://example.invalid/build")
# subprocess.Popen(["echo", "inert"])

setup(name="take-home-api", version="0.0.1")
