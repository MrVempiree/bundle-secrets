"""bundle-secrets: find hardcoded API secrets in shipped JavaScript bundles.

Given a URL, fetch the page, discover its linked JavaScript bundles,
extract secret-shaped strings, and verify which ones the app's own code
actually uses.
"""

__version__ = "0.1.0"
__author__ = "Lavish Gangwar"
