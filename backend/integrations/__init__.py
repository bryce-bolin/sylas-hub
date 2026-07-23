"""Connected-app package.

Imports stay deliberately lazy so database migrations and storage helpers do
not require optional provider/security dependencies merely to initialize the
application.  Import contracts from ``backend.integrations.base`` and registry
metadata from ``backend.integrations.registry`` explicitly.
"""
