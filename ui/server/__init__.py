"""SAGE web dashboard backend.

Serves the artifact store as a read API and supervises operator-started scans.
Bind to loopback only: this API can start scans, so it is an operator tool, not a
public service.
"""
