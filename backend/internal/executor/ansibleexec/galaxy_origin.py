# Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

"""Scope ansible-core's Galaxy credentials to the server that supplied them."""

import os
from urllib.error import HTTPError
from urllib.parse import urlsplit


def origin(url):
    try:
        parts = urlsplit(url)
        default_port = {"http": 80, "https": 443}.get(parts.scheme)
        if default_port is not None and parts.hostname:
            return (parts.scheme, parts.hostname, parts.port if parts.port is not None else default_port)
    except ValueError:
        pass
    return None


def install_guard():
    from ansible.galaxy.api import GalaxyAPI
    from ansible.galaxy.collection import concrete_artifact_manager
    from ansible.module_utils.urls import HTTPRedirectHandler

    init_api = GalaxyAPI.__init__
    add_auth_token = GalaxyAPI._add_auth_token
    download_file = concrete_artifact_manager._download_file
    redirect_request = HTTPRedirectHandler.redirect_request

    def init(self, *args, **kwargs):
        init_api(self, *args, **kwargs)
        if self.token is not None:
            self.token._stackweaver_origin = origin(self.api_server)

    def add_auth(self, headers, url, token_type=None, required=False):
        # Discovery and pagination can supply an absolute URL.
        if self.token is not None and not within_origin(self.token, url):
            return
        add_auth_token(self, headers, url, token_type, required)

    def download(url, b_path, expected_hash, validate_certs, token=None, timeout=60):
        # Galaxy passes its token to _download_file even for an absolute external URL.
        if token is not None and not within_origin(token, url):
            token = None
        return download_file(url, b_path, expected_hash, validate_certs, token, timeout)

    def redirect(self, req, fp, code, msg, headers, newurl):
        redirected = redirect_request(self, req, fp, code, msg, headers, newurl)
        if redirected is not None and origin(req.full_url) != origin(redirected.full_url):
            redirected.remove_header("Authorization")
            # A POST body can contain a refresh token or client secret.
            if redirected.data is not None:
                raise HTTPError(req.full_url, code, "Refusing to redirect a Galaxy request body to another origin", headers, fp)
        return redirected

    GalaxyAPI.__init__ = init
    GalaxyAPI._add_auth_token = add_auth
    concrete_artifact_manager._download_file = download
    HTTPRedirectHandler.redirect_request = redirect


def within_origin(token, url):
    destination = origin(url)
    return destination is not None and destination == getattr(token, "_stackweaver_origin", None)


try:
    # Ansible reads its config when install_guard imports it. If that import or patching
    # fails after restoring the timeout, exit before Python can continue to the CLI.
    timeout = os.environ.pop("STACKWEAVER_GALAXY_ORIGINAL_TIMEOUT", "")
    os.environ.pop("ANSIBLE_GALAXY_SERVER_TIMEOUT", None)
    if timeout:
        name, _, value = timeout.partition("=")
        os.environ[name] = value
    os.environ.pop("PYTHONPATH", None)
    install_guard()
except BaseException:
    # Python otherwise reports errors in sitecustomize and continues starting the CLI.
    os.write(2, b"Initializing Galaxy credential origin checks.\n")
    os._exit(1)
