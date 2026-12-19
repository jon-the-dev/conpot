# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""asyncua InternalServer with the checks a public honeypot needs."""

import hmac

from asyncua import ua
from asyncua.crypto.permission_rules import User, UserRole
from asyncua.server.internal_server import InternalServer

# Longest raw value (bytes) or string (characters) copied into an event.
MAX_LOGGED_BYTES = 4096
MAX_LOGGED_CHARS = 256


def printable(text: str) -> str:
    """Cap attacker text and make it valid UTF-8 for the log sinks."""
    raw = text[:MAX_LOGGED_CHARS].encode("utf-8", "surrogateescape")
    return raw.decode("utf-8", "backslashreplace")


class TemplateUserManager:
    """Accept anonymous clients and the template's username/password pairs.

    asyncua's default manager accepts every login and makes "admin" an
    administrator, who may add and delete nodes in the shared address space.
    """

    def __init__(self, users):
        self._passwords = {user["name"]: user["password"] for user in users}

    def get_user(self, iserver, username=None, password=None, certificate=None):
        if username is None:
            return User(role=UserRole.User)
        expected = self._passwords.get(username)
        if expected is None or password is None:
            return None
        given = password.encode("utf-8", "surrogateescape")
        if not hmac.compare_digest(expected.encode("utf-8"), given):
            return None
        return User(role=UserRole.User, name=username)


class ConpotInternalServer(InternalServer):
    """InternalServer that keeps what a client tried to log in with."""

    def __init__(self, users):
        super().__init__(user_manager=TemplateUserManager(users))
        self.supported_tokens = (ua.AnonymousIdentityToken, ua.UserNameIdentityToken)

    def decrypt_user_token(self, isession, token):
        """Return (username, password) and leave them on the session to log."""
        # A null name must not reach the user manager as None: that means
        # anonymous there.
        username = token.UserName or ""
        login = {
            "username": printable(username),
            "password": None,
            "password_encryption": None,
            "accepted": False,
        }
        if token.EncryptionAlgorithm:
            login["password_encryption"] = printable(token.EncryptionAlgorithm)
        isession.login = login
        try:
            _, password = super().decrypt_user_token(isession, token)
        except Exception:
            login["password_raw"] = (token.Password or b"")[:MAX_LOGGED_BYTES].hex()
            raise
        if password is not None:
            login["password"] = printable(password)
        login["accepted"] = (
            self.user_manager.get_user(self, username, password) is not None
        )
        return username, password
