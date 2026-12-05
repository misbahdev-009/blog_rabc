"""ACL / RBAC layer.

ONE place defines what each role may do (PERMISSIONS). Everything else
(API routes, dashboard pages, templates) asks this module, so access rules
never get scattered around the code.
"""
import secrets
from typing import Optional

from fastapi import Depends, HTTPException, Request

from .security import get_current_user, user_from_token

ROLES = ("admin", "moderator", "writer")

PERMISSIONS = {
    "admin": {
        "post:create", "post:read", "post:read_all", "post:update", "post:delete",
        "user:manage", "category:manage",
    },
    "moderator": {"post:read", "post:read_all", "post:update", "post:delete"},
    "writer": {"post:create", "post:read"},
}

PERMISSION_LABELS = {
    "post:create": "Create posts",
    "post:read": "Read posts",
    "post:read_all": "See every post and draft in the dashboard",
    "post:update": "Edit and publish or unpublish posts",
    "post:delete": "Delete posts",
    "user:manage": "Create and delete users, change roles",
    "category:manage": "Manage categories",
}


def can(user: Optional[dict], permission: str) -> bool:
    return bool(user) and permission in PERMISSIONS.get(user.get("role"), set())


def role_permissions(role: str):
    return [PERMISSION_LABELS[p] for p in PERMISSION_LABELS if p in PERMISSIONS.get(role, set())]


# ---------- Guards for the JSON API (Bearer token) ----------
def require_permission(permission: str):
    async def guard(user=Depends(get_current_user)):
        if not can(user, permission):
            raise HTTPException(
                status_code=403,
                detail=f"Role '{user.get('role')}' is not allowed to do this ({permission}).",
            )
        return user

    return guard


# ---------- Guards for website pages (cookie) ----------
class NotLoggedIn(Exception):
    def __init__(self, next_url: str = "/dashboard"):
        self.next_url = next_url


class Forbidden(Exception):
    def __init__(self, user, permission: str):
        self.user, self.permission = user, permission


def page_permission(permission: Optional[str] = None):
    """Page guard: must be logged in, and (optionally) hold `permission`."""

    async def guard(request: Request):
        user = await user_from_token(request.cookies.get("access_token"))
        if not user:
            raise NotLoggedIn(request.url.path)
        if permission and not can(user, permission):
            raise Forbidden(user, permission)
        return user

    return guard


# ---------- CSRF protection for every state-changing form ----------
async def verify_csrf(request: Request):
    form = await request.form()
    sent, cookie = form.get("csrf_token"), request.cookies.get("csrf_token")
    if not sent or not cookie or not secrets.compare_digest(str(sent), cookie):
        raise HTTPException(status_code=403, detail="Security check failed. Reload the page and try again.")
