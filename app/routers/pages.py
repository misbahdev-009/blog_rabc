"""Public website pages and login / register / logout."""
from typing import Optional
from urllib.parse import urlencode

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from ..database import blogs, categories, users
from ..rbac import can
from ..security import user_from_token, verify_password, set_auth_cookies, clear_auth_cookies
from ..services import build_query, search_blogs, create_user
from ..templating import templates
from ..utils import serialize

router = APIRouter(include_in_schema=False)


async def _ctx(request: Request, **extra):
    user = await user_from_token(request.cookies.get("access_token"))
    return {"request": request, "current_user": user, **extra}


def safe_next(value: Optional[str]) -> str:
    """Only allow redirects to paths on this site (prevents open redirects)."""
    if value and value.startswith("/") and not value.startswith("//") and "\\" not in value:
        return value
    return "/dashboard"


def login_redirect(user, next_url: str = "/dashboard"):
    resp = RedirectResponse(safe_next(next_url), status_code=303)
    set_auth_cookies(resp, str(user["_id"]))
    return resp


# ---------- Public post list ----------
@router.get("/", response_class=HTMLResponse)
async def home(
    request: Request,
    title: Optional[str] = None,
    tag: Optional[str] = None,
    category: Optional[str] = None,
    page: int = 1,
):
    page = max(page, 1)
    items, total, pages = await search_blogs(build_query(title, tag, category), page, 9)
    cats = [serialize(c) async for c in categories.find().sort("name", 1)]
    tag_rows = blogs.aggregate(
        [
            {"$match": {"published": True}},
            {"$unwind": "$tags"},
            {"$group": {"_id": "$tags", "n": {"$sum": 1}}},
            {"$sort": {"n": -1}},
            {"$limit": 12},
        ]
    )
    top_tags = [r["_id"] async for r in tag_rows]
    base_qs = urlencode({k: v for k, v in {"title": title, "tag": tag, "category": category}.items() if v})
    return templates.TemplateResponse(
        request,
        "index.html",
        await _ctx(
            request, items=items, total=total, page=page, pages=pages,
            categories=cats, top_tags=top_tags, title_q=title or "",
            tag_q=tag or "", category_q=category or "", base_qs=base_qs,
        ),
    )


@router.get("/blog/{slug}", response_class=HTMLResponse)
async def post(request: Request, slug: str):
    doc = await blogs.find_one({"slug": slug})
    user = await user_from_token(request.cookies.get("access_token"))
    # Drafts are visible only to staff who can edit posts, and to the author.
    if not doc:
        raise HTTPException(404, "Post not found")
    if not doc.get("published"):
        is_author = bool(user) and str(user["_id"]) == doc.get("author_id")
        if not (can(user, "post:update") or is_author):
            raise HTTPException(404, "Post not found")
    await blogs.update_one({"_id": doc["_id"]}, {"$inc": {"views": 1}})
    doc["views"] = doc.get("views", 0) + 1
    related = []
    if doc.get("category"):
        cursor = blogs.find(
            {"published": True, "category": doc["category"], "_id": {"$ne": doc["_id"]}}
        ).sort("created_at", -1).limit(3)
        related = [serialize(d) async for d in cursor]
    return templates.TemplateResponse(
        request, "post.html", {"request": request, "current_user": user, "post": serialize(doc), "related": related}
    )


# ---------- Register ----------
@router.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    return templates.TemplateResponse(request, "register.html", await _ctx(request, error=None))


@router.post("/register", response_class=HTMLResponse)
async def register_submit(
    request: Request, name: str = Form(...), email: str = Form(...), password: str = Form(...)
):
    if len(password) < 6 or len(name.strip()) < 2 or "@" not in email:
        error = "Enter your name, a valid email and a password of at least 6 characters."
    else:
        try:
            user = await create_user(name, email, password)  # role: writer (or admin for the first account)
            return login_redirect(user)
        except HTTPException as e:
            error = e.detail
    return templates.TemplateResponse(request, "register.html", await _ctx(request, error=error), status_code=400)


# ---------- Login / logout ----------
@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, next: Optional[str] = None):
    user = await user_from_token(request.cookies.get("access_token"))
    if user:
        return RedirectResponse(safe_next(next), status_code=302)
    return templates.TemplateResponse(
        request, "login.html", await _ctx(request, error=None, next=safe_next(next) if next else "")
    )


@router.post("/login", response_class=HTMLResponse)
async def login_submit(
    request: Request, email: str = Form(...), password: str = Form(...), next: str = Form("")
):
    user = await users.find_one({"email": email.lower().strip()})
    if not user or not verify_password(password, user["password"]):
        return templates.TemplateResponse(
            request, "login.html",
            await _ctx(request, error="Incorrect email or password.", next=next), status_code=401,
        )
    return login_redirect(user, next)


@router.get("/logout")
async def logout():
    resp = RedirectResponse("/login?msg=You have been logged out.", status_code=303)
    clear_auth_cookies(resp)
    return resp


# Old admin URLs from the previous assignment
@router.get("/admin")
async def old_admin():
    return RedirectResponse("/dashboard", status_code=301)


@router.get("/admin/login")
async def old_admin_login():
    return RedirectResponse("/login", status_code=301)
