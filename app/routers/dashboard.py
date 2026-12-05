"""Role-based dashboard. Every route is protected by an RBAC guard."""
from typing import Optional
from urllib.parse import urlencode, quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from ..database import users, blogs, categories
from ..rbac import page_permission, verify_csrf, can, role_permissions, ROLES
from ..services import (
    build_query, search_blogs, create_blog, update_blog, create_user,
    change_role, delete_user, _ci,
)
from ..templating import templates
from ..utils import now, serialize, split_tags, to_oid

router = APIRouter(prefix="/dashboard", include_in_schema=False)


def back(path: str, msg: str, kind: str = "success"):
    return RedirectResponse(f"{path}{'&' if '?' in path else '?'}msg={quote(msg)}&kind={kind}", status_code=303)


# ================= Dashboard home (all roles, different view) =================
@router.get("", response_class=HTMLResponse)
async def dashboard(
    request: Request,
    title: Optional[str] = None,
    category: Optional[str] = None,
    status: Optional[str] = None,
    page: int = 1,
    user=Depends(page_permission("post:read")),
):
    sees_all = can(user, "post:read_all")  # admin + moderator
    scope = {} if sees_all else {"author_id": str(user["_id"])}  # writer: own posts only

    q = build_query(title=title, category=category, published_only=False)
    if status == "published":
        q["published"] = True
    elif status == "draft":
        q["published"] = False
    q.update(scope)
    page = max(page, 1)
    items, total, pages = await search_blogs(q, page, 10)

    stats = [
        ("Total posts" if sees_all else "My posts", await blogs.count_documents(scope)),
        ("Published", await blogs.count_documents({**scope, "published": True})),
        ("Drafts", await blogs.count_documents({**scope, "published": False})),
    ]
    if can(user, "user:manage"):
        stats.append(("Users", await users.count_documents({})))
    if can(user, "category:manage"):
        stats.append(("Categories", await categories.count_documents({})))

    cats = [serialize(c) async for c in categories.find().sort("name", 1)]
    base_qs = urlencode({k: v for k, v in {"title": title, "category": category, "status": status}.items() if v})
    return templates.TemplateResponse(
        request, "dashboard/index.html",
        {
            "request": request, "user": user, "items": items, "total": total, "page": page,
            "pages": pages, "stats": stats, "categories": cats, "sees_all": sees_all,
            "title_q": title or "", "category_q": category or "", "status_q": status or "",
            "base_qs": base_qs, "active": "posts", "my_perms": role_permissions(user["role"]),
        },
    )


# ================= Posts =================
async def _form_ctx(request, user, post=None, error=None):
    cats = [serialize(c) async for c in categories.find().sort("name", 1)]
    return {"request": request, "user": user, "post": post, "categories": cats, "error": error, "active": "new"}


@router.get("/posts/new", response_class=HTMLResponse)
async def new_post_page(request: Request, user=Depends(page_permission("post:create"))):
    return templates.TemplateResponse(request, "dashboard/post_form.html", await _form_ctx(request, user))


@router.post("/posts/new")
async def new_post_submit(
    request: Request,
    title: str = Form(...), content: str = Form(...), excerpt: str = Form(""),
    category: str = Form(""), tags: str = Form(""), published: bool = Form(False),
    user=Depends(page_permission("post:create")), _csrf=Depends(verify_csrf),
):
    draft = {"title": title, "content": content, "excerpt": excerpt, "category": category,
             "tags": split_tags(tags), "published": published}
    if len(title.strip()) < 3 or len(content.strip()) < 10:
        ctx = await _form_ctx(request, user, draft, "Title needs 3+ characters and content needs 10+ characters.")
        return templates.TemplateResponse(request, "dashboard/post_form.html", ctx, status_code=400)
    await create_blog({**draft, "category": category or None}, user)
    return back("/dashboard", "Post created.")


@router.get("/posts/{post_id}/edit", response_class=HTMLResponse)
async def edit_post_page(request: Request, post_id: str, user=Depends(page_permission("post:update"))):
    post = await blogs.find_one({"_id": to_oid(post_id)})
    if not post:
        raise HTTPException(404, "Post not found")
    return templates.TemplateResponse(request, "dashboard/post_form.html", await _form_ctx(request, user, serialize(post)))


@router.post("/posts/{post_id}/edit")
async def edit_post_submit(
    request: Request, post_id: str,
    title: str = Form(...), content: str = Form(...), excerpt: str = Form(""),
    category: str = Form(""), tags: str = Form(""), published: bool = Form(False),
    user=Depends(page_permission("post:update")), _csrf=Depends(verify_csrf),
):
    post = await blogs.find_one({"_id": to_oid(post_id)})
    if not post:
        raise HTTPException(404, "Post not found")
    if len(title.strip()) < 3 or len(content.strip()) < 10:
        draft = {**serialize(post), "title": title, "content": content}
        ctx = await _form_ctx(request, user, draft, "Title needs 3+ characters and content needs 10+ characters.")
        return templates.TemplateResponse(request, "dashboard/post_form.html", ctx, status_code=400)
    await update_blog(
        post,
        {"title": title, "content": content, "excerpt": excerpt or post.get("excerpt", ""),
         "category": category or None, "tags": split_tags(tags), "published": published},
    )
    return back("/dashboard", "Post updated.")


@router.post("/posts/{post_id}/toggle")
async def toggle_post(post_id: str, user=Depends(page_permission("post:update")), _csrf=Depends(verify_csrf)):
    post = await blogs.find_one({"_id": to_oid(post_id)})
    if post:
        await blogs.update_one(
            {"_id": post["_id"]}, {"$set": {"published": not post.get("published"), "updated_at": now()}}
        )
    return back("/dashboard", "Post status changed.")


@router.post("/posts/{post_id}/delete")
async def delete_post(post_id: str, user=Depends(page_permission("post:delete")), _csrf=Depends(verify_csrf)):
    await blogs.delete_one({"_id": to_oid(post_id)})
    return back("/dashboard", "Post deleted.")


# ================= Categories (admin) =================
@router.get("/categories", response_class=HTMLResponse)
async def categories_page(request: Request, user=Depends(page_permission("category:manage"))):
    cats = []
    async for c in categories.find().sort("name", 1):
        c = serialize(c)
        c["count"] = await blogs.count_documents({"category": c["name"]})
        cats.append(c)
    return templates.TemplateResponse(
        request, "dashboard/categories.html",
        {"request": request, "user": user, "categories": cats, "active": "categories"},
    )


@router.post("/categories")
async def add_category(
    name: str = Form(...), description: str = Form(""),
    user=Depends(page_permission("category:manage")), _csrf=Depends(verify_csrf),
):
    name = name.strip()
    if len(name) < 2:
        return back("/dashboard/categories", "Category name needs at least 2 characters.", "error")
    if await categories.find_one({"name": _ci(name)}):
        return back("/dashboard/categories", "That category already exists.", "error")
    await categories.insert_one({"name": name, "description": description.strip(), "created_at": now()})
    return back("/dashboard/categories", "Category added.")


@router.post("/categories/{cat_id}/edit")
async def edit_category(
    cat_id: str, name: str = Form(...), description: str = Form(""),
    user=Depends(page_permission("category:manage")), _csrf=Depends(verify_csrf),
):
    oid = to_oid(cat_id)
    cat = await categories.find_one({"_id": oid})
    name = name.strip()
    if not cat or len(name) < 2:
        return back("/dashboard/categories", "Could not update category.", "error")
    if await categories.find_one({"name": _ci(name), "_id": {"$ne": oid}}):
        return back("/dashboard/categories", "Another category already uses that name.", "error")
    await categories.update_one({"_id": oid}, {"$set": {"name": name, "description": description.strip()}})
    if name != cat["name"]:
        await blogs.update_many({"category": cat["name"]}, {"$set": {"category": name}})
    return back("/dashboard/categories", "Category updated.")


@router.post("/categories/{cat_id}/delete")
async def delete_category(cat_id: str, user=Depends(page_permission("category:manage")), _csrf=Depends(verify_csrf)):
    oid = to_oid(cat_id)
    cat = await categories.find_one({"_id": oid})
    if cat:
        await categories.delete_one({"_id": oid})
        await blogs.update_many({"category": cat["name"]}, {"$set": {"category": None}})
    return back("/dashboard/categories", "Category deleted.")


# ================= User management (admin only) =================
@router.get("/users", response_class=HTMLResponse)
async def users_page(request: Request, user=Depends(page_permission("user:manage"))):
    rows = [serialize(u) async for u in users.find().sort("created_at", 1)]
    return templates.TemplateResponse(
        request, "dashboard/users.html",
        {"request": request, "user": user, "rows": rows, "roles": ROLES, "active": "users"},
    )


@router.post("/users")
async def add_user(
    name: str = Form(...), email: str = Form(...), password: str = Form(...), role: str = Form("writer"),
    user=Depends(page_permission("user:manage")), _csrf=Depends(verify_csrf),
):
    if len(password) < 6 or len(name.strip()) < 2 or "@" not in email:
        return back("/dashboard/users", "Enter a name, valid email and a password of 6+ characters.", "error")
    try:
        await create_user(name, email, password, role)
    except HTTPException as e:
        return back("/dashboard/users", e.detail, "error")
    return back("/dashboard/users", "User created.")


@router.post("/users/{user_id}/role")
async def set_user_role(
    user_id: str, role: str = Form(...),
    user=Depends(page_permission("user:manage")), _csrf=Depends(verify_csrf),
):
    try:
        await change_role(user, user_id, role)
    except HTTPException as e:
        return back("/dashboard/users", e.detail, "error")
    return back("/dashboard/users", "Role updated.")


@router.post("/users/{user_id}/delete")
async def remove_user(user_id: str, user=Depends(page_permission("user:manage")), _csrf=Depends(verify_csrf)):
    try:
        await delete_user(user, user_id)
    except HTTPException as e:
        return back("/dashboard/users", e.detail, "error")
    return back("/dashboard/users", "User deleted.")
