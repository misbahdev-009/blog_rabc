from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from .database import init_db
from .rbac import NotLoggedIn, Forbidden
from .routers import auth, blogs, categories, users, pages, dashboard
from .security import user_from_token
from .templating import templates

DESCRIPTION = """
A blogging website and JSON API with **role-based access control (RBAC)**.

| Role | Posts | Users |
|---|---|---|
| **admin** | create, read, update, delete | create, delete, change roles |
| **moderator** | read, update, delete | none |
| **writer** | create, read | none |

**Try protected endpoints:** register at `/api/auth/register`, click **Authorize**, log in with your
email as the username. New accounts are writers; the first account on an empty database is the admin.
"""


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(title="Quillnote Blog - RBAC", description=DESCRIPTION, version="2.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")


# ----- RBAC exception handlers: unauthorized users are always blocked -----
@app.exception_handler(NotLoggedIn)
async def not_logged_in(request: Request, exc: NotLoggedIn):
    return RedirectResponse(f"/login?next={exc.next_url}", status_code=303)


@app.exception_handler(Forbidden)
async def forbidden(request: Request, exc: Forbidden):
    return templates.TemplateResponse(
        request, "error.html",
        {"request": request, "current_user": exc.user, "code": 403, "title": "Access denied",
         "message": f"Your role ({exc.user['role']}) does not have permission to open this page or perform this action."},
        status_code=403,
    )


@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, exc: StarletteHTTPException):
    if request.url.path.startswith("/api"):
        return await http_exception_handler(request, exc)  # JSON for the API
    user = await user_from_token(request.cookies.get("access_token"))
    titles = {403: "Access denied", 404: "Page not found"}
    return templates.TemplateResponse(
        request, "error.html",
        {"request": request, "current_user": user, "code": exc.status_code,
         "title": titles.get(exc.status_code, "Something went wrong"), "message": exc.detail},
        status_code=exc.status_code,
    )


app.include_router(auth.router)
app.include_router(blogs.router)
app.include_router(categories.router)
app.include_router(users.router)
app.include_router(pages.router)
app.include_router(dashboard.router)
