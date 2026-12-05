# Quillnote - Blog Website with RBAC

FastAPI + MongoDB Atlas + Jinja2 templates. Three roles enforced by an ACL layer (`app/rbac.py`).

## Roles
| Role | Posts | Users |
|---|---|---|
| admin | create, read, update, delete | create, delete, change roles (+ categories) |
| moderator | read, update, delete | - |
| writer | create, read | - |

New sign-ups are writers. The first account on an empty database becomes the admin.

## Run
```
python -m venv venv
venv\Scripts\activate        # macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
copy .env.example .env       # then fill MONGODB_URI and SECRET_KEY
uvicorn app.main:app --reload
```

## Pages
/ (public posts) | /login | /register | /dashboard | /dashboard/posts/new | /dashboard/posts/{id}/edit
/dashboard/users (admin) | /dashboard/categories (admin) | /docs (API documentation)
