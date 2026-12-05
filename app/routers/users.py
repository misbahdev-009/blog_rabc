from fastapi import APIRouter, Depends

from ..database import users
from ..rbac import require_permission
from ..schemas import UserCreateByAdmin, UserOut, RoleUpdate
from ..services import create_user, change_role, delete_user
from ..utils import serialize

router = APIRouter(prefix="/api/users", tags=["User management (admin only)"])
admin_only = require_permission("user:manage")


@router.get("", response_model=list[UserOut])
async def list_users(_=Depends(admin_only)):
    return [serialize(u) async for u in users.find().sort("created_at", 1)]


@router.post("", response_model=UserOut, status_code=201)
async def add_user(payload: UserCreateByAdmin, _=Depends(admin_only)):
    return serialize(await create_user(payload.name, payload.email, payload.password, payload.role))


@router.put("/{user_id}/role", response_model=UserOut)
async def set_role(user_id: str, payload: RoleUpdate, actor=Depends(admin_only)):
    return await change_role(actor, user_id, payload.role)


@router.delete("/{user_id}")
async def remove_user(user_id: str, actor=Depends(admin_only)):
    await delete_user(actor, user_id)
    return {"message": "User deleted"}
