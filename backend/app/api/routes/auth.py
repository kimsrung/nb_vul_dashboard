from typing import List
from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import verify_password, hash_password, create_access_token, login_limiter
from app.models.user import User
from app.models.asset import Asset
from app.schemas.auth import LoginRequest, Token, UserResponse, UserCreate, UserUpdate, ChangePasswordRequest
from app.api.deps import get_current_user, require_admin, require_analyst_or_admin
from app.services.audit_service import AuditService

router = APIRouter(prefix="/auth", tags=["Authentication & User Management"])


@router.post("/login", response_model=Token)
async def login(login_data: LoginRequest, request: Request, db: AsyncSession = Depends(get_db)):
    x_forwarded_for = request.headers.get("x-forwarded-for")
    if x_forwarded_for:
        client_ip = x_forwarded_for.split(",")[0].strip()
    else:
        client_ip = request.client.host if request.client else "unknown"
    rate_key = f"{client_ip}:{login_data.username}"

    if login_limiter.is_rate_limited(rate_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please try again after 60 seconds.",
        )

    res = await db.execute(select(User).where(User.username == login_data.username))
    user = res.scalar_one_or_none()

    if not user or not verify_password(login_data.password, user.hashed_password):
        login_limiter.record_attempt(rate_key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Inactive user account",
        )

    login_limiter.clear(rate_key)
    token = create_access_token(subject=user.username, role=user.role)
    return Token(
        access_token=token,
        token_type="bearer",
        role=user.role,
        username=user.username,
    )


@router.get("/me", response_model=UserResponse)
async def get_current_user_profile(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/change-password")
async def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Allow any authenticated user (admin, analyst, owner, viewer) to change their own password."""
    if not verify_password(payload.current_password, current_user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        )

    new_password = payload.new_password.strip()
    if len(new_password) < 6:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be at least 6 characters",
        )
    if new_password == payload.current_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from the current password",
        )

    current_user.hashed_password = hash_password(new_password)

    await AuditService.log_event(
        db=db,
        action="CHANGE_PASSWORD",
        target_type="User",
        target_id=str(current_user.id),
        target_name=f"{current_user.username} ({current_user.email})",
        actor=current_user,
        request=request,
        details={
            "user_id": current_user.id,
            "username": current_user.username,
            "note": "Self-service password change",
        },
    )

    await db.commit()
    return {"success": True, "message": "Password updated successfully"}


@router.get("/owners", response_model=List[UserResponse])
async def list_available_owners(
    db: AsyncSession = Depends(get_db),
    caller: User = Depends(require_analyst_or_admin),
):
    """List users that can be assigned as asset owners (strictly users with role 'owner')."""
    res = await db.execute(
        select(User)
        .where(User.is_active == True, User.role == "owner")
        .order_by(User.username)
    )
    users = res.scalars().all()
    return users


@router.get("/users", response_model=List[UserResponse])
async def list_users(
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    res = await db.execute(select(User).order_by(User.id))
    users = res.scalars().all()
    
    result = []
    for u in users:
        # Count assigned assets
        count_res = await db.execute(select(func.count(Asset.id)).where(Asset.owner_id == u.id))
        assigned_cnt = count_res.scalar() or 0
        u_dict = {
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "full_name": u.full_name,
            "role": u.role,
            "is_active": u.is_active,
            "assigned_assets_count": assigned_cnt,
        }
        result.append(UserResponse(**u_dict))
    return result


@router.post("/users", response_model=UserResponse)
async def create_user(
    user_in: UserCreate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    valid_roles = ["admin", "analyst", "owner", "viewer"]
    if user_in.role not in valid_roles:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid role. Must be one of: {', '.join(valid_roles)}",
        )

    existing = await db.execute(
        select(User).where((User.username == user_in.username) | (User.email == user_in.email))
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username or email already registered",
        )

    new_user = User(
        username=user_in.username,
        email=user_in.email,
        full_name=user_in.full_name,
        hashed_password=hash_password(user_in.password),
        role=user_in.role,
        is_active=True,
    )
    db.add(new_user)
    await db.flush()

    await AuditService.log_event(
        db=db,
        action="CREATE_USER",
        target_type="User",
        target_id=str(new_user.id),
        target_name=f"{new_user.username} ({new_user.email})",
        actor=admin,
        request=request,
        details={
            "created_user_id": new_user.id,
            "username": new_user.username,
            "email": new_user.email,
            "role": new_user.role,
            "full_name": new_user.full_name,
        },
    )

    await db.commit()
    await db.refresh(new_user)
    return new_user


@router.patch("/users/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: int,
    user_update: UserUpdate,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    target_user = await db.get(User, user_id)
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {user_id} not found",
        )

    valid_roles = ["admin", "analyst", "owner", "viewer"]
    changes = {}
    if user_update.role is not None:
        if user_update.role not in valid_roles:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid role. Must be one of: {', '.join(valid_roles)}",
            )
        if target_user.role != user_update.role:
            changes["role"] = {"old": target_user.role, "new": user_update.role}
            target_user.role = user_update.role

    if user_update.email is not None and target_user.email != user_update.email:
        changes["email"] = {"old": target_user.email, "new": user_update.email}
        target_user.email = user_update.email

    if user_update.full_name is not None and target_user.full_name != user_update.full_name:
        changes["full_name"] = {"old": target_user.full_name, "new": user_update.full_name}
        target_user.full_name = user_update.full_name

    if user_update.is_active is not None and target_user.is_active != user_update.is_active:
        # Prevent disabling own admin account
        if target_user.id == admin.id and not user_update.is_active:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot deactivate your own admin account",
            )
        changes["is_active"] = {"old": target_user.is_active, "new": user_update.is_active}
        target_user.is_active = user_update.is_active

    if user_update.password is not None and user_update.password.strip():
        target_user.hashed_password = hash_password(user_update.password.strip())
        changes["password"] = "Password reset/updated"

    if changes:
        await AuditService.log_event(
            db=db,
            action="UPDATE_USER",
            target_type="User",
            target_id=str(target_user.id),
            target_name=f"{target_user.username} ({target_user.email})",
            actor=admin,
            request=request,
            details={
                "updated_user_id": target_user.id,
                "username": target_user.username,
                "changes": changes,
            },
        )

    await db.commit()
    await db.refresh(target_user)
    return target_user


@router.delete("/users/{user_id}")
async def delete_user(
    user_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    if user_id == admin.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete your own admin account",
        )

    target_user = await db.get(User, user_id)
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {user_id} not found",
        )

    await AuditService.log_event(
        db=db,
        action="DELETE_USER",
        target_type="User",
        target_id=str(target_user.id),
        target_name=f"{target_user.username} ({target_user.email})",
        actor=admin,
        request=request,
        details={
            "deleted_user_id": target_user.id,
            "username": target_user.username,
            "email": target_user.email,
            "role": target_user.role,
        },
    )

    await db.delete(target_user)
    await db.commit()
    return {"success": True, "message": f"User {target_user.username} deleted"}
