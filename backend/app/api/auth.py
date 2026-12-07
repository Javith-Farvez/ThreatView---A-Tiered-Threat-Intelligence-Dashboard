from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.models.domain import User, UserRole, UserPlan, RevokedToken
from app.schemas.auth import UserRegister, UserLogin, UserOut, Token
from app.core.security import hash_password, verify_password, create_access_token, decode_access_token
from app.services.audit import create_audit_log
from app.api.deps import get_current_user, security_scheme
from app.core.rate_limit import check_auth_rate_limit, check_register_rate_limit

router = APIRouter(prefix="/auth", tags=["authentication"])


@router.post("/register", response_model=Token, status_code=status.HTTP_201_CREATED)
def register_user(
    user_in: UserRegister,
    request: Request,
    _: None = Depends(check_register_rate_limit),
    db: Session = Depends(get_db)
):
    """
    Registers a new ThreatView user.
    Public registration strictly assigns USER role and FREE plan; client-supplied
    privileged role/plan escalation attempts (ADMIN/PRO) are rejected.
    """
    # Reject explicit privilege escalation attempts via public registration
    supplied_role = (user_in.role or "").strip().upper()
    supplied_plan = (user_in.plan or "").strip().upper()
    if (supplied_role and supplied_role != UserRole.USER.value) or (
        supplied_plan and supplied_plan != UserPlan.FREE.value
    ):
        create_audit_log(
            db,
            action="PRIVILEGE_ESCALATION_BLOCKED",
            details=f"Rejected public registration privilege escalation attempt for '{user_in.email}'",
            ip_address=request.client.host if request.client else None,
            status="FAILURE",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public registration only permits USER role and FREE plan.",
        )

    # 1. Check duplicate email
    existing_user = db.query(User).filter(User.email == user_in.email.lower()).first()
    if existing_user:
        create_audit_log(
            db,
            action="USER_REGISTER_DUPLICATE_FAILED",
            details=f"Registration attempt failed: Email '{user_in.email}' already registered",
            ip_address=request.client.host if request.client else None
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An account with this email address already exists"
        )
    
    # 2. Hash password securely
    hashed_pwd = hash_password(user_in.password)
    
    # 3. Create user entity — strictly hardcoded to USER / FREE
    user = User(
        name=user_in.name.strip(),
        email=user_in.email.lower().strip(),
        password_hash=hashed_pwd,
        role=UserRole.USER.value,
        plan=UserPlan.FREE.value,
        industry=user_in.industry.value if hasattr(user_in.industry, 'value') else str(user_in.industry),
        is_active=True
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    # 4. Record audit log
    create_audit_log(
        db,
        action="USER_REGISTER",
        user_id=user.id,
        details=f"User registered with industry '{user.industry}' and plan '{user.plan}'",
        ip_address=request.client.host if request.client else None
    )

    # 5. Issue JWT access token
    token = create_access_token(subject=user.id)
    return Token(
        access_token=token,
        token_type="bearer",
        user=UserOut.model_validate(user)
    )


@router.post("/login", response_model=Token)
def login_user(
    credentials: UserLogin,
    request: Request,
    db: Session = Depends(get_db)
):
    """
    Authenticates user credentials and issues a JWT access token.
    Logs success or failure to audit logs.
    """
    # Rate limit check on login attempts
    check_auth_rate_limit(request)

    user = db.query(User).filter(User.email == credentials.email.lower().strip()).first()
    
    # Verify user existence and password
    if not user or not verify_password(credentials.password, user.password_hash):
        create_audit_log(
            db,
            action="USER_LOGIN_FAILED",
            user_id=user.id if user else None,
            details=f"Failed login attempt for email '{credentials.email}'",
            ip_address=request.client.host if request.client else None,
            status="FAILURE",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"}
        )

    if not user.is_active:
        create_audit_log(
            db,
            action="USER_LOGIN_FAILED",
            user_id=user.id,
            details="Login rejected: account is inactive",
            ip_address=request.client.host if request.client else None,
            status="FAILURE",
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User account is inactive"
        )

    # Record login audit
    create_audit_log(
        db,
        action="USER_LOGIN_SUCCESS",
        user_id=user.id,
        details=f"User successfully authenticated via email '{user.email}'",
        ip_address=request.client.host if request.client else None,
        status="SUCCESS",
    )

    token = create_access_token(subject=user.id)
    return Token(
        access_token=token,
        token_type="bearer",
        user=UserOut.model_validate(user)
    )


@router.get("/me", response_model=UserOut)
def get_user_profile(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Protected endpoint returning the currently logged-in user's profile.
    """
    create_audit_log(
        db,
        action="PROFILE_ACCESS",
        user_id=current_user.id,
        details="User retrieved current profile information",
        ip_address=request.client.host if request.client else None
    )
    return UserOut.model_validate(current_user)


@router.post("/logout")
def logout_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(security_scheme),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Revokes the active JWT (by jti) server-side and records user logout in the audit trail.
    """
    now_utc = datetime.now(timezone.utc)
    if credentials and credentials.credentials:
        payload = decode_access_token(credentials.credentials)
        if payload and payload.get("jti"):
            jti = str(payload["jti"])
            exp_raw = payload.get("exp")
            expires_at = (
                datetime.fromtimestamp(exp_raw, tz=timezone.utc)
                if isinstance(exp_raw, (int, float))
                else now_utc
            )
            # Prune expired entries to keep revocation store compact
            db.query(RevokedToken).filter(
                RevokedToken.expires_at.isnot(None),
                RevokedToken.expires_at < now_utc,
            ).delete(synchronize_session=False)

            if not db.query(RevokedToken.id).filter(RevokedToken.jti == jti).first():
                db.add(
                    RevokedToken(
                        jti=jti,
                        user_id=current_user.id,
                        expires_at=expires_at,
                        revoked_at=now_utc,
                    )
                )
                db.commit()

    create_audit_log(
        db,
        action="USER_LOGOUT",
        user_id=current_user.id,
        details=f"User {current_user.email} logged out and JWT revoked",
        ip_address=request.client.host if request.client else None,
        status="SUCCESS",
    )
    return {"message": "Successfully logged out."}
