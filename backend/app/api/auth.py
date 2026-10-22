from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.models.domain import User
from app.schemas.auth import UserRegister, UserLogin, UserOut, Token
from app.core.security import hash_password, verify_password, create_access_token
from app.services.audit import create_audit_log
from app.api.deps import get_current_user

router = APIRouter(prefix="/auth", tags=["authentication"])


@router.post("/register", response_model=Token, status_code=status.HTTP_201_CREATED)
def register_user(
    user_in: UserRegister,
    request: Request,
    db: Session = Depends(get_db)
):
    """
    Registers a new ThreatView user.
    Checks for duplicate email, hashes password securely, logs audit event,
    and returns JWT access token along with user profile.
    """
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
    
    # 3. Create user entity
    user = User(
        name=user_in.name.strip(),
        email=user_in.email.lower().strip(),
        password_hash=hashed_pwd,
        role=user_in.role.value if hasattr(user_in.role, 'value') else str(user_in.role),
        plan=user_in.plan.value if hasattr(user_in.plan, 'value') else str(user_in.plan),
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


from app.core.rate_limit import check_auth_rate_limit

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
            ip_address=request.client.host if request.client else None
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"}
        )

    if not user.is_active:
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
        ip_address=request.client.host if request.client else None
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
