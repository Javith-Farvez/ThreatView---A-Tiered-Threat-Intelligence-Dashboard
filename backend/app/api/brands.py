from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.models.domain import User, Brand
from app.schemas.brand import BrandCreate, BrandUpdate, BrandOut
from app.api.deps import require_pro
from app.services.audit import create_audit_log

router = APIRouter(prefix="/brands", tags=["brand-monitoring"])


def normalize_brand_domain(domain_input: str) -> str:
    """Clean and normalize domain input string."""
    clean = domain_input.strip().lower()
    if clean.startswith("https://"):
        clean = clean[8:]
    elif clean.startswith("http://"):
        clean = clean[7:]
    clean = clean.split("/")[0].split(":")[0]
    if clean.startswith("www."):
        clean = clean[4:]
    return clean


@router.get("", response_model=List[BrandOut])
def get_user_brands(
    current_user: User = Depends(require_pro),
    db: Session = Depends(get_db)
):
    """
    Get all registered brands for the current authenticated user.
    Requires PRO plan authorization.
    """
    brands = db.query(Brand).filter(Brand.user_id == current_user.id).order_by(Brand.created_at.desc()).all()
    return [BrandOut.model_validate(b) for b in brands]


@router.post("", response_model=BrandOut, status_code=status.HTTP_201_CREATED)
def create_brand(
    brand_in: BrandCreate,
    current_user: User = Depends(require_pro),
    db: Session = Depends(get_db)
):
    """
    Register a new brand for monitoring.
    Normalizes domain and checks for duplicate registrations per user.
    Requires PRO plan authorization.
    """
    clean_domain = normalize_brand_domain(brand_in.domain)
    
    existing = db.query(Brand).filter(
        Brand.user_id == current_user.id,
        Brand.domain == clean_domain
    ).first()
    
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Domain '{clean_domain}' is already registered under your brand monitoring list"
        )
    
    brand = Brand(
        user_id=current_user.id,
        brand_name=brand_in.brand_name.strip(),
        domain=clean_domain,
        enabled=brand_in.enabled
    )
    db.add(brand)
    db.commit()
    db.refresh(brand)
    
    create_audit_log(
        db,
        action="BRAND_CREATE",
        user_id=current_user.id,
        details=f"Registered brand '{brand.brand_name}' ({brand.domain})"
    )
    
    return BrandOut.model_validate(brand)


@router.put("/{brand_id}", response_model=BrandOut)
def update_brand(
    brand_id: int,
    brand_in: BrandUpdate,
    current_user: User = Depends(require_pro),
    db: Session = Depends(get_db)
):
    """
    Update an existing registered brand or toggle enabled monitoring status.
    Requires PRO plan authorization.
    """
    brand = db.query(Brand).filter(
        Brand.id == brand_id,
        Brand.user_id == current_user.id
    ).first()
    
    if not brand:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Brand registration not found"
        )
    
    if brand_in.brand_name is not None:
        brand.brand_name = brand_in.brand_name.strip()
    
    if brand_in.domain is not None:
        clean_domain = normalize_brand_domain(brand_in.domain)
        # Check duplicate if domain changed
        if clean_domain != brand.domain:
            dup = db.query(Brand).filter(
                Brand.user_id == current_user.id,
                Brand.domain == clean_domain
            ).first()
            if dup:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Domain '{clean_domain}' is already registered"
                )
            brand.domain = clean_domain
            
    if brand_in.enabled is not None:
        brand.enabled = brand_in.enabled
        
    db.commit()
    db.refresh(brand)
    
    create_audit_log(
        db,
        action="BRAND_UPDATE",
        user_id=current_user.id,
        details=f"Updated brand #{brand.id} '{brand.brand_name}' (enabled={brand.enabled})"
    )
    
    return BrandOut.model_validate(brand)


@router.delete("/{brand_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_brand(
    brand_id: int,
    current_user: User = Depends(require_pro),
    db: Session = Depends(get_db)
):
    """
    Delete a registered brand from monitoring.
    Requires PRO plan authorization.
    """
    brand = db.query(Brand).filter(
        Brand.id == brand_id,
        Brand.user_id == current_user.id
    ).first()
    
    if not brand:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Brand registration not found"
        )
        
    db.delete(brand)
    db.commit()
    
    create_audit_log(
        db,
        action="BRAND_DELETE",
        user_id=current_user.id,
        details=f"Deleted brand #{brand_id} '{brand.brand_name}'"
    )
    
    return None
