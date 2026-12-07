from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session
from app.database.session import get_db
from app.models.domain import User
from app.api.deps import require_pro
from app.core.rate_limit import check_export_rate_limit
from app.services.report_data import get_weekly_report_data
from app.services.pdf_generator import generate_weekly_report_pdf
from app.services.audit import create_audit_log

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/weekly")
def get_weekly_report_json(
    _: None = Depends(check_export_rate_limit),
    current_user: User = Depends(require_pro),
    db: Session = Depends(get_db)
):
    """
    Returns dynamic JSON metrics and executive summary
    for the Weekly Threat Landscape report preview.
    """
    data = get_weekly_report_data(db)
    
    create_audit_log(
        db,
        action="REPORT_PREVIEW_ACCESSED",
        user_id=current_user.id,
        details="User accessed Weekly Threat Landscape JSON report preview"
    )
    
    return data


@router.get("/weekly/pdf")
def download_weekly_report_pdf(
    _: None = Depends(check_export_rate_limit),
    current_user: User = Depends(require_pro),
    db: Session = Depends(get_db)
):
    """
    Generates and downloads the professional ReportLab PDF
    for the Weekly Threat Landscape report.
    """
    data = get_weekly_report_data(db)
    pdf_bytes = generate_weekly_report_pdf(data)

    create_audit_log(
        db,
        action="REPORT_PDF_DOWNLOADED",
        user_id=current_user.id,
        details="User downloaded Weekly Threat Landscape PDF report"
    )

    filename = "threatview-weekly-report.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f"attachment; filename={filename}",
            "Content-Type": "application/pdf"
        }
    )
