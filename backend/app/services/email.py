import logging
from typing import Optional
from app.core.config import settings

logger = logging.getLogger("threatview.email")


def generate_threat_email_html(
    recipient_name: str,
    alert_title: str,
    alert_message: str,
    severity: str,
    indicator: Optional[str] = None
) -> str:
    """
    Generates a professional dark cybersecurity HTML email template.
    """
    indicator_html = ""
    if indicator:
        indicator_html = f"""
        <div style="background-color: #060913; border: 1px solid #1e293b; border-radius: 8px; padding: 12px; margin: 16px 0; font-family: monospace;">
            <span style="color: #64748b; font-size: 11px; text-transform: uppercase; display: block;">Defanged Indicator</span>
            <span style="color: #06b6d4; font-size: 16px; font-weight: bold;">{indicator}</span>
        </div>
        """

    sev_color = "#ef4444" if severity == "CRITICAL" else ("#f59e0b" if severity == "HIGH" else "#06b6d4")

    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <title>{alert_title}</title>
    </head>
    <body style="background-color: #060913; color: #f8fafc; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; margin: 0; padding: 24px;">
        <table width="100%" border="0" cellspacing="0" cellpadding="0" style="max-w: 600px; margin: 0 auto; background-color: #0d1527; border: 1px solid #1e293b; border-radius: 16px; overflow: hidden;">
            <tr>
                <td style="padding: 24px; background-color: #080d1a; border-bottom: 1px solid #1e293b;">
                    <span style="font-size: 20px; font-weight: 800; letter-spacing: 1px; color: #ffffff;">THREAT<span style="color: #06b6d4;">VIEW</span></span>
                    <span style="font-size: 10px; font-family: monospace; background-color: #1e293b; color: #06b6d4; padding: 2px 6px; border-radius: 4px; margin-left: 8px;">ALERT ENGINE</span>
                </td>
            </tr>
            <tr>
                <td style="padding: 24px;">
                    <div style="display: inline-block; background-color: rgba(239, 68, 68, 0.1); border: 1px solid {sev_color}; color: {sev_color}; font-family: monospace; font-size: 11px; font-weight: bold; padding: 4px 10px; border-radius: 6px; margin-bottom: 12px;">
                        {severity} SEVERITY
                    </div>
                    <h2 style="color: #ffffff; margin-top: 0; font-size: 18px;">{alert_title}</h2>
                    <p style="color: #94a3b8; font-size: 14px; line-height: 1.5;">Hello {recipient_name},</p>
                    <p style="color: #cbd5e1; font-size: 14px; line-height: 1.5;">{alert_message}</p>

                    {indicator_html}

                    <div style="margin-top: 24px; padding-top: 16px; border-top: 1px solid #1e293b; font-size: 12px; color: #64748b;">
                        ThreatView Automated Security Dispatch &bull; Confidential
                    </div>
                </td>
            </tr>
        </table>
    </body>
    </html>
    """


def send_alert_email(
    to_email: str,
    recipient_name: str,
    alert_title: str,
    alert_message: str,
    severity: str,
    indicator: Optional[str] = None
) -> bool:
    """
    Sends email notification via SendGrid API or falls back to development logging.
    Guaranteed never to crash application flow if email dispatch fails.
    """
    subject = f"[ThreatView] {alert_title}"
    html_content = generate_threat_email_html(recipient_name, alert_title, alert_message, severity, indicator)

    api_key = settings.SENDGRID_API_KEY
    from_email = settings.SENDGRID_FROM_EMAIL or "alerts@threatview.io"

    if api_key and api_key.strip():
        try:
            from sendgrid import SendGridAPIClient
            from sendgrid.helpers.mail import Mail

            message = Mail(
                from_email=from_email,
                to_emails=to_email,
                subject=subject,
                html_content=html_content
            )
            sg = SendGridAPIClient(api_key)
            response = sg.send(message)
            logger.info(f"SendGrid email dispatched to {to_email} (Status: {response.status_code})")
            return True
        except Exception as e:
            logger.warning(f"SendGrid email dispatch failed for {to_email}: {e}. Falling back to dev logger.")

    # Fallback to Development Logging
    logger.info(
        f"DEVELOPMENT EMAIL LOG [TO: {to_email}] "
        f"Subject: '{subject}' | Severity: {severity} | Message: '{alert_message[:100]}...'"
    )
    return True
