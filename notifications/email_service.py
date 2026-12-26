import smtplib
import ssl
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from database import get_setting, log_audit

def send_email_notification(to_email, subject, html_content, text_content=""):
    """
    Sends an email notification via configured SMTP credentials in settings.
    """
    smtp_server = get_setting("smtp_server", "")
    smtp_port = int(get_setting("smtp_port", "587"))
    smtp_user = get_setting("smtp_username", "")
    smtp_pass = get_setting("smtp_password", "")
    use_tls = get_setting("smtp_use_tls", "true").lower() == "true"
    sender = get_setting("smtp_sender", "alerts@securenetx.local")

    if not smtp_server or not to_email:
        print(f"[Email Notification Skipped] SMTP Server ({smtp_server}) or recipient ({to_email}) not configured.")
        return False, "SMTP configuration or recipient missing"

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[SecureNetX] {subject}"
        msg["From"] = sender
        msg["To"] = to_email

        if text_content:
            msg.attach(MIMEText(text_content, "plain"))
        if html_content:
            msg.attach(MIMEText(html_content, "html"))

        if use_tls:
            context = ssl.create_default_context()
            server = smtplib.SMTP(smtp_server, smtp_port, timeout=10)
            server.starttls(context=context)
        else:
            server = smtplib.SMTP(smtp_server, smtp_port, timeout=10)

        if smtp_user and smtp_pass:
            server.login(smtp_user, smtp_pass)

        server.sendmail(sender, [to_email], msg.as_string())
        server.quit()

        log_audit("system", "Email Sent", f"Sent '{subject}' to {to_email}")
        return True, "Email sent successfully"
    except Exception as e:
        error_msg = f"Failed to send email: {str(e)}"
        print(f"[Email Error] {error_msg}")
        log_audit("system", "Email Failed", error_msg)
        return False, error_msg

def notify_scan_completion(scan_data, recipient_email=None):
    """
    Builds and sends a comprehensive scan summary email.
    """
    if not recipient_email:
        recipient_email = get_setting("smtp_sender", "")
        if not recipient_email:
            return False, "No recipient specified"

    target = scan_data.get("target", "Unknown")
    score = scan_data.get("health_score", 100)
    category = scan_data.get("score_category", "Unknown")
    total_vulns = scan_data.get("total_vulns", 0)
    crit = scan_data.get("critical_count", 0)
    high = scan_data.get("high_count", 0)
    med = scan_data.get("medium_count", 0)
    low = scan_data.get("low_count", 0)

    score_color = "#10B981" if score >= 75 else ("#F59E0B" if score >= 50 else "#EF4444")

    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="utf-8">
        <style>
            body {{ font-family: 'Segoe UI', Arial, sans-serif; background-color: #0f172a; color: #f8fafc; padding: 20px; }}
            .card {{ background-color: #1e293b; border-radius: 8px; padding: 25px; border: 1px solid #334155; max-width: 600px; margin: 0 auto; }}
            .header {{ border-bottom: 2px solid #38bdf8; padding-bottom: 12px; margin-bottom: 20px; }}
            .score-box {{ background: #0f172a; border-left: 5px solid {score_color}; padding: 15px; border-radius: 4px; margin-bottom: 20px; }}
            .stat-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 20px; }}
            .stat {{ background: #0f172a; padding: 10px; text-align: center; border-radius: 4px; }}
            .badge-crit {{ color: #ef4444; font-weight: bold; }}
            .badge-high {{ color: #f97316; font-weight: bold; }}
            .footer {{ font-size: 12px; color: #94a3b8; text-align: center; margin-top: 25px; }}
        </style>
    </head>
    <body>
        <div class="card">
            <div class="header">
                <h2 style="margin: 0; color: #38bdf8;">🔐 SecureNetX Security Alert</h2>
                <p style="margin: 5px 0 0 0; color: #94a3b8;">Automated Network Vulnerability Assessment Report</p>
            </div>
            <p>Target Network: <strong>{target}</strong></p>
            <div class="score-box">
                <h3 style="margin:0; color:{score_color};">Security Health Score: {score}/100 — {category}</h3>
                <p style="margin: 5px 0 0 0; font-size: 13px; color: #cbd5e1;">Scan finished with {total_vulns} total security findings detected.</p>
            </div>
            <table width="100%" cellpadding="8" style="background:#0f172a; border-radius:4px; margin-bottom: 20px;">
                <tr>
                    <td align="center"><span class="badge-crit">Critical: {crit}</span></td>
                    <td align="center"><span class="badge-high">High: {high}</span></td>
                    <td align="center" style="color:#eab308;">Medium: {med}</td>
                    <td align="center" style="color:#38bdf8;">Low: {low}</td>
                </tr>
            </table>
            <p>Please log in to the SecureNetX web console to review the technical details and apply defensive recommendations.</p>
            <div class="footer">
                SecureNetX Defensive Cybersecurity Platform • Automated Notification
            </div>
        </div>
    </body>
    </html>
    """
    subject = f"Scan Completed for {target} - Health Score: {score}/100 ({category})"
    return send_email_notification(recipient_email, subject, html)
