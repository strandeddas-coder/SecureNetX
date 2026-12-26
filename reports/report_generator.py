import os
import csv
import io
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether
from reportlab.pdfgen import canvas

class NumberedCanvas(canvas.Canvas):
    """
    Two-pass canvas for adding 'Page X of Y' and confidential headers.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, page_count):
        self.saveState()
        self.setFont("Helvetica-Bold", 8)
        self.setFillColor(colors.HexColor("#64748B"))
        # Top banner
        self.drawString(54, 750, "SECURENETX — CONFIDENTIAL CYBERSECURITY ASSESSMENT REPORT")
        self.setStrokeColor(colors.HexColor("#CBD5E1"))
        self.setLineWidth(0.5)
        self.line(54, 744, 558, 744)

        # Footer
        self.setFont("Helvetica", 8)
        self.drawString(54, 35, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Defensive Security Operations")
        page_str = f"Page {self._pageNumber} of {page_count}"
        self.drawRightString(558, 35, page_str)
        self.line(54, 45, 558, 45)
        self.restoreState()

def generate_pdf_report(scan_data, hosts, services, vulnerabilities, output_path):
    """
    Generates an executive and technical cybersecurity assessment report in PDF format.
    """
    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=54,
        bottomMargin=54
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=20,
        leading=24,
        textColor=colors.HexColor('#0F172A'),
        spaceAfter=6
    )
    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        textColor=colors.HexColor('#64748B'),
        spaceAfter=15
    )
    h2_style = ParagraphStyle(
        'SectionHeader',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=13,
        leading=16,
        textColor=colors.HexColor('#0284C7'),
        spaceBefore=14,
        spaceAfter=8
    )
    body_style = ParagraphStyle(
        'DocBody',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=12,
        textColor=colors.HexColor('#334155')
    )
    code_style = ParagraphStyle(
        'CodeStyle',
        parent=styles['Normal'],
        fontName='Courier',
        fontSize=8,
        leading=10,
        textColor=colors.HexColor('#0F172A')
    )

    story = []

    # Title & Metadata
    story.append(Paragraph("SecureNetX Vulnerability Assessment Report", title_style))
    story.append(Paragraph(f"Target: <b>{scan_data.get('target', 'N/A')}</b> &nbsp;|&nbsp; Scan Profile: <b>{scan_data.get('profile', 'standard').upper()}</b> &nbsp;|&nbsp; Scan ID: #{scan_data.get('id', 'N/A')}", subtitle_style))
    story.append(Spacer(1, 8))

    # Executive Summary & Health Score Box
    score = scan_data.get('health_score', 100)
    category = scan_data.get('score_category', 'Excellent')
    score_hex = "#10B981" if score >= 75 else ("#F59E0B" if score >= 50 else "#EF4444")

    summary_data = [
        [
            Paragraph(f"<b>Security Health Score</b><br/><font size='22' color='{score_hex}'><b>{score}/100</b></font><br/><font color='{score_hex}'><b>{category}</b></font>", body_style),
            Paragraph(
                f"<b>Scan Summary Overview</b><br/>"
                f"• Active Hosts Discovered: <b>{len(hosts)}</b><br/>"
                f"• Exposed Open Ports: <b>{len(services)}</b><br/>"
                f"• Total Vulnerabilities: <b>{len(vulnerabilities)}</b><br/>"
                f"• Duration: <b>{scan_data.get('duration_seconds', 0):.2f}s</b><br/>"
                f"• Completed At: <b>{scan_data.get('end_time', 'N/A')}</b>",
                body_style
            ),
            Paragraph(
                f"<b>Severity Distribution</b><br/>"
                f"• <font color='#EF4444'>Critical:</font> <b>{scan_data.get('critical_count', 0)}</b><br/>"
                f"• <font color='#F97316'>High:</font> <b>{scan_data.get('high_count', 0)}</b><br/>"
                f"• <font color='#F59E0B'>Medium:</font> <b>{scan_data.get('medium_count', 0)}</b><br/>"
                f"• <font color='#3B82F6'>Low:</font> <b>{scan_data.get('low_count', 0)}</b><br/>"
                f"• <font color='#6B7280'>Info:</font> <b>{scan_data.get('info_count', 0)}</b>",
                body_style
            )
        ]
    ]
    summary_table = Table(summary_data, colWidths=[150, 200, 154])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F8FAFC')),
        ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#E2E8F0')),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('PADDING', (0, 0), (-1, -1), 8),
        ('LINEBEFORE', (1, 0), (1, 0), 1, colors.HexColor('#E2E8F0')),
        ('LINEBEFORE', (2, 0), (2, 0), 1, colors.HexColor('#E2E8F0')),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 14))

    # Active Hosts Table
    story.append(Paragraph("1. Discovered Network Hosts", h2_style))
    if hosts:
        host_rows = [["IP Address", "Hostname", "Estimated OS", "Latency (ms)", "Status"]]
        for h in hosts:
            host_rows.append([
                h.get("ip_address", ""),
                h.get("hostname", "")[:25],
                h.get("os_guess", "Generic OS"),
                f"{h.get('latency_ms', 0):.1f} ms",
                h.get("status", "up").upper()
            ])
        host_table = Table(host_rows, colWidths=[100, 150, 140, 64, 50])
        host_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0F172A')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
        ]))
        story.append(host_table)
    else:
        story.append(Paragraph("No active hosts discovered during this assessment.", body_style))
    story.append(Spacer(1, 14))

    # Open Ports & Services
    story.append(Paragraph("2. Open Ports & Running Services", h2_style))
    if services:
        service_rows = [["Host IP", "Port", "Proto", "Identified Service", "Banner"]]
        for s in services[:25]: # Cap table at 25 in PDF for readability
            service_rows.append([
                s.get("ip_address", ""),
                str(s.get("port", "")),
                s.get("protocol", "tcp").upper(),
                s.get("service_name", "")[:30],
                s.get("banner", "N/A")[:30]
            ])
        service_table = Table(service_rows, colWidths=[90, 44, 40, 180, 150])
        service_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0F172A')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F8FAFC')]),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
        ]))
        story.append(service_table)
    else:
        story.append(Paragraph("No exposed ports or services detected.", body_style))
    story.append(Spacer(1, 14))

    # Vulnerability Findings & Defensive Recommendations
    story.append(Paragraph("3. Vulnerability Findings & Actionable Remediation", h2_style))
    if vulnerabilities:
        for idx, v in enumerate(vulnerabilities, 1):
            sev = v.get("severity", "Info")
            sev_color = {
                "Critical": "#EF4444",
                "High": "#F97316",
                "Medium": "#F59E0B",
                "Low": "#3B82F6",
                "Info": "#6B7280"
            }.get(sev, "#6B7280")

            item_data = [
                [
                    Paragraph(f"<b>#{idx} {v.get('title', 'Finding')}</b>", ParagraphStyle('VT', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=10, textColor=colors.HexColor('#0F172A'))),
                    Paragraph(f"<b><font color='{sev_color}'>{sev.upper()}</font></b> (CVSS: {v.get('cvss_score', 'N/A')})", ParagraphStyle('VS', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=9, alignment=2))
                ],
                [
                    Paragraph(
                        f"<b>Affected Target:</b> {v.get('ip_address', '')}:{v.get('port', '')} ({v.get('service_name', '')})<br/>"
                        f"<b>CVE Reference:</b> {v.get('cve_id', 'N/A')}<br/>"
                        f"<b>Description:</b> {v.get('description', '')}<br/>"
                        f"<b>Defensive Recommendation:</b> {v.get('recommendation', '')}<br/>"
                        f"<b>Remediation Command / Config:</b><br/><font face='Courier' size='7'>{v.get('remediation_steps', 'Apply standard hardening.').replace(chr(10), '<br/>')}</font>",
                        body_style
                    ),
                    ""
                ]
            ]
            item_table = Table(item_data, colWidths=[380, 124])
            item_table.setStyle(TableStyle([
                ('SPAN', (0, 1), (1, 1)),
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F8FAFC')),
                ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#CBD5E1')),
                ('PADDING', (0, 0), (-1, -1), 6),
                ('LINEBELOW', (0, 0), (1, 0), 0.5, colors.HexColor('#E2E8F0')),
            ]))
            story.append(item_table)
            story.append(Spacer(1, 8))
    else:
        story.append(Paragraph("Excellent posture. No security vulnerabilities were identified in this scan.", body_style))

    doc.build(story, canvasmaker=NumberedCanvas)
    return output_path

def generate_csv_report(scan_data, vulnerabilities, output_path):
    """
    Generates a CSV export of all vulnerability findings and affected hosts.
    """
    with open(output_path, mode='w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow([
            "Scan ID", "Target", "IP Address", "Port", "Service", "Vulnerability Title",
            "Severity", "CVSS Score", "CVE Reference", "Description", "Recommendation", 
            "Remediation Steps", "Status"
        ])
        for v in vulnerabilities:
            writer.writerow([
                scan_data.get("id", ""),
                scan_data.get("target", ""),
                v.get("ip_address", ""),
                v.get("port", ""),
                v.get("service_name", ""),
                v.get("title", ""),
                v.get("severity", ""),
                v.get("cvss_score", ""),
                v.get("cve_id", ""),
                v.get("description", ""),
                v.get("recommendation", ""),
                v.get("remediation_steps", ""),
                v.get("status", "Open")
            ])
    return output_path

def generate_html_report(scan_data, hosts, services, vulnerabilities, output_path):
    """
    Generates a standalone, beautiful HTML printable report.
    """
    score = scan_data.get('health_score', 100)
    category = scan_data.get('score_category', 'Excellent')
    score_hex = "#10B981" if score >= 75 else ("#F59E0B" if score >= 50 else "#EF4444")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>SecureNetX Assessment Report - {scan_data.get('target', '')}</title>
    <style>
        body {{ font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 30px; }}
        .report-container {{ max-width: 960px; margin: 0 auto; background: #1e293b; border-radius: 12px; padding: 40px; border: 1px solid #334155; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }}
        .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #38bdf8; padding-bottom: 20px; margin-bottom: 30px; }}
        .header-title h1 {{ margin: 0; color: #38bdf8; font-size: 26px; }}
        .header-title p {{ margin: 5px 0 0 0; color: #94a3b8; font-size: 14px; }}
        .print-btn {{ background: #0284c7; color: white; border: none; padding: 8px 18px; border-radius: 6px; cursor: pointer; font-weight: 600; }}
        .print-btn:hover {{ background: #0369a1; }}
        .exec-grid {{ display: grid; grid-template-columns: 200px 1fr 1fr; gap: 20px; background: #0f172a; padding: 25px; border-radius: 8px; margin-bottom: 30px; border: 1px solid #334155; }}
        .score-box {{ text-align: center; border-right: 1px solid #334155; padding-right: 20px; }}
        .score-num {{ font-size: 42px; font-weight: 800; color: {score_hex}; margin: 5px 0; }}
        .section-title {{ color: #38bdf8; border-bottom: 1px solid #334155; padding-bottom: 8px; margin-top: 35px; font-size: 18px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 15px; font-size: 13px; }}
        th, td {{ padding: 10px 14px; text-align: left; border-bottom: 1px solid #334155; }}
        th {{ background: #0f172a; color: #94a3b8; text-transform: uppercase; font-size: 11px; letter-spacing: 0.5px; }}
        .badge {{ display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; }}
        .badge-Critical {{ background: rgba(239, 68, 68, 0.2); color: #ef4444; border: 1px solid #ef4444; }}
        .badge-High {{ background: rgba(249, 115, 22, 0.2); color: #f97316; border: 1px solid #f97316; }}
        .badge-Medium {{ background: rgba(245, 158, 11, 0.2); color: #f59e0b; border: 1px solid #f59e0b; }}
        .badge-Low {{ background: rgba(59, 130, 246, 0.2); color: #3b82f6; border: 1px solid #3b82f6; }}
        .badge-Info {{ background: rgba(107, 114, 128, 0.2); color: #9ca3af; border: 1px solid #9ca3af; }}
        .vuln-card {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 18px; margin-top: 15px; }}
        .vuln-card-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }}
        .remed-box {{ background: #1e293b; border-left: 4px solid #10b981; padding: 12px; margin-top: 12px; border-radius: 4px; font-family: Consolas, monospace; font-size: 12px; white-space: pre-wrap; }}
        @media print {{
            body {{ background: #fff; color: #000; padding: 0; }}
            .report-container {{ border: none; box-shadow: none; padding: 0; }}
            .print-btn {{ display: none; }}
            .exec-grid, .vuln-card, th {{ background: #f8fafc !important; color: #000 !important; border: 1px solid #ccc !important; }}
            td {{ color: #000 !important; border-bottom: 1px solid #eee; }}
            .header-title h1 {{ color: #0284c7; }}
        }}
    </style>
</head>
<body>
    <div class="report-container">
        <div class="header">
            <div class="header-title">
                <h1>🔐 SECURENETX ASSESSMENT REPORT</h1>
                <p>Automated Network Vulnerability Assessment & Posture Monitoring</p>
            </div>
            <button class="print-btn" onclick="window.print()">Print / Save PDF</button>
        </div>

        <div class="exec-grid">
            <div class="score-box">
                <div style="font-size:12px; color:#94a3b8; font-weight:600;">SECURITY HEALTH SCORE</div>
                <div class="score-num">{score}</div>
                <div style="font-weight:700; color:{score_hex};">{category}</div>
            </div>
            <div>
                <div style="font-size:12px; color:#94a3b8; font-weight:600; margin-bottom:8px;">ASSESSMENT METADATA</div>
                <div style="font-size:13px; line-height:1.6;">
                    Target: <strong>{scan_data.get('target', '')}</strong><br/>
                    Profile: <strong>{scan_data.get('profile', 'standard').upper()}</strong><br/>
                    Active Hosts: <strong>{len(hosts)}</strong> | Open Ports: <strong>{len(services)}</strong><br/>
                    Duration: <strong>{scan_data.get('duration_seconds', 0):.2f}s</strong><br/>
                    Scan Date: <strong>{scan_data.get('end_time', '')}</strong>
                </div>
            </div>
            <div>
                <div style="font-size:12px; color:#94a3b8; font-weight:600; margin-bottom:8px;">SEVERITY BREAKDOWN</div>
                <div style="font-size:13px; line-height:1.6;">
                    <span style="color:#ef4444; font-weight:bold;">Critical:</span> {scan_data.get('critical_count', 0)}<br/>
                    <span style="color:#f97316; font-weight:bold;">High:</span> {scan_data.get('high_count', 0)}<br/>
                    <span style="color:#f59e0b; font-weight:bold;">Medium:</span> {scan_data.get('medium_count', 0)}<br/>
                    <span style="color:#3b82f6; font-weight:bold;">Low:</span> {scan_data.get('low_count', 0)}<br/>
                    <span style="color:#9ca3af; font-weight:bold;">Info:</span> {scan_data.get('info_count', 0)}
                </div>
            </div>
        </div>

        <h3 class="section-title">1. Discovered Active Hosts</h3>
        <table>
            <thead>
                <tr>
                    <th>IP Address</th>
                    <th>Hostname</th>
                    <th>Operating System Fingerprint</th>
                    <th>Latency</th>
                    <th>Status</th>
                </tr>
            </thead>
            <tbody>
                {"".join([f"<tr><td><strong>{h.get('ip_address')}</strong></td><td>{h.get('hostname')}</td><td>{h.get('os_guess')}</td><td>{h.get('latency_ms', 0):.1f} ms</td><td><span style='color:#10b981;'>ONLINE</span></td></tr>" for h in hosts]) if hosts else "<tr><td colspan='5'>No hosts detected.</td></tr>"}
            </tbody>
        </table>

        <h3 class="section-title">2. Exposed Ports & Services</h3>
        <table>
            <thead>
                <tr>
                    <th>Host IP</th>
                    <th>Port</th>
                    <th>Protocol</th>
                    <th>Service Name</th>
                    <th>Banner / Fingerprint</th>
                </tr>
            </thead>
            <tbody>
                {"".join([f"<tr><td>{s.get('ip_address')}</td><td><strong>{s.get('port')}</strong></td><td>{s.get('protocol', 'tcp').upper()}</td><td>{s.get('service_name')}</td><td><code>{s.get('banner', 'N/A')[:50]}</code></td></tr>" for s in services]) if services else "<tr><td colspan='5'>No open ports detected.</td></tr>"}
            </tbody>
        </table>

        <h3 class="section-title">3. Vulnerability Findings & Defensive Remediation</h3>
        {"".join([f'''
        <div class="vuln-card">
            <div class="vuln-card-header">
                <div>
                    <span class="badge badge-{v.get('severity')}">{v.get('severity')}</span>
                    <strong style="margin-left: 8px; font-size: 15px;">{v.get('title')}</strong>
                </div>
                <span style="color: #94a3b8; font-size: 12px;">CVSS {v.get('cvss_score', 'N/A')} | {v.get('cve_id', 'N/A')}</span>
            </div>
            <div style="font-size: 13px; color: #cbd5e1; margin-bottom: 8px;">
                <strong>Host:</strong> {v.get('ip_address')}:{v.get('port')} ({v.get('service_name')})<br/>
                {v.get('description')}
            </div>
            <div style="font-size: 13px; color: #38bdf8;">
                <strong>Recommended Action:</strong> {v.get('recommendation')}
            </div>
            <div class="remed-box"><strong>Remediation Steps:</strong><br/>{v.get('remediation_steps', 'Apply regular updates.')}</div>
        </div>
        ''' for v in vulnerabilities]) if vulnerabilities else "<p style='color:#10b981; font-weight:600;'>Zero vulnerabilities detected.</p>"}

        <div style="margin-top: 40px; text-align: center; font-size: 12px; color: #64748b;">
            SecureNetX Defensive Cybersecurity Platform • Confidential Network Assessment
        </div>
    </div>
</body>
</html>
"""
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)
    return output_path
