import csv
from pathlib import Path

from django.conf import settings
from django.utils import timezone

from assets.models import Asset
from findings.models import Finding
from incidents.models import Incident
from risks.models import RiskRegister


def build_report_data(tenant, audit=None):
    assets = Asset.objects.filter(tenant=tenant)
    findings = Finding.objects.filter(tenant=tenant).select_related('asset', 'vulnerability')
    risks = RiskRegister.objects.filter(tenant=tenant).select_related('asset')
    incidents = Incident.objects.filter(tenant=tenant)
    if audit:
        findings = findings.filter(asset__audit_scopes__audit=audit).distinct()
    return {
        'tenant': tenant,
        'audit': audit,
        'assets': list(assets),
        'findings': list(findings),
        'risks': list(risks),
        'incidents': list(incidents),
    }


def generate_report(report):
    report.status = 'GENERATING'
    report.save(update_fields=['status'])
    data = build_report_data(report.tenant, report.audit)
    output_dir = Path(settings.MEDIA_ROOT) / 'reports'
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = timezone.now().strftime('%Y%m%d-%H%M%S')
    report_format = report.template.format.upper()

    if report_format == 'EXCEL' or report_format == 'CSV':
        file_path = output_dir / f'report-{report.id}-{timestamp}.csv'
        with file_path.open('w', newline='', encoding='utf-8') as csv_file:
            writer = csv.writer(csv_file)
            writer.writerow(['Sarmat Security Report', report.report_type])
            writer.writerow([])
            writer.writerow(['Metric', 'Count'])
            writer.writerow(['Assets', len(data['assets'])])
            writer.writerow(['Open findings', sum(item.status == 'OPEN' for item in data['findings'])])
            writer.writerow(['Risks', len(data['risks'])])
            writer.writerow(['Incidents', len(data['incidents'])])
            writer.writerow([])
            writer.writerow(['Findings'])
            writer.writerow(['Title', 'Severity', 'Status', 'Asset'])
            for finding in data['findings']:
                writer.writerow([finding.title, finding.severity, finding.status, finding.asset.name])
    else:
        file_path = output_dir / f'report-{report.id}-{timestamp}.pdf'
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas

        pdf = canvas.Canvas(str(file_path), pagesize=A4)
        width, height = A4
        y = height - 50
        pdf.setFont('Helvetica-Bold', 16)
        pdf.drawString(40, y, f'Sarmat {report.report_type} Report')
        y -= 35
        pdf.setFont('Helvetica', 11)
        metrics = (
            ('Assets', len(data['assets'])),
            ('Open findings', sum(item.status == 'OPEN' for item in data['findings'])),
            ('Risks', len(data['risks'])),
            ('Incidents', len(data['incidents'])),
        )
        for label, count in metrics:
            pdf.drawString(40, y, f'{label}: {count}')
            y -= 22
        y -= 10
        pdf.setFont('Helvetica-Bold', 12)
        pdf.drawString(40, y, 'Findings')
        y -= 22
        pdf.setFont('Helvetica', 9)
        for finding in data['findings'][:100]:
            line = f'{finding.severity} | {finding.asset.name} | {finding.title}'
            for chunk in (line[i:i + 110] for i in range(0, len(line), 110)):
                pdf.drawString(40, y, chunk[:110])
                y -= 14
                if y < 50:
                    pdf.showPage()
                    y = height - 50
        pdf.save()

    report.file_reference = str(file_path.relative_to(settings.MEDIA_ROOT)).replace('\\', '/')
    report.status = 'READY'
    report.completed_at = timezone.now()
    report.save(update_fields=['file_reference', 'status', 'completed_at'])
    return file_path
