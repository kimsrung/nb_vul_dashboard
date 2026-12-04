import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import { AlertItem } from '../api/client';
import { formatDateTimeYMD } from './date';

/** Severity palette (RGB) shared by the summary box and table rows. */
const SEVERITY_COLORS: Record<string, [number, number, number]> = {
  Critical: [225, 29, 72], // rose-500
  High: [249, 115, 22], // orange-500
  Medium: [234, 179, 8], // yellow-500
  Low: [14, 165, 233], // sky-500
};

const SEVERITY_FALLBACK: [number, number, number] = [148, 163, 184]; // slate-400

const MARGIN = 14;
const PAGE_W = 210; // A4 width in mm
const CONTENT_W = PAGE_W - MARGIN * 2;
const FOOTER_Y = 291;

export interface AlertReportMetrics {
  /** Total alerts matching the active filters (not just the exported page). */
  total: number;
  critCount: number;
  highCount: number;
  activeCount: number;
  exposedServersCount: number;
}

export interface AlertReportOptions {
  /** Human-readable descriptions of the active filters, e.g. `Status: Active`. */
  filters: string[];
  metrics: AlertReportMetrics;
}

const statusLabel = (alert: AlertItem): string => {
  if (alert.status === 'Remediated' || alert.status === 'Resolved') return 'Remediated';
  if (alert.status === 'False_Positive') return 'False Positive';
  if (alert.status === 'Acknowledged') return 'Acknowledged';
  return 'Pending';
};

const severityColor = (severity: string): [number, number, number] =>
  SEVERITY_COLORS[severity] || SEVERITY_FALLBACK;

/**
 * Builds a printable PDF of the threat alert list (does not save it).
 * Includes the active filters, KPI summary, and a full alerts table.
 */
export const buildAlertReportPdf = (alerts: AlertItem[], options: AlertReportOptions): jsPDF => {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  const generatedAt = formatDateTimeYMD(new Date(), false, '—');
  const { filters, metrics } = options;

  /* ---------- Header ---------- */
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text('Threat Alert Center Report', MARGIN, 20);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(100, 116, 139);
  doc.text(`Generated: ${generatedAt}`, MARGIN, 26);

  // Thin accent rule under the header
  doc.setFillColor(14, 165, 233);
  doc.rect(MARGIN, 29, CONTENT_W, 1.2, 'F');

  /* ---------- Applied filters ---------- */
  let y = 36;
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('Applied Filters', MARGIN, y);
  y += 4;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(71, 85, 105);
  const filterLines = filters.length > 0 ? filters : ['None (all alerts)'];
  filterLines.forEach((line) => {
    doc.text(`• ${line}`, MARGIN, y);
    y += 4.5;
  });

  /* ---------- Summary box ---------- */
  y += 3;
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('Summary', MARGIN, y);

  const summaryLabels = ['Matching Alerts', 'Critical', 'High', 'Active', 'Servers Exposed'];
  const summaryCounts = [
    metrics.total,
    metrics.critCount,
    metrics.highCount,
    metrics.activeCount,
    metrics.exposedServersCount,
  ];
  const summaryColors: Array<[number, number, number]> = [
    [15, 23, 42],
    SEVERITY_COLORS.Critical,
    SEVERITY_COLORS.High,
    [245, 158, 11], // amber-500
    [14, 165, 233], // sky-500
  ];

  autoTable(doc, {
    startY: y + 3,
    theme: 'grid',
    margin: { left: MARGIN, right: MARGIN },
    tableWidth: CONTENT_W,
    styles: { fontSize: 8, cellPadding: 2, halign: 'center', lineColor: [30, 41, 59], lineWidth: 0.2 },
    headStyles: { fillColor: [15, 23, 42], textColor: [226, 232, 240], fontStyle: 'bold', fontSize: 7.5 },
    bodyStyles: { fontStyle: 'bold', fontSize: 12, textColor: [15, 23, 42] },
    head: [summaryLabels],
    body: [summaryCounts.map(String)],
    didParseCell: (data) => {
      if (data.section === 'body') {
        data.cell.styles.textColor = summaryColors[data.column.index];
      }
    },
  });

  /* ---------- Alerts table ---------- */
  y = (doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable?.finalY ?? y + 30;
  y += 8;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text(`Threat Alerts (${alerts.length})`, MARGIN, y);

  type ReportRow = {
    cve: string;
    severity: string;
    dateDetected: string;
    threat: string;
    servers: string;
    status: string;
  };

  const rows: ReportRow[] = alerts.map((al) => ({
    cve: al.cve_id,
    severity: al.severity,
    dateDetected: formatDateTimeYMD(al.date_detected, false, '—'),
    threat: `${al.title}\nTarget: ${al.affected_product}${al.vulnerable_versions ? ` (${al.vulnerable_versions})` : ''}`,
    servers: `${al.affected_assets_count} server${al.affected_assets_count > 1 ? 's' : ''}${
      al.affected_assets && al.affected_assets.length > 0
        ? `\n${al.affected_assets
            .slice(0, 3)
            .map((a) => a.server_name || a.ip_address)
            .join(', ')}${al.affected_assets.length > 3 ? ` +${al.affected_assets.length - 3} more` : ''}`
        : ''
    }`,
    status: statusLabel(al),
  }));

  const emptyRow: ReportRow = {
    cve: '—',
    severity: '—',
    dateDetected: '—',
    threat: 'No threat alerts match the applied filters.',
    servers: '—',
    status: '—',
  };

  autoTable(doc, {
    startY: y + 3,
    theme: 'striped',
    margin: { left: MARGIN, right: MARGIN },
    tableWidth: CONTENT_W,
    styles: { fontSize: 8, cellPadding: 1.8, textColor: [30, 41, 59], lineColor: [203, 213, 225], lineWidth: 0.1 },
    headStyles: { fillColor: [15, 23, 42], textColor: [226, 232, 240], fontStyle: 'bold', fontSize: 7.5 },
    alternateRowStyles: { fillColor: [248, 250, 252] },
    columnStyles: {
      // 28mm keeps full CVE IDs (e.g. CVE-2024-6387) on one line at 8pt bold
      0: { cellWidth: 28, fontStyle: 'bold' },
      1: { cellWidth: 18 },
      // 28mm keeps "YYYY-MM-DD HH:mm" on one line
      2: { cellWidth: 28 },
      3: { cellWidth: 'auto' },
      // Narrowed so the Threat & Product column gets more room
      4: { cellWidth: 28, fontSize: 7 },
      5: { cellWidth: 20, fontSize: 7, cellPadding: 1.5 },
    },
    columns: [
      { header: 'CVE ID', dataKey: 'cve' },
      { header: 'Severity', dataKey: 'severity' },
      { header: 'Date Detected', dataKey: 'dateDetected' },
      { header: 'Threat & Product', dataKey: 'threat' },
      { header: 'Affected Servers', dataKey: 'servers' },
      { header: 'Status', dataKey: 'status' },
    ],
    body: rows.length > 0 ? rows : [emptyRow],
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 1) {
        const row = data.row.raw as ReportRow;
        data.cell.styles.textColor = severityColor(row.severity);
        data.cell.styles.fontStyle = 'bold';
      }
      if (data.section === 'body' && data.column.index === 5) {
        const row = data.row.raw as ReportRow;
        if (row.status === 'Remediated') data.cell.styles.textColor = [5, 150, 105];
        else if (row.status === 'Pending') data.cell.styles.textColor = [217, 119, 6];
      }
    },
    didDrawPage: () => {
      // Footer with generation stamp on every page that carries a table
      const page = doc.getCurrentPageInfo().pageNumber;
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(7.5);
      doc.setTextColor(148, 163, 184);
      doc.text('Threat Alert Center Report', MARGIN, FOOTER_Y);
      doc.text(`Generated ${generatedAt}`, PAGE_W / 2, FOOTER_Y, { align: 'center' });
      doc.text(`Page ${page}`, PAGE_W - MARGIN, FOOTER_Y, { align: 'right' });
    },
  });

  return doc;
};

/** Builds the alert report PDF and triggers a browser download (printable from any PDF viewer). */
export const downloadAlertReportPdf = (alerts: AlertItem[], options: AlertReportOptions): void => {
  const doc = buildAlertReportPdf(alerts, options);
  const generatedAt = formatDateTimeYMD(new Date(), false, '—');
  const filename = `threat-alert-report_${generatedAt.replace(/[ :]/g, '-')}.pdf`;
  doc.save(filename);
};
