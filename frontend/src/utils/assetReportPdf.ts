import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import { AssetDetail, DetectionItem } from '../api/client';
import { formatDateTimeYMD } from './date';

/** Severity palette (RGB) shared by the summary box and table rows. */
const SEVERITY_COLORS: Record<number, [number, number, number]> = {
  5: [225, 29, 72], // rose-500  (Critical)
  4: [249, 115, 22], // orange-500 (High)
  3: [234, 179, 8], // yellow-500 (Medium)
  2: [14, 165, 233], // sky-500   (Low)
  1: [148, 163, 184], // slate-400 (Info)
};

const SEVERITY_LABELS: Record<number, string> = {
  5: 'Sev 5 (Critical)',
  4: 'Sev 4 (High)',
  3: 'Sev 3 (Medium)',
  2: 'Sev 2 (Low)',
  1: 'Sev 1 (Info)',
};

const SUMMARY_LABELS = [
  'Sev 5 (Crit)',
  'Sev 4 (High)',
  'Sev 3 (Med)',
  'Sev 2 (Low)',
  'Sev 1 (Info)',
  'Total Detections',
];

const MARGIN = 14;
const PAGE_W = 210; // A4 width in mm
const CONTENT_W = PAGE_W - MARGIN * 2;

const sanitizeFilename = (value: string): string =>
  value.replace(/[^\w.-]+/g, '_').replace(/_+/g, '_').replace(/^_+|_+$/g, '') || 'asset';

/** Splits "Sev 5 (Critical)" into ["Sev 5", " (Critical)"]. */
const splitSeverityLabel = (label: string): [string, string] => {
  const idx = label.indexOf('(');
  return idx === -1 ? [label, ''] : [label.slice(0, idx).trimEnd(), label.slice(idx)];
};

/** Sort detections for the report: severity desc, then title asc. */
const sortForReport = (detections: DetectionItem[]): DetectionItem[] =>
  [...detections].sort((a, b) => {
    if (b.severity !== a.severity) return b.severity - a.severity;
    const aTitle = (a.knowledge_base?.title || '').toLowerCase();
    const bTitle = (b.knowledge_base?.title || '').toLowerCase();
    return aTitle.localeCompare(bTitle);
  });

/**
 * Builds a PDF vulnerability report for an asset (does not save it).
 * Includes the severity summary box and a reduced 3-column findings table
 * (Severity, Vulnerability Title, Category & Port).
 */
export const buildAssetReportPdf = (asset: AssetDetail): jsPDF => {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  const generatedAt = formatDateTimeYMD(new Date(), false, '—');
  const detections = sortForReport(asset.detections || []);
  const assetName = asset.server_name || asset.ip_address || 'asset';

  /* ---------- Header ---------- */
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text('Asset Vulnerability Report', MARGIN, 20);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(100, 116, 139);
  doc.text(`Generated: ${generatedAt}`, MARGIN, 26);

  // Thin accent rule under the header
  doc.setFillColor(14, 165, 233);
  doc.rect(MARGIN, 29, CONTENT_W, 1.2, 'F');

  /* ---------- Asset identification ---------- */
  const infoRows: Array<[string, string]> = [
    ['Server Name', asset.server_name || '—'],
    ['IP Address', asset.ip_address || '—'],
    ['FQDN', asset.fqdn || 'No FQDN'],
    ['Qualys Host ID', String(asset.qualys_id ?? '—')],
    ['Operating System', asset.os_name || 'Unknown'],
    ['Last Qualys Scan', formatDateTimeYMD(asset.last_scan_date, true, 'N/A')],
    ['Host Owner Group', asset.owner_username || 'Unassigned'],
    ['Point of Contact', asset.poc_name ? `${asset.poc_name}${asset.poc_email ? ` (${asset.poc_email})` : ''}` : 'Unassigned'],
  ];

  autoTable(doc, {
    startY: 34,
    theme: 'plain',
    margin: { left: MARGIN, right: MARGIN },
    styles: { fontSize: 9, cellPadding: 1.4, textColor: [30, 41, 59] },
    headStyles: { fillColor: false, textColor: false, fontStyle: 'bold' },
    columnStyles: {
      0: { cellWidth: 42, fontStyle: 'bold', textColor: [100, 116, 139] },
      1: { cellWidth: 'auto' },
    },
    body: infoRows.map(([k, v]) => [k, v]),
    didParseCell: (data) => {
      if (data.section === 'head') data.cell.text = [];
    },
  });

  /* ---------- Severity summary box ---------- */
  let y = (doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable?.finalY ?? 120;
  y += 6;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('Summary', MARGIN, y);
  y += 3;

  const summaryCounts = [
    asset.critical_vulns ?? 0,
    asset.high_vulns ?? 0,
    asset.medium_vulns ?? 0,
    asset.low_vulns ?? 0,
    asset.info_vulns ?? 0,
    asset.detections?.length ?? 0,
  ];
  const summaryColors: Array<[number, number, number] | null> = [
    SEVERITY_COLORS[5],
    SEVERITY_COLORS[4],
    SEVERITY_COLORS[3],
    SEVERITY_COLORS[2],
    SEVERITY_COLORS[1],
    [15, 23, 42],
  ];

  autoTable(doc, {
    startY: y + 2,
    theme: 'grid',
    margin: { left: MARGIN, right: MARGIN },
    tableWidth: CONTENT_W,
    styles: { fontSize: 8, cellPadding: 2, halign: 'center', lineColor: [30, 41, 59], lineWidth: 0.2 },
    headStyles: { fillColor: [15, 23, 42], textColor: [226, 232, 240], fontStyle: 'bold', fontSize: 7.5 },
    bodyStyles: { fontStyle: 'bold', fontSize: 12, textColor: [15, 23, 42] },
    head: [SUMMARY_LABELS],
    body: [summaryCounts.map(String)],
    didParseCell: (data) => {
      if (data.section === 'body') {
        const color = summaryColors[data.column.index];
        if (color) data.cell.styles.textColor = color;
      }
    },
  });

  /* ---------- Findings table (3 columns) ---------- */
  y = (doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable?.finalY ?? y + 30;
  y += 8;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text(`Detected Vulnerabilities (${detections.length})`, MARGIN, y);

  type ReportRow = { severity: number; severityLabel: string; title: string; categoryPort: string };

  const rows: ReportRow[] = detections.map((det) => {
    const kb = det.knowledge_base;
    return {
      severity: det.severity,
      severityLabel: SEVERITY_LABELS[det.severity] || `Sev ${det.severity}`,
      title: kb?.title || `Qualys Finding QID ${det.qid}`,
      categoryPort: kb?.category
        ? det.port
          ? `${kb.category}\nPort ${det.port}/${det.protocol || 'tcp'}`
          : `${kb.category}\nGeneral / OS`
        : det.port
          ? `Security\nPort ${det.port}/${det.protocol || 'tcp'}`
          : 'Security\nGeneral / OS',
    };
  });

  const emptyRow: ReportRow = {
    severity: 0,
    severityLabel: '—',
    title: 'No active detections on this asset.',
    categoryPort: '—',
  };

  autoTable(doc, {
    startY: y + 3,
    theme: 'striped',
    margin: { left: MARGIN, right: MARGIN },
    tableWidth: CONTENT_W,
    styles: { fontSize: 9, cellPadding: 2.2, textColor: [30, 41, 59], lineColor: [203, 213, 225], lineWidth: 0.1 },
    headStyles: { fillColor: [15, 23, 42], textColor: [226, 232, 240], fontStyle: 'bold', fontSize: 8.5 },
    alternateRowStyles: { fillColor: [248, 250, 252] },
    columnStyles: {
      0: { cellWidth: 32 },
      1: { cellWidth: 'auto' },
      2: { cellWidth: 48 },
    },
    columns: [
      { header: 'Severity', dataKey: 'severityLabel' },
      { header: 'Vulnerability Title', dataKey: 'title' },
      { header: 'Category & Port', dataKey: 'categoryPort' },
    ],
    body: rows.length > 0 ? rows : [emptyRow],
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 2) {
        data.cell.styles.fontSize = 8;
        data.cell.styles.textColor = [71, 85, 105];
      }
    },
    willDrawCell: (data) => {
      // Suppress autotable's single-color text for severity cells; it is redrawn
      // in didDrawCell so only "Sev N" gets the severity color and the
      // parenthesized label stays black.
      if (data.section === 'body' && data.column.index === 0) {
        const row = data.row.raw as ReportRow;
        if (SEVERITY_COLORS[row.severity]) {
          data.cell.text = [''];
        }
      }
    },
    didDrawCell: (data) => {
      if (data.section === 'body' && data.column.index === 0) {
        const row = data.row.raw as ReportRow;
        const color = SEVERITY_COLORS[row.severity];
        if (!color) return;

        const doc = data.doc;
        const fontSize = doc.internal.getFontSize() / doc.internal.scaleFactor;
        const lineHeightFactor = doc.getLineHeightFactor ? doc.getLineHeightFactor() : 1.15;
        const textPos = data.cell.getTextPos();
        // Same baseline math as autotable's autoTableText for a single
        // left-aligned, vertically centered line.
        const y = textPos.y + fontSize * (2 - 1.15) - 0.5 * fontSize * lineHeightFactor;

        const [sevPart, parenPart] = splitSeverityLabel(row.severityLabel);
        doc.setTextColor(color[0], color[1], color[2]);
        doc.text(sevPart, textPos.x, y);
        if (parenPart) {
          doc.setTextColor(30, 41, 59);
          doc.text(parenPart, textPos.x + doc.getTextWidth(sevPart), y);
        }
      }
    },
    didDrawPage: () => {
      // Footer with generation stamp on every page that carries a table
      const page = doc.getCurrentPageInfo().pageNumber;
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(7.5);
      doc.setTextColor(148, 163, 184);
      doc.text(
        `${assetName} — Asset Vulnerability Report — Generated ${generatedAt}`,
        MARGIN,
        291
      );
      doc.text(`Page ${page}`, PAGE_W - MARGIN, 291, { align: 'right' });
    },
  });

  return doc;
};

/** Builds the asset report PDF and triggers a browser download. */
export const downloadAssetReportPdf = (asset: AssetDetail): void => {
  const doc = buildAssetReportPdf(asset);
  const generatedAt = formatDateTimeYMD(new Date(), false, '—');
  const assetName = asset.server_name || asset.ip_address || 'asset';
  const filename = `asset-vulnerability-report_${sanitizeFilename(assetName)}_${generatedAt.replace(/[ :]/g, '-')}.pdf`;
  doc.save(filename);
};
