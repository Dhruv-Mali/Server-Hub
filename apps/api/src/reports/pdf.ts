export interface ReportTableInput {
  title: string;
  subtitle: string;
  generatedAt: string;
  summaryPairs: Array<[string, string | number]>;
  columns: Array<{ header: string; widthChars: number }>;
  rows: string[][];
}

function escapePdfText(raw: string): string {
  return raw
    .replace(/[^\x20-\x7e]/g, '?')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function truncatePad(value: string, width: number): string {
  const clean = value.replace(/[\r\n\t]+/g, ' ').trim();
  if (clean.length <= width) return clean.padEnd(width, ' ');
  if (width <= 3) return clean.slice(0, width);
  return `${clean.slice(0, width - 3)}...`;
}

export function renderTabularPdf(input: ReportTableInput): Buffer {
  // Letter Landscape: 792 x 612 pt
  const pageWidth = 792;
  const pageHeight = 612;
  const marginX = 36;

  const headerLine = input.columns.map((c) => truncatePad(c.header, c.widthChars)).join('  ');

  const formattedRows = input.rows.map((row) =>
    input.columns.map((col, idx) => truncatePad(row[idx] ?? '', col.widthChars)).join('  '),
  );

  // Page layout sizing
  const firstPageRowsCap = 30;
  const nextPageRowsCap = 38;
  const pagesData: string[][] = [];

  if (formattedRows.length === 0) {
    pagesData.push(['(No records matched this report period)']);
  } else {
    pagesData.push(formattedRows.slice(0, firstPageRowsCap));
    let offset = firstPageRowsCap;
    while (offset < formattedRows.length) {
      pagesData.push(formattedRows.slice(offset, offset + nextPageRowsCap));
      offset += nextPageRowsCap;
    }
  }

  const totalPages = pagesData.length;
  const pageStreams: string[] = [];

  for (let pageIdx = 0; pageIdx < totalPages; pageIdx += 1) {
    const ops: string[] = [];
    let y = pageHeight - 38;

    if (pageIdx === 0) {
      // Top dark banner
      ops.push('0.09 0.14 0.24 rg');
      ops.push(`${marginX} ${y - 26} ${pageWidth - marginX * 2} 42 re f`);
      ops.push('1 1 1 rg');
      ops.push(`BT /F2 15 Tf ${marginX + 12} ${y - 4} Td (${escapePdfText(input.title)}) Tj ET`);
      ops.push(`BT /F1 9 Tf ${marginX + 12} ${y - 19} Td (${escapePdfText(input.subtitle)}) Tj ET`);
      y -= 48;

      // Summary metrics box
      const summaryText = input.summaryPairs.map(([k, v]) => `${k}: ${v}`).join('   |   ');
      ops.push('0.94 0.96 0.98 rg');
      ops.push(`${marginX} ${y - 16} ${pageWidth - marginX * 2} 22 re f`);
      ops.push('0.12 0.16 0.24 rg');
      ops.push(`BT /F2 8.5 Tf ${marginX + 8} ${y - 8} Td (${escapePdfText(summaryText)}) Tj ET`);
      y -= 32;
    } else {
      ops.push('0.12 0.16 0.24 rg');
      ops.push(`BT /F2 11 Tf ${marginX} ${y} Td (${escapePdfText(input.title)} (continued)) Tj ET`);
      y -= 24;
    }

    // Table header bar
    ops.push('0.18 0.24 0.36 rg');
    ops.push(`${marginX} ${y - 4} ${pageWidth - marginX * 2} 16 re f`);
    ops.push('1 1 1 rg');
    ops.push(`BT /F3 8 Tf ${marginX + 6} ${y + 1} Td (${escapePdfText(headerLine)}) Tj ET`);
    y -= 18;

    // Rows
    const pageRows = pagesData[pageIdx] ?? [];
    for (let rIdx = 0; rIdx < pageRows.length; rIdx += 1) {
      if (rIdx % 2 === 1) {
        ops.push('0.97 0.98 0.99 rg');
        ops.push(`${marginX} ${y - 3} ${pageWidth - marginX * 2} 12 re f`);
      }
      ops.push('0.1 0.12 0.18 rg');
      ops.push(`BT /F3 7.5 Tf ${marginX + 6} ${y} Td (${escapePdfText(pageRows[rIdx]!)}) Tj ET`);
      y -= 12.5;
    }

    // Footer
    ops.push('0.45 0.5 0.58 rg');
    ops.push(
      `BT /F1 8 Tf ${marginX} 22 Td (${escapePdfText(
        `ServerHub Report  |  Generated: ${input.generatedAt}  |  Page ${pageIdx + 1} of ${totalPages}`,
      )}) Tj ET`,
    );

    pageStreams.push(ops.join('\n'));
  }

  // Assemble PDF objects with exact byte-offset xref table
  // Object numbers:
  // 1: Catalog
  // 2: Pages
  // 3: Font F1 (Helvetica)
  // 4: Font F2 (Helvetica-Bold)
  // 5: Font F3 (Courier - fixed width for aligned tables)
  // 6..: pairs of (PageObj, ContentStreamObj)
  const objects: Array<{ id: number; body: string }> = [];
  const pageObjIds: number[] = [];

  for (let i = 0; i < totalPages; i += 1) {
    const pageObjId = 6 + i * 2;
    const contentObjId = pageObjId + 1;
    pageObjIds.push(pageObjId);

    const streamStr = pageStreams[i] ?? '';
    const streamLen = Buffer.byteLength(streamStr, 'latin1');

    objects.push({
      id: pageObjId,
      body: `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageWidth} ${pageHeight}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${contentObjId} 0 R >>`,
    });
    objects.push({
      id: contentObjId,
      body: `<< /Length ${streamLen} >>\nstream\n${streamStr}\nendstream`,
    });
  }

  const allObjects: Array<{ id: number; body: string }> = [
    { id: 1, body: '<< /Type /Catalog /Pages 2 0 R >>' },
    {
      id: 2,
      body: `<< /Type /Pages /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${totalPages} >>`,
    },
    { id: 3, body: '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>' },
    { id: 4, body: '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>' },
    { id: 5, body: '<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>' },
    ...objects,
  ].sort((a, b) => a.id - b.id);

  let pdf = '%PDF-1.4\n';
  const offsets: number[] = [0];

  for (const obj of allObjects) {
    offsets[obj.id] = Buffer.byteLength(pdf, 'latin1');
    pdf += `${obj.id} 0 obj\n${obj.body}\nendobj\n`;
  }

  const xrefOffset = Buffer.byteLength(pdf, 'latin1');
  const maxObjId = allObjects.length;
  pdf += `xref\n0 ${maxObjId + 1}\n`;
  pdf += '0000000000 65535 f \n';
  for (let id = 1; id <= maxObjId; id += 1) {
    const off = offsets[id] ?? 0;
    pdf += `${String(off).padStart(10, '0')} 00000 n \n`;
  }

  pdf += `trailer\n<< /Size ${maxObjId + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return Buffer.from(pdf, 'latin1');
}

export function renderCsv(
  headers: string[],
  rows: Array<Array<string | number | null | undefined>>,
): Buffer {
  const esc = (cell: string | number | null | undefined) => {
    const str = cell === null || cell === undefined ? '' : String(cell);
    return `"${str.replace(/"/g, '""')}"`;
  };
  const lines = [headers.map(esc).join(','), ...rows.map((r) => r.map(esc).join(','))];
  return Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8');
}
