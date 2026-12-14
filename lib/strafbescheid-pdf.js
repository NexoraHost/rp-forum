'use strict';

const PDFDocument = require('pdfkit');

const RP_DISCLAIMER_HEADLINE = 'NUR FÜR ROLEPLAY — KEIN ECHTER BEHÖRDLICHER BESCHEID';
const RP_DISCLAIMER_BODY = 'Dieses Dokument ist ausschließlich ein In-Character-Schreiben für das Roleplay im Forum. Es hat keine rechtliche Wirkung in der realen Welt, begründet keine echten Rechte oder Pflichten und darf nicht als amtliche Verfügung, Bußgeldbescheid oder Beweismittel gegenüber Behörden, Gerichten, Versicherungen oder anderen Dritten verwendet werden.';

const TEMPLATE_LIMITS = {
  authority_name: 80,
  department: 80,
  document_title: 60,
  letterhead: 400,
  intro_text: 1200,
  closing_text: 1400,
  issuer_label: 80,
  recipient_label: 80,
  stamp_label: 40
};

const DEFAULT_TEMPLATE = {
  authority_name: '',
  department: '',
  document_title: 'STRAFBESCHEID',
  letterhead: '',
  intro_text: '',
  closing_text: 'Dieser Bescheid ergeht im Rahmen des Roleplay-Aktenwesens von {{forum}}. Die betroffene Person wird aufgefordert, der Verfügung nachzukommen bzw. den festgesetzten Betrag / die Maßnahme innerhalb der RP-Frist zu erfüllen, sofern nichts anderes vermerkt ist.',
  issuer_label: 'Ausstellende Stelle / Beamter',
  recipient_label: 'Empfangsbestätigung (RP)',
  stamp_label: 'AMTLICH · NUR RP'
};

const TEMPLATE_PLACEHOLDERS = [
  { key: 'forum', label: 'Forum-Name' },
  { key: 'behoerde', label: 'Behördenname aus der Vorlage' },
  { key: 'abteilung', label: 'Abteilung' },
  { key: 'aktenzeichen', label: 'Aktenzeichen' },
  { key: 'ic_name', label: 'IC-Name' },
  { key: 'account', label: 'Forum-Account' },
  { key: 'titel', label: 'Titel der Strafe' },
  { key: 'betrag', label: 'Meta / Betrag' },
  { key: 'datum', label: 'Ausstellungsdatum' },
  { key: 'beamter', label: 'Ausstellende Person' }
];

function safeText(value, fallback = '—') {
  const text = String(value == null ? '' : value).replace(/\s+/g, ' ').trim();
  return text || fallback;
}

function multiline(value) {
  return String(value == null ? '' : value).replace(/\r\n/g, '\n').trim();
}

function clipField(value, max) {
  return String(value == null ? '' : value).replace(/\r\n/g, '\n').trim().slice(0, max);
}

function sanitizePdfFilenamePart(value) {
  return String(value || 'dokument')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 80) || 'Strafbescheid';
}

function normalizeStrafbescheidTemplate(row) {
  const source = row || {};
  return {
    authority_name: clipField(source.authority_name, TEMPLATE_LIMITS.authority_name),
    department: clipField(source.department, TEMPLATE_LIMITS.department),
    document_title: clipField(source.document_title, TEMPLATE_LIMITS.document_title) || DEFAULT_TEMPLATE.document_title,
    letterhead: clipField(source.letterhead, TEMPLATE_LIMITS.letterhead),
    intro_text: clipField(source.intro_text, TEMPLATE_LIMITS.intro_text),
    closing_text: clipField(source.closing_text, TEMPLATE_LIMITS.closing_text) || DEFAULT_TEMPLATE.closing_text,
    issuer_label: clipField(source.issuer_label, TEMPLATE_LIMITS.issuer_label) || DEFAULT_TEMPLATE.issuer_label,
    recipient_label: clipField(source.recipient_label, TEMPLATE_LIMITS.recipient_label) || DEFAULT_TEMPLATE.recipient_label,
    stamp_label: clipField(source.stamp_label, TEMPLATE_LIMITS.stamp_label) || DEFAULT_TEMPLATE.stamp_label
  };
}

function applyTemplatePlaceholders(text, vars) {
  return String(text || '').replace(/\{\{\s*([a-z0-9_]+)\s*\}\}/gi, (match, key) => {
    const value = vars[String(key || '').toLowerCase()];
    return value == null ? '' : String(value);
  });
}

function templatePlaceholderVars(data, template) {
  return {
    forum: data.projectName || '',
    behoerde: template.authority_name || data.projectName || '',
    abteilung: template.department || '',
    aktenzeichen: data.aktenzeichen || '',
    ic_name: data.icName || '',
    account: data.accountName || '',
    titel: data.title || '',
    betrag: data.meta || '',
    datum: data.issuedAtLabel || '',
    beamter: data.authorName || ''
  };
}

function resolveStrafbescheidTemplate(rawTemplate, data) {
  const template = normalizeStrafbescheidTemplate(rawTemplate);
  const vars = templatePlaceholderVars(data, template);
  const apply = value => applyTemplatePlaceholders(value, vars);
  return {
    authority_name: apply(template.authority_name) || data.projectName || 'Behörde',
    department: apply(template.department),
    document_title: apply(template.document_title) || 'STRAFBESCHEID',
    letterhead: apply(template.letterhead),
    intro_text: apply(template.intro_text),
    closing_text: apply(template.closing_text),
    issuer_label: apply(template.issuer_label),
    recipient_label: apply(template.recipient_label),
    stamp_label: apply(template.stamp_label)
  };
}

function drawKeyValue(doc, label, value, x, width) {
  const startY = doc.y;
  doc.font('Times-Bold').fontSize(10).fillColor('#4b5563').text(label, x, startY, { width: 150 });
  doc.font('Times-Roman').fontSize(11).fillColor('#111827').text(safeText(value), x + 160, startY, { width: width - 160 });
  doc.moveDown(0.35);
}

function drawLockedDisclaimer(doc) {
  const savedY = doc.y;
  const left = doc.page.margins.left;
  const width = doc.page.width - doc.page.margins.left - doc.page.margins.right;
  const boxHeight = 78;
  const top = doc.page.height - 36 - boxHeight;
  doc.save();
  doc.lineWidth(1.2).fillColor('#fff7ed').strokeColor('#9a3412')
    .rect(left, top, width, boxHeight).fillAndStroke();
  doc.fillColor('#7c2d12').font('Times-Bold').fontSize(8)
    .text(RP_DISCLAIMER_HEADLINE, left + 8, top + 7, { width: width - 16, align: 'center' });
  doc.font('Times-Roman').fontSize(7.4)
    .text(RP_DISCLAIMER_BODY, left + 8, top + 22, {
      width: width - 16,
      align: 'center',
      lineGap: 1.1
    });
  doc.restore();
  doc.y = savedY;
}

function buildStrafbescheidPdfBuffer(data) {
  return new Promise((resolve, reject) => {
    const template = resolveStrafbescheidTemplate(data.template, data);
    const doc = new PDFDocument({
      size: 'A4',
      margin: { top: 48, left: 48, right: 48, bottom: 128 },
      info: {
        Title: `${template.document_title} ${data.aktenzeichen || ''}`.trim(),
        Author: data.projectName || 'RP Forum',
        Subject: `${RP_DISCLAIMER_HEADLINE}. ${RP_DISCLAIMER_BODY}`,
        Keywords: 'Roleplay, RP, kein amtlicher Bescheid',
        Creator: 'RP Forum'
      }
    });
    const chunks = [];
    doc.on('data', chunk => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);
    drawLockedDisclaimer(doc);
    doc.on('pageAdded', () => drawLockedDisclaimer(doc));

    const pageWidth = doc.page.width - doc.page.margins.left - doc.page.margins.right;
    const left = doc.page.margins.left;

    doc.rect(left, 42, pageWidth, 3).fill('#111827');
    doc.moveDown(0.8);
    doc.font('Times-Bold').fontSize(10).fillColor('#6b7280')
      .text(String(template.authority_name || 'Behörde').toUpperCase(), { characterSpacing: 1.2 });
    if (template.department) {
      doc.moveDown(0.1);
      doc.font('Times-Roman').fontSize(10).fillColor('#4b5563').text(template.department);
    }
    if (template.letterhead) {
      doc.moveDown(0.15);
      doc.font('Times-Roman').fontSize(9).fillColor('#4b5563').text(template.letterhead, { width: pageWidth * 0.62 });
    }
    doc.moveDown(0.25);
    doc.font('Times-Bold').fontSize(22).fillColor('#111827').text(template.document_title);
    doc.font('Times-Roman').fontSize(10).fillColor('#4b5563')
      .text(`${safeText(data.entryTypeLabel, 'Strafe')} · Status: ${data.statusLabel || 'offen / aktiv'}`);

    const boxTop = doc.y + 8;
    doc.save();
    doc.lineWidth(1).strokeColor('#111827').rect(left + pageWidth - 210, boxTop, 210, 58).stroke();
    doc.restore();
    doc.font('Times-Bold').fontSize(9).fillColor('#111827')
      .text('Aktenzeichen', left + pageWidth - 200, boxTop + 8, { width: 190 });
    doc.font('Times-Roman').fontSize(10)
      .text(safeText(data.aktenzeichen), left + pageWidth - 200, boxTop + 20, { width: 190 });
    doc.font('Times-Bold').fontSize(9)
      .text('Ausgestellt', left + pageWidth - 200, boxTop + 34, { width: 190 });
    doc.font('Times-Roman').fontSize(10)
      .text(safeText(data.issuedAtLabel), left + pageWidth - 200, boxTop + 46, { width: 190 });

    doc.y = Math.max(boxTop + 72, doc.y + 8);
    doc.moveTo(left, doc.y).lineTo(left + pageWidth, doc.y).strokeColor('#9ca3af').stroke();
    doc.moveDown(0.8);

    if (template.intro_text) {
      doc.font('Times-Roman').fontSize(11).fillColor('#111827')
        .text(template.intro_text, { width: pageWidth, lineGap: 2 });
      doc.moveDown(0.7);
    }

    doc.font('Times-Bold').fontSize(12).fillColor('#111827').text('BETROFFENE PERSON');
    doc.moveDown(0.3);
    drawKeyValue(doc, 'IC-Name', data.icName, left, pageWidth);
    drawKeyValue(doc, 'Geburtsdatum', data.birthdate, left, pageWidth);
    drawKeyValue(doc, 'Forum-Account', data.accountName, left, pageWidth);

    doc.moveDown(0.5);
    doc.font('Times-Bold').fontSize(12).fillColor('#111827').text('TATVORWURF / MASSNAHME');
    doc.moveDown(0.35);
    const offenseTop = doc.y;
    doc.font('Times-Bold').fontSize(13).fillColor('#111827').text(safeText(data.title, 'Ohne Titel'), left + 10, offenseTop + 4, { width: pageWidth - 20 });
    if (data.meta) {
      doc.moveDown(0.2);
      doc.font('Times-Bold').fontSize(11).text(`Details / Betrag: ${data.meta}`, { width: pageWidth - 20, indent: 10 });
    }
    doc.moveDown(0.25);
    doc.font('Times-Roman').fontSize(11)
      .text(multiline(data.body) || 'Keine weitere Beschreibung hinterlegt.', {
        width: pageWidth - 20,
        indent: 10,
        align: 'left'
      });
    doc.moveDown(0.6);

    if (data.attachmentCount > 0) {
      doc.font('Times-Bold').fontSize(12).text('ANLAGEN / BEWEISMITTEL');
      doc.font('Times-Roman').fontSize(10).fillColor('#4b5563')
        .text(`${data.attachmentCount} Bild(er) liegen in der Akte vor. Dieses PDF enthält den Bescheidtext zum direkten Versand.`);
      doc.fillColor('#111827');
      doc.moveDown(0.5);
    }

    if (template.closing_text) {
      doc.font('Times-Roman').fontSize(10).fillColor('#111827')
        .text(template.closing_text, { width: pageWidth, lineGap: 2 });
      doc.moveDown(0.8);
    }

    doc.moveDown(1);
    const sigY = doc.y;
    const colW = (pageWidth - 24) / 2;
    doc.moveTo(left, sigY).lineTo(left + colW, sigY).strokeColor('#111827').stroke();
    doc.moveTo(left + colW + 24, sigY).lineTo(left + pageWidth, sigY).stroke();
    doc.font('Times-Roman').fontSize(10).fillColor('#111827')
      .text(template.issuer_label, left, sigY + 8, { width: colW })
      .text(safeText(data.authorName), left, sigY + 22, { width: colW });
    doc.text(template.recipient_label, left + colW + 24, sigY + 8, { width: colW })
      .text('Unterschrift Betroffene/r', left + colW + 24, sigY + 22, { width: colW });

    doc.font('Times-Bold').fontSize(8).fillColor('#9a3412')
      .text(`${template.stamp_label} · Dokument-ID ${safeText(data.aktenzeichen)} · Akte #${data.akteId || '—'}, Eintrag #${data.entryId || '—'}`,
        left, doc.page.height - 128 - 18, { width: pageWidth, align: 'left' });

    doc.end();
  });
}

function strafbescheidDownloadName(aktenzeichen) {
  return `Strafbescheid-${sanitizePdfFilenamePart(aktenzeichen)}.pdf`;
}

module.exports = {
  buildStrafbescheidPdfBuffer,
  strafbescheidDownloadName,
  normalizeStrafbescheidTemplate,
  resolveStrafbescheidTemplate,
  applyTemplatePlaceholders,
  DEFAULT_TEMPLATE,
  TEMPLATE_LIMITS,
  TEMPLATE_PLACEHOLDERS,
  RP_DISCLAIMER_HEADLINE,
  RP_DISCLAIMER_BODY
};
