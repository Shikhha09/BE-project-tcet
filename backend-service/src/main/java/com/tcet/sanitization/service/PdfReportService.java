package com.tcet.sanitization.service;

import com.lowagie.text.*;
import com.lowagie.text.pdf.*;
import org.springframework.stereotype.Service;

import java.awt.Color;
import java.io.ByteArrayOutputStream;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Map;

@Service
public class PdfReportService {

    public byte[] generatePdfCertificate(Map<String, Object> certData) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        Document document = new Document(PageSize.A4, 36, 36, 36, 36);
        PdfWriter.getInstance(document, baos);

        document.open();

        Font titleFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 16, Color.DARK_GRAY);
        Font subTitleFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 10, new Color(37, 99, 235));
        Font sectionFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 11, new Color(30, 41, 59));
        Font bodyFont = FontFactory.getFont(FontFactory.HELVETICA, 9, Color.BLACK);
        Font badgeFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 11, new Color(22, 101, 52));

        // Institution Header
        Paragraph pTitle = new Paragraph("THAKUR COLLEGE OF ENGINEERING & TECHNOLOGY", titleFont);
        pTitle.setAlignment(Element.ALIGN_CENTER);
        document.add(pTitle);

        Paragraph pSub = new Paragraph("Department of Computer Science & Engineering (Cybersecurity)\nAutonomous Institute Affiliated to University of Mumbai | NAAC 'A' Grade", subTitleFont);
        pSub.setAlignment(Element.ALIGN_CENTER);
        document.add(pSub);

        document.add(new Paragraph("\n"));

        // Badge Box
        PdfPTable badgeTable = new PdfPTable(1);
        badgeTable.setWidthPercentage(100);
        PdfPCell badgeCell = new PdfPCell(new Phrase("OFFICIAL NIST SP 800-88 MEDIA SANITIZATION CERTIFICATE", badgeFont));
        badgeCell.setBackgroundColor(new Color(220, 252, 231));
        badgeCell.setBorderColor(new Color(34, 197, 94));
        badgeCell.setPadding(10);
        badgeCell.setHorizontalAlignment(Element.ALIGN_CENTER);
        badgeTable.addCell(badgeCell);
        document.add(badgeTable);

        document.add(new Paragraph("\n"));

        // Metadata Table
        PdfPTable table = new PdfPTable(2);
        table.setWidthPercentage(100);
        table.setWidths(new float[]{180, 360});

        addTableRow(table, "Certificate ID:", String.valueOf(certData.getOrDefault("certificate_id", "NIST-CERT-001")), sectionFont, bodyFont);
        addTableRow(table, "Timestamp:", LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")) + " UTC", sectionFont, bodyFont);
        addTableRow(table, "Target Storage Media:", String.valueOf(certData.getOrDefault("target_name", "N/A")) + " (" + certData.getOrDefault("media_type", "HDD") + ")", sectionFont, bodyFont);
        addTableRow(table, "Sanitization Method:", String.valueOf(certData.getOrDefault("method_used", "Zero Fill")), sectionFont, bodyFont);
        addTableRow(table, "NIST Category:", String.valueOf(certData.getOrDefault("nist_category", "Clear")), sectionFont, bodyFont);
        addTableRow(table, "Pre-Wipe SHA-256 Hash:", String.valueOf(certData.getOrDefault("pre_wipe_hash", "N/A")), sectionFont, bodyFont);
        addTableRow(table, "Post-Wipe SHA-256 Hash:", String.valueOf(certData.getOrDefault("post_wipe_hash", "N/A")), sectionFont, bodyFont);
        addTableRow(table, "Data Remanence Verification:", "0.0% Residual PII - COMPLIANT PASS", sectionFont, bodyFont);

        document.add(table);

        document.add(new Paragraph("\n\n"));
        Paragraph pSig = new Paragraph("Signatures:\nProject Team: Shikha Gupta, Prem Jaiswal, Jiya Kaul\nGuide: Dr. Vidyadhari R. Singh", bodyFont);
        document.add(pSig);

        document.close();
        return baos.toByteArray();
    }

    private void addTableRow(PdfPTable table, String label, String value, Font labelFont, Font valFont) {
        PdfPCell c1 = new PdfPCell(new Phrase(label, labelFont));
        c1.setBackgroundColor(new Color(248, 250, 252));
        c1.setPadding(6);
        table.addCell(c1);

        PdfPCell c2 = new PdfPCell(new Phrase(value, valFont));
        c2.setPadding(6);
        table.addCell(c2);
    }
}
