package com.tcet.sanitization.controller;

import com.tcet.sanitization.service.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;

import java.io.File;
import java.nio.file.Files;
import java.util.*;

@RestController
@RequestMapping("/api/v1/sanitization")
@CrossOrigin(origins = "*")
public class SanitizationController {

    @Autowired
    private AIServiceClient aiServiceClient;

    @Autowired
    private SanitizationEngineService sanitizationEngineService;

    @Autowired
    private VerificationService verificationService;

    @Autowired
    private PdfReportService pdfReportService;

    private static final String SAMPLE_DIR = "sample_data";
    private static final String TEMP_DIR = "temp_sandbox";
    private static final Map<String, Map<String, Object>> activeSessions = new HashMap<>();

    @GetMapping("/targets")
    public ResponseEntity<?> getTargets() {
        List<Map<String, Object>> targets = new ArrayList<>();

        Map<String, Object> t1 = new HashMap<>();
        t1.put("name", "confidential_pii_financial.txt");
        t1.put("type", "High Risk PII / Financial Document");
        t1.put("media_type", "HDD");
        t1.put("path", new File(SAMPLE_DIR, "confidential_pii_financial.txt").getAbsolutePath());
        t1.put("size", "1.2 KB");
        targets.add(t1);

        Map<String, Object> t2 = new HashMap<>();
        t2.put("name", "public_document.txt");
        t2.put("type", "Public / Low Risk Document");
        t2.put("media_type", "USB");
        t2.put("path", new File(SAMPLE_DIR, "public_document.txt").getAbsolutePath());
        t2.put("size", "0.5 KB");
        targets.add(t2);

        Map<String, Object> t3 = new HashMap<>();
        t3.put("name", "encrypted_volume.img");
        t3.put("type", "Encrypted LUKS/AES Volume");
        t3.put("media_type", "ENCRYPTED_VOLUME");
        t3.put("path", new File(SAMPLE_DIR, "encrypted_volume.img").getAbsolutePath());
        t3.put("size", "16.4 KB");
        targets.add(t3);

        Map<String, Object> res = new HashMap<>();
        res.put("status", "SUCCESS");
        res.put("targets", targets);
        return ResponseEntity.ok(res);
    }

    @PostMapping("/scan")
    public ResponseEntity<?> scanTarget(@RequestBody Map<String, String> body) {
        String targetPath = body.get("target_path");
        String mediaType = body.getOrDefault("media_type", "HDD");

        File file = new File(targetPath);
        if (!file.exists()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "Target file not found"));
        }

        try {
            // Make working copy in temp_sandbox
            File sandboxDir = new File(TEMP_DIR);
            if (!sandboxDir.exists()) sandboxDir.mkdirs();

            String sessionId = "sess_" + UUID.randomUUID().toString().substring(0, 8);
            File workingFile = new File(sandboxDir, "working_" + sessionId + "_" + file.getName());
            Files.copy(file.toPath(), workingFile.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);

            String content = Files.readString(workingFile.toPath());
            String preWipeHash = verificationService.calculateSHA256(workingFile);
            Map<String, Object> hexPreview = verificationService.inspectHex(workingFile, 0, 256);

            // Call FastAPI Python AI Service
            Map<String, Object> aiScanResponse = aiServiceClient.scanContentWithAI(content, mediaType, file.getName());

            Map<String, Object> sessionData = new HashMap<>();
            sessionData.put("session_id", sessionId);
            sessionData.put("original_name", file.getName());
            sessionData.put("working_path", workingFile.getAbsolutePath());
            sessionData.put("media_type", mediaType);
            sessionData.put("pre_wipe_hash", preWipeHash);
            sessionData.put("ai_response", aiScanResponse);
            activeSessions.put(sessionId, sessionData);

            Map<String, Object> response = new HashMap<>();
            response.put("status", "SUCCESS");
            response.put("session_id", sessionId);
            response.put("target_name", file.getName());
            response.put("media_type", mediaType);
            response.put("pre_wipe_hash", preWipeHash);
            response.put("ai_scan", aiScanResponse);
            response.put("hex_preview", hexPreview);
            return ResponseEntity.ok(response);

        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", e.getMessage()));
        }
    }

    @PostMapping("/execute")
    public ResponseEntity<?> executeSanitization(@RequestBody Map<String, String> body) {
        String sessionId = body.get("session_id");
        String methodChosen = body.get("method");

        if (!activeSessions.containsKey(sessionId)) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "Session not found"));
        }

        Map<String, Object> session = activeSessions.get(sessionId);
        File workingFile = new File((String) session.get("working_path"));

        try {
            Map<String, Object> execResult;
            if ("DoD 5220.22-M".equals(methodChosen)) {
                execResult = sanitizationEngineService.executeDoD522022M(workingFile);
            } else if ("Cryptographic Erase".equals(methodChosen)) {
                execResult = sanitizationEngineService.executeCryptographicErase(workingFile);
            } else {
                execResult = sanitizationEngineService.executeZeroFill(workingFile);
            }

            String postWipeHash = verificationService.calculateSHA256(workingFile);
            Map<String, Object> postHex = verificationService.inspectHex(workingFile, 0, 256);

            String certId = "NIST-CERT-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase();
            session.put("certificate_id", certId);
            session.put("post_wipe_hash", postWipeHash);
            session.put("method_used", methodChosen);
            session.put("nist_category", execResult.get("nist_category"));

            Map<String, Object> response = new HashMap<>();
            response.put("status", "SUCCESS");
            response.put("session_id", sessionId);
            response.put("certificate_id", certId);
            response.put("execution", execResult);
            response.put("pre_wipe_hash", session.get("pre_wipe_hash"));
            response.put("post_wipe_hash", postWipeHash);
            response.put("post_wipe_hex", postHex);
            response.put("pdf_download_url", "/api/v1/sanitization/certificate/" + certId);
            return ResponseEntity.ok(response);

        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", e.getMessage()));
        }
    }

    @GetMapping("/certificate/{certId}")
    public ResponseEntity<byte[]> downloadCertificate(@PathVariable String certId) {
        try {
            Map<String, Object> certData = new HashMap<>();
            certData.put("certificate_id", certId);
            certData.put("target_name", "Sanitized_Storage_Media");
            certData.put("method_used", "DoD 5220.22-M");
            certData.put("nist_category", "Clear (Enhanced)");

            byte[] pdfBytes = pdfReportService.generatePdfCertificate(certData);

            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_PDF);
            headers.setContentDispositionFormData("attachment", "NIST_SP_800_88_Certificate_" + certId + ".pdf");
            return new ResponseEntity<>(pdfBytes, headers, HttpStatus.OK);

        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }
}
