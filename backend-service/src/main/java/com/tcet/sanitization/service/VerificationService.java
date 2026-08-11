package com.tcet.sanitization.service;

import org.springframework.stereotype.Service;

import java.io.File;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.Map;

@Service
public class VerificationService {

    public String calculateSHA256(File file) {
        if (!file.exists()) return "FILE_NOT_FOUND";

        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (FileInputStream fis = new FileInputStream(file)) {
                byte[] buffer = new byte[8192];
                int bytesRead;
                while ((bytesRead = fis.read(buffer)) != -1) {
                    digest.update(buffer, 0, bytesRead);
                }
            }

            byte[] hashBytes = digest.digest();
            StringBuilder hexString = new StringBuilder();
            for (byte b : hashBytes) {
                hexString.append(String.format("%02x", b));
            }
            return hexString.toString();
        } catch (Exception e) {
            return "ERROR_COMPUTING_HASH";
        }
    }

    public Map<String, Object> inspectHex(File file, int offset, int length) {
        Map<String, Object> result = new HashMap<>();
        if (!file.exists()) {
            result.put("error", "File not found");
            return result;
        }

        try (FileInputStream fis = new FileInputStream(file)) {
            fis.skip(offset);
            byte[] bytes = new byte[length];
            int read = fis.read(bytes);

            StringBuilder hexBuilder = new StringBuilder();
            int zeroCount = 0;

            for (int i = 0; i < read; i += 16) {
                int lineLen = Math.min(16, read - i);
                hexBuilder.append(String.format("%08X  ", offset + i));

                StringBuilder asciiBuilder = new StringBuilder();
                for (int j = 0; j < 16; j++) {
                    if (j < lineLen) {
                        byte b = bytes[i + j];
                        if (b == 0) zeroCount++;
                        hexBuilder.append(String.format("%02X ", b));
                        asciiBuilder.append(b >= 32 && b <= 126 ? (char) b : '.');
                    } else {
                        hexBuilder.append("   ");
                    }
                }
                hexBuilder.append(" |").append(asciiBuilder).append("|\n");
            }

            double zeroPercent = read > 0 ? (zeroCount * 100.0) / read : 0.0;

            result.put("file_size", file.length());
            result.put("bytes_inspected", read);
            result.put("zero_byte_percent", Math.round(zeroPercent * 10.0) / 10.0);
            result.put("hex_dump", hexBuilder.toString());
            return result;

        } catch (Exception e) {
            result.put("error", e.getMessage());
            return result;
        }
    }
}
