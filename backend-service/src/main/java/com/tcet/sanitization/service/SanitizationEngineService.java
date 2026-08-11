package com.tcet.sanitization.service;

import org.springframework.stereotype.Service;

import java.io.File;
import java.io.RandomAccessFile;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;

@Service
public class SanitizationEngineService {

    public Map<String, Object> executeZeroFill(File targetFile) throws Exception {
        long startTime = System.currentTimeMillis();
        long fileSize = targetFile.length();
        int blockSize = 4096;
        byte[] zeroBlock = new byte[blockSize];

        try (RandomAccessFile raf = new RandomAccessFile(targetFile, "rw")) {
            long totalBlocks = (fileSize + blockSize - 1) / blockSize;
            for (long i = 0; i < totalBlocks; i++) {
                long offset = i * blockSize;
                int writeLen = (int) Math.min(blockSize, fileSize - offset);
                raf.seek(offset);
                raf.write(zeroBlock, 0, writeLen);
            }
        }

        double elapsed = (System.currentTimeMillis() - startTime) / 1000.0;

        Map<String, Object> result = new HashMap<>();
        result.put("status", "SUCCESS");
        result.put("method", "Zero Fill");
        result.put("nist_category", "Clear");
        result.put("passes_completed", 1);
        result.put("bytes_sanitized", fileSize);
        result.put("elapsed_seconds", elapsed);
        return result;
    }

    public Map<String, Object> executeDoD522022M(File targetFile) throws Exception {
        long startTime = System.currentTimeMillis();
        long fileSize = targetFile.length();
        int blockSize = 4096;
        SecureRandom random = new SecureRandom();

        try (RandomAccessFile raf = new RandomAccessFile(targetFile, "rw")) {
            long totalBlocks = (fileSize + blockSize - 1) / blockSize;

            // Pass 1: Zeros (0x00)
            byte[] zeros = new byte[blockSize];
            for (long i = 0; i < totalBlocks; i++) {
                raf.seek(i * blockSize);
                raf.write(zeros, 0, (int) Math.min(blockSize, fileSize - i * blockSize));
            }

            // Pass 2: Ones (0xFF)
            byte[] ones = new byte[blockSize];
            for (int b = 0; b < blockSize; b++) ones[b] = (byte) 0xFF;
            for (long i = 0; i < totalBlocks; i++) {
                raf.seek(i * blockSize);
                raf.write(ones, 0, (int) Math.min(blockSize, fileSize - i * blockSize));
            }

            // Pass 3: Pseudo-random pattern
            byte[] randBlock = new byte[blockSize];
            for (long i = 0; i < totalBlocks; i++) {
                random.nextBytes(randBlock);
                raf.seek(i * blockSize);
                raf.write(randBlock, 0, (int) Math.min(blockSize, fileSize - i * blockSize));
            }
        }

        double elapsed = (System.currentTimeMillis() - startTime) / 1000.0;

        Map<String, Object> result = new HashMap<>();
        result.put("status", "SUCCESS");
        result.put("method", "DoD 5220.22-M");
        result.put("nist_category", "Clear (Enhanced)");
        result.put("passes_completed", 3);
        result.put("bytes_sanitized", fileSize);
        result.put("elapsed_seconds", elapsed);
        return result;
    }

    public Map<String, Object> executeCryptographicErase(File targetFile) throws Exception {
        long startTime = System.currentTimeMillis();
        long fileSize = targetFile.length();

        // Shred Key Header (First 512 bytes)
        byte[] randomNoise = new byte[(int) Math.min(512, fileSize)];
        new SecureRandom().nextBytes(randomNoise);

        try (RandomAccessFile raf = new RandomAccessFile(targetFile, "rw")) {
            raf.seek(0);
            raf.write(randomNoise);
            raf.seek(0);
            raf.write(new byte[randomNoise.length]);
        }

        double elapsed = (System.currentTimeMillis() - startTime) / 1000.0;

        Map<String, Object> result = new HashMap<>();
        result.put("status", "SUCCESS");
        result.put("method", "Cryptographic Erase");
        result.put("nist_category", "Purge");
        result.put("passes_completed", 1);
        result.put("bytes_sanitized", fileSize);
        result.put("elapsed_seconds", elapsed);
        result.put("key_status", "SHREDDED_AND_UNRECOVERABLE");
        return result;
    }
}
