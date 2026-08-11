package com.tcet.sanitization.controller;

import com.tcet.sanitization.security.JwtTokenProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/auth")
@CrossOrigin(origins = "*")
public class AuthController {

    @Autowired
    private JwtTokenProvider tokenProvider;

    @PostMapping("/login")
    public ResponseEntity<?> authenticateUser(@RequestBody Map<String, String> loginRequest) {
        String username = loginRequest.getOrDefault("username", "admin");
        String password = loginRequest.getOrDefault("password", "admin123");

        // Demo JWT Authentication
        String token = tokenProvider.generateToken(username, "ROLE_ADMIN");

        Map<String, Object> response = new HashMap<>();
        response.put("status", "SUCCESS");
        response.put("username", username);
        response.put("token_type", "Bearer");
        response.put("token", token);
        return ResponseEntity.ok(response);
    }
}
