package com.tcet.sanitization;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.web.client.RestTemplate;

@SpringBootApplication
public class SanitizationApplication {

    public static void main(String[] args) {
        SpringApplication.run(SanitizationApplication.class, args);
        System.out.println("=================================================================");
        System.out.println("  TCET Spring Boot Data Sanitization Service Running on Port 8080");
        System.out.println("=================================================================");
    }

    @Bean
    public RestTemplate restTemplate() {
        return new RestTemplate();
    }
}
