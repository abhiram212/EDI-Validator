package com.edi.edi_validator.controller;

import java.io.IOException;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import com.edi.edi_validator.model.ValidationResult;
import com.edi.edi_validator.service.EdiValidationService;

@RestController
@RequestMapping("/api/v1/validate")
public class EdiValidatorController {

    @Autowired
    private EdiValidationService ediValidationService;

    @PostMapping("/834")
    public ResponseEntity<ValidationResult> validateEdi834File(@RequestParam("file") MultipartFile file) {
        if (file.isEmpty()) {
            return ResponseEntity.badRequest().body(new ValidationResult("File is empty."));
        }

        try {
            String ediContent = new String(file.getBytes());
            ValidationResult result = ediValidationService.validate834(ediContent);
            return ResponseEntity.ok(result);
        } catch (IOException e) {
            return ResponseEntity.status(500).body(new ValidationResult("Failed to read the file."));
        }
    }
}