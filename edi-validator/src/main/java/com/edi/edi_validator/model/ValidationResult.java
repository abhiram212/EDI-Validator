package com.edi.edi_validator.model;

import java.util.ArrayList;
import java.util.List;

public class ValidationResult {
    private boolean hasErrors;
    private List<ValidationError> errors;
    private String message;

    public ValidationResult() {
        this.errors = new ArrayList<>();
        this.hasErrors = false;
        this.message = "File is valid.";
    }

    public ValidationResult(String message) {
        this.errors = new ArrayList<>();
        this.hasErrors = true;
        this.message = message;
    }

    public void addError(ValidationError error) {
        this.errors.add(error);
        this.hasErrors = true;
        this.message = "File contains errors.";
    }

    // Getters
    public boolean isHasErrors() {
        return hasErrors;
    }

    public List<ValidationError> getErrors() {
        return errors;
    }

    public String getMessage() {
        return message;
    }
}