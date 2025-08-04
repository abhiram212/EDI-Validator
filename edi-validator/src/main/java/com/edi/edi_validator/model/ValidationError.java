package com.edi.edi_validator.model;

public class ValidationError {
    private int lineNumber;
    private String segment;
    private String element;
    private String errorMessage;

    public ValidationError(int lineNumber, String segment, String element, String errorMessage) {
        this.lineNumber = lineNumber;
        this.segment = segment;
        this.element = element;
        this.errorMessage = errorMessage;
    }

    // Getters
    public int getLineNumber() {
        return lineNumber;
    }

    public String getSegment() {
        return segment;
    }

    public String getElement() {
        return element;
    }

    public String getErrorMessage() {
        return errorMessage;
    }
}