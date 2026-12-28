package com.phishhawk.phishhawkv2.service;

/** The upload or pasted text cannot be analysed (empty, too large, unsupported format). */
public class InvalidInputException extends RuntimeException {
    public InvalidInputException(String message) {
        super(message);
    }
}
