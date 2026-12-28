package com.phishhawk.phishhawkv2.ai;

/** The Python analysis engine is down, slow, or answered with something we cannot use. */
public class AiUnavailableException extends RuntimeException {
    public AiUnavailableException(String message, Throwable cause) {
        super(message, cause);
    }
}
