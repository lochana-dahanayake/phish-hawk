package com.phishhawk.phishhawkv2.service;

import com.fasterxml.jackson.databind.JsonNode;

/**
 * What the web UI receives.
 *
 * @param source    file name, or "pasted text"
 * @param inputType eml | msg | pdf | text
 * @param size      bytes of the uploaded file, or characters of the pasted text
 * @param analysis  the engine output: verdict, score, signals, links and sender details
 */
public record AnalysisResponse(String source, String inputType, int size, JsonNode analysis) {
}
