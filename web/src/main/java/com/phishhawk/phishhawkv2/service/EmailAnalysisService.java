package com.phishhawk.phishhawkv2.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.phishhawk.phishhawkv2.ai.AiClient;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;

/** Checks what the browser sent, then hands it to the analysis engine unchanged. */
@Service
public class EmailAnalysisService {

    private final AiClient aiClient;
    private final int maxChars;

    public EmailAnalysisService(AiClient aiClient, @Value("${phishhawk.max-content-chars}") int maxChars) {
        this.aiClient = aiClient;
        this.maxChars = maxChars;
    }

    /** The engine gets the original bytes: attachments, QR codes and link targets are evidence too. */
    public AnalysisResponse analyzeFile(MultipartFile file, boolean online) {
        if (file == null || file.isEmpty()) {
            throw new InvalidInputException("No file was provided, or the file is empty.");
        }
        byte[] bytes;
        try {
            bytes = file.getBytes();
        } catch (IOException e) {
            throw new InvalidInputException("The uploaded file could not be read.");
        }
        String name = file.getOriginalFilename() == null ? "uploaded file" : file.getOriginalFilename();
        JsonNode analysis = aiClient.analyzeFile(name, bytes, online);
        return new AnalysisResponse(name, analysis.path("input_type").asText("text"), bytes.length, analysis);
    }

    public AnalysisResponse analyzeContent(String content, boolean online) {
        if (content == null || content.isBlank()) {
            throw new InvalidInputException("There is no text to analyse.");
        }
        if (content.length() > maxChars) {
            throw new InvalidInputException("That is too large to paste. Save the email as a file and upload it instead.");
        }
        return new AnalysisResponse("pasted text", "text", content.length(), aiClient.analyze(content, online));
    }
}
