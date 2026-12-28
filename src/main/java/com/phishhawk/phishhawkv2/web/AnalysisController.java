package com.phishhawk.phishhawkv2.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.phishhawk.phishhawkv2.ai.AiClient;
import com.phishhawk.phishhawkv2.service.AnalysisResponse;
import com.phishhawk.phishhawkv2.service.EmailAnalysisService;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/v1")
public class AnalysisController {

    private final EmailAnalysisService service;
    private final AiClient aiClient;

    public AnalysisController(EmailAnalysisService service, AiClient aiClient) {
        this.service = service;
        this.aiClient = aiClient;
    }

    /** Pasted email source or body, sent as plain text. */
    @PostMapping(value = "/analyze/email-content", consumes = MediaType.TEXT_PLAIN_VALUE)
    public AnalysisResponse analyzeContent(@RequestBody(required = false) String content,
                                           @RequestParam(defaultValue = "true") boolean online) {
        return service.analyzeContent(content, online);
    }

    /** Uploaded .eml / .msg / .pdf / .txt file. */
    @PostMapping(value = "/analyze/email", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public AnalysisResponse analyzeFile(@RequestParam("emailFile") MultipartFile file,
                                        @RequestParam(defaultValue = "true") boolean online) {
        return service.analyzeFile(file, online);
    }

    /** Lets the UI show whether the analysis engine is up and which reputation providers are configured. */
    @GetMapping("/status")
    public Map<String, Object> status() {
        JsonNode health = aiClient.health();
        Map<String, Object> status = new LinkedHashMap<>();
        status.put("engineOnline", health != null);
        status.put("engine", health);
        return status;
    }
}
