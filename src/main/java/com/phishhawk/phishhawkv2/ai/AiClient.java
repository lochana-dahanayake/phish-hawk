package com.phishhawk.phishhawkv2.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.phishhawk.phishhawkv2.service.InvalidInputException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.io.IOException;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Talks to the Python analysis engine (Phish-Hawk-AI). All detection logic lives there so that the
 * code that scores an email in production is the same code that was evaluated.
 */
@Component
public class AiClient {

    private final RestClient rest;
    private final ObjectMapper json;

    public AiClient(RestClient.Builder builder, ObjectMapper json,
                    @Value("${phishhawk.ai.base-url}") String baseUrl,
                    @Value("${phishhawk.ai.connect-timeout}") Duration connectTimeout,
                    @Value("${phishhawk.ai.read-timeout}") Duration readTimeout) {
        // HTTP/1.1: the engine's server does not speak HTTP/2, and the upgrade request can lose the body.
        HttpClient http = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(connectTimeout).build();
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(http);
        factory.setReadTimeout(readTimeout);
        this.rest = builder.baseUrl(baseUrl).requestFactory(factory).build();
        this.json = json;
    }

    /** Full analysis of raw email text. {@code online} enables third-party reputation lookups. */
    public JsonNode analyze(String content, boolean online) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("content", content);
        body.put("online", online);
        return call(() -> rest.post().uri("/analyze")
                .contentType(MediaType.APPLICATION_JSON).body(body)
                .retrieve().body(JsonNode.class));
    }

    /** Full analysis of an uploaded .eml, .msg, .pdf or .txt file. */
    public JsonNode analyzeFile(String filename, byte[] bytes, boolean online) {
        return call(() -> rest.post()
                .uri("/analyze/file?filename={name}&online={online}", filename, online)
                .contentType(MediaType.APPLICATION_OCTET_STREAM).body(bytes)
                .retrieve().body(JsonNode.class));
    }

    /** Engine health, or {@code null} when it cannot be reached. */
    public JsonNode health() {
        try {
            return rest.get().uri("/health").retrieve().body(JsonNode.class);
        } catch (RestClientException e) {
            return null;
        }
    }

    private JsonNode call(Supplier<JsonNode> request) {
        JsonNode result;
        try {
            result = request.get();
        } catch (HttpClientErrorException e) {
            throw new InvalidInputException(explanation(e));   // the engine rejected the input, and says why
        } catch (RestClientException e) {
            throw new AiUnavailableException("The analysis engine is not running, so nothing was checked. Start it with run.ps1 and try again.", e);
        }
        if (result == null || !result.hasNonNull("verdict")) {
            throw new AiUnavailableException("The analysis engine returned an unexpected response.", null);
        }
        return result;
    }

    private String explanation(HttpClientErrorException e) {
        try {
            JsonNode detail = json.readTree(e.getResponseBodyAsByteArray()).path("detail");
            if (detail.isTextual()) {
                return detail.asText();
            }
        } catch (IOException ignored) {
            // not JSON: fall through to the general message
        }
        return "That input could not be read as an email.";
    }
}
