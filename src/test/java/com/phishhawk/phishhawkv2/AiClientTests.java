package com.phishhawk.phishhawkv2;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.phishhawk.phishhawkv2.ai.AiClient;
import com.phishhawk.phishhawkv2.ai.AiUnavailableException;
import com.phishhawk.phishhawkv2.service.InvalidInputException;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Runs the client against a real local HTTP server standing in for the Python engine. */
class AiClientTests {

    private final AtomicReference<String> uri = new AtomicReference<>();
    private final AtomicReference<byte[]> body = new AtomicReference<>();
    private HttpServer engine;
    private int status = 200;
    private String reply = "{\"verdict\":\"safe\"}";

    @BeforeEach
    void start() throws Exception {
        engine = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        engine.createContext("/", exchange -> {
            uri.set(exchange.getRequestURI().toString());
            body.set(exchange.getRequestBody().readAllBytes());
            byte[] out = reply.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        engine.start();
    }

    @AfterEach
    void stop() {
        engine.stop(0);
    }

    private AiClient client() {
        return new AiClient(RestClient.builder(), new ObjectMapper(), "http://127.0.0.1:" + engine.getAddress().getPort(),
                Duration.ofSeconds(2), Duration.ofSeconds(5));
    }

    @Test
    void fileBytesAndAwkwardNamesArriveIntact() {
        byte[] bytes = {0, 1, (byte) 0xFF, 10};
        assertEquals("safe", client().analyzeFile("a & b=1 ü.eml", bytes, false).get("verdict").asText());
        assertArrayEquals(bytes, body.get());
        assertEquals("/analyze/file?filename=a%20%26%20b%3D1%20%C3%BC.eml&online=false", uri.get());
    }

    @Test
    void theEnginesReasonForRejectingAFileReachesTheUser() {
        status = 400;
        reply = "{\"detail\":\"That PDF is password protected.\"}";
        InvalidInputException e = assertThrows(InvalidInputException.class, () -> client().analyzeFile("a.pdf", new byte[]{1}, false));
        assertEquals("That PDF is password protected.", e.getMessage());
    }

    @Test
    void crashesAndOutagesAreReportedAsUnavailable() {
        status = 500;
        assertThrows(AiUnavailableException.class, () -> client().analyze("x", false));
        AiClient client = client();
        engine.stop(0);
        assertThrows(AiUnavailableException.class, () -> client.analyze("x", false));
        assertNull(client.health());
    }
}
