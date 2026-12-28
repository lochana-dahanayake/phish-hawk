package com.phishhawk.phishhawkv2;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.phishhawk.phishhawkv2.ai.AiClient;
import com.phishhawk.phishhawkv2.ai.AiUnavailableException;
import com.phishhawk.phishhawkv2.service.EmailAnalysisService;
import com.phishhawk.phishhawkv2.web.AnalysisController;
import com.phishhawk.phishhawkv2.web.RequestLimits;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.nio.charset.StandardCharsets;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class AnalysisApiTests {

    @Autowired
    private MockMvc mvc;

    @MockitoBean
    private AiClient aiClient;

    private static JsonNode verdict(String verdict, int score) throws Exception {
        return new ObjectMapper().readTree("{\"verdict\":\"" + verdict + "\",\"score\":" + score + ",\"signals\":[]}");
    }

    @Test
    void pastedContentIsSentToTheEngineAndItsVerdictReturned() throws Exception {
        when(aiClient.analyze(anyString(), anyBoolean())).thenReturn(verdict("phishing", 97));

        mvc.perform(post("/api/v1/analyze/email-content?online=false")
                        .contentType(MediaType.TEXT_PLAIN).content("Subject: verify\n\nVerify your account now"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.source").value("pasted text"))
                .andExpect(jsonPath("$.analysis.verdict").value("phishing"))
                .andExpect(jsonPath("$.analysis.score").value(97));

        verify(aiClient).analyze(contains("Verify your account now"), eq(false));
    }

    @Test
    void uploadedFileReachesTheEngineByteForByte() throws Exception {
        byte[] bytes = "From: a@example.org\nSubject: Café\n\nSee you at the café".getBytes(StandardCharsets.ISO_8859_1);
        when(aiClient.analyzeFile(anyString(), any(), anyBoolean())).thenReturn(
                new ObjectMapper().readTree("{\"verdict\":\"safe\",\"score\":3,\"input_type\":\"eml\"}"));

        mvc.perform(multipart("/api/v1/analyze/email").file(new MockMultipartFile("emailFile", "hello.eml", "message/rfc822", bytes)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.inputType").value("eml"))
                .andExpect(jsonPath("$.source").value("hello.eml"))
                .andExpect(jsonPath("$.analysis.verdict").value("safe"));

        verify(aiClient).analyzeFile("hello.eml", bytes, true);
    }

    @Test
    void emptyContentIsRejectedWithoutCallingTheEngine() throws Exception {
        mvc.perform(post("/api/v1/analyze/email-content").contentType(MediaType.TEXT_PLAIN).content("   "))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").exists());
        verifyNoInteractions(aiClient);
    }

    @Test
    void emptyFileIsRejectedWithoutCallingTheEngine() throws Exception {
        mvc.perform(multipart("/api/v1/analyze/email").file(new MockMultipartFile("emailFile", "a.eml", "message/rfc822", new byte[0])))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").exists());
        verifyNoInteractions(aiClient);
    }

    @Test
    void responsesCarryAStrictContentSecurityPolicy() throws Exception {
        mvc.perform(get("/index.html"))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Security-Policy", org.hamcrest.Matchers.containsString("default-src 'none'")));
    }

    @Test
    void engineOutageBecomesA503WithAnExplanation() throws Exception {
        when(aiClient.analyze(anyString(), anyBoolean()))
                .thenThrow(new AiUnavailableException("The analysis engine is not reachable.", null));

        mvc.perform(post("/api/v1/analyze/email-content").contentType(MediaType.TEXT_PLAIN).content("hello there"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("The analysis engine is not reachable."));
    }

    @Test
    void oneVisitorCannotSendUnlimitedRequests() throws Exception {
        MockMvc limited = MockMvcBuilders.standaloneSetup(new AnalysisController(new EmailAnalysisService(aiClient, 1000), aiClient))
                .addInterceptors(new RequestLimits(2, 1)).build();
        when(aiClient.analyze(anyString(), anyBoolean())).thenReturn(verdict("safe", 1));
        int[] expected = {200, 200, 429};   // one slot: the second only gets through because the first gave it back
        for (int code : expected) {
            limited.perform(post("/api/v1/analyze/email-content").header("X-Forwarded-For", "203.0.113.5")
                    .contentType(MediaType.TEXT_PLAIN).content("hello")).andExpect(status().is(code));
        }
        limited.perform(post("/api/v1/analyze/email-content").header("X-Forwarded-For", "203.0.113.6")
                .contentType(MediaType.TEXT_PLAIN).content("hello")).andExpect(status().isOk());
    }

    @Test
    void statusReportsWhenTheEngineIsDown() throws Exception {
        when(aiClient.health()).thenReturn(null);
        mvc.perform(get("/api/v1/status"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.engineOnline").value(false));
    }
}
