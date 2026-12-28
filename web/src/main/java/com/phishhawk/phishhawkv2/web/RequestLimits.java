package com.phishhawk.phishhawkv2.web;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/** Keeps a small public server alive: few emails are checked at once, and one visitor cannot send unlimited requests. */
@Component
public class RequestLimits implements HandlerInterceptor, WebMvcConfigurer {

    private final int perMinute;
    private final Semaphore slots;
    private final Map<String, Integer> counts = new HashMap<>();
    private long minute;

    public RequestLimits(@Value("${phishhawk.requests-per-minute}") int perMinute,
                         @Value("${phishhawk.max-parallel}") int maxParallel) {
        this.perMinute = perMinute;
        this.slots = new Semaphore(maxParallel, true);
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(this).addPathPatterns("/api/v1/analyze/**");
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        if (perMinute > 0 && count(visitor(request)) > perMinute) {
            return refuse(response, 429, "That is a lot of emails in a short time. Wait a minute and try again.");
        }
        if (!slots.tryAcquire(30, TimeUnit.SECONDS)) {
            return refuse(response, 503, "Phish-Hawk is busy with other emails. Try again in a moment.");
        }
        return true;
    }

    @Override
    public void afterCompletion(HttpServletRequest request, HttpServletResponse response, Object handler, Exception ex) {
        slots.release();
    }

    private synchronized int count(String visitor) {
        long now = System.currentTimeMillis() / 60_000;
        if (now != minute) {
            minute = now;
            counts.clear();
        }
        return counts.merge(visitor, 1, Integer::sum);
    }

    /** Hosts put the visitor's address in this header. It can be faked, so this is a courtesy limit; the slots are the real one. */
    private static String visitor(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        return forwarded == null || forwarded.isBlank() ? request.getRemoteAddr() : forwarded.split(",")[0].trim();
    }

    private static boolean refuse(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"" + message + "\"}");
        return false;
    }
}
