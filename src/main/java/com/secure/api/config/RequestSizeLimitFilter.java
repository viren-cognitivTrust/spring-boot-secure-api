package com.secure.api.config;

import jakarta.servlet.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import java.io.IOException;
import java.util.Set;

@Component
public class RequestSizeLimitFilter implements Filter {

    private static final long MAX_REQUEST_SIZE = 1048576;
    private static final Set<String> ALLOWED_CONTENT_TYPES = Set.of(
            "application/json",
            "application/json;charset=utf-8",
            "application/json;charset=UTF-8"
    );

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest httpRequest = (HttpServletRequest) request;
        HttpServletResponse httpResponse = (HttpServletResponse) response;

        String method = httpRequest.getMethod();
        if ("POST".equals(method) || "PUT".equals(method) || "PATCH".equals(method)) {
            long contentLength = httpRequest.getContentLengthLong();
            if (contentLength > MAX_REQUEST_SIZE) {
                httpResponse.setStatus(HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE);
                httpResponse.setContentType("application/json");
                httpResponse.getWriter().write("{\"error\":\"Request size exceeds limit\"}");
                return;
            }

            String contentType = httpRequest.getContentType();
            if (contentType != null) {
                contentType = contentType.toLowerCase().trim();
                if (!ALLOWED_CONTENT_TYPES.contains(contentType)) {
                    httpResponse.setStatus(HttpServletResponse.SC_UNSUPPORTED_MEDIA_TYPE);
                    httpResponse.setContentType("application/json");
                    httpResponse.getWriter().write("{\"error\":\"Unsupported content type\"}");
                    return;
                }
            }
        }

        chain.doFilter(request, response);
    }
}

