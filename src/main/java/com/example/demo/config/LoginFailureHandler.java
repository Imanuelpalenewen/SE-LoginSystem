package com.example.demo.config;

import com.example.demo.model.LoginLog;
import com.example.demo.model.LoginStatus;
import com.example.demo.model.User;
import com.example.demo.repository.LoginLogRepository;
import com.example.demo.repository.UserRepository;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.Optional;

/**
 * Handles post-login failure:
 *  1. Increments loginAttempts on the User (if the username exists)
 *  2. Locks the account automatically when loginAttempts reaches MAX_ATTEMPTS
 *  3. Saves a FAILED entry to the login_logs audit table
 *  4. Redirects back to /login?error=true
 *
 * This is wired into SecurityConfig via .failureHandler(loginFailureHandler),
 * replacing the simpler .failureUrl("/login?error=true").
 *
 * Phase 3: implements the missing brute-force protection behavior for loginAttempts
 *          and accountLocked fields that already exist in the User entity.
 * Phase 7: also persists a FAILED LoginLog entry for the admin audit trail.
 *
 * Pressman Ch. 27 — Security Engineering (brute-force mitigation, audit trails).
 */
@Component
@RequiredArgsConstructor
public class LoginFailureHandler implements AuthenticationFailureHandler {

    private static final Logger log = LoggerFactory.getLogger(LoginFailureHandler.class);

    /** Number of consecutive failures before an account is locked. */
    private static final int MAX_ATTEMPTS = 5;

    private final UserRepository userRepository;
    private final LoginLogRepository loginLogRepository;

    /**
     * Called automatically by Spring Security after a failed authentication attempt.
     *
     * @param exception the exception thrown by the authentication provider,
     *                  e.g. BadCredentialsException, LockedException
     */
    @Override
    @Transactional
    public void onAuthenticationFailure(HttpServletRequest request,
                                        HttpServletResponse response,
                                        AuthenticationException exception) throws IOException, ServletException {

        String username = request.getParameter("username");
        Optional<User> userOpt = userRepository.findByUsername(username != null ? username : "");

        // ── Update Security Metadata on the User ─────────────────────────────
        userOpt.ifPresent(user -> {
            int attempts = user.getLoginAttempts() + 1;
            user.setLoginAttempts(attempts);

            if (attempts >= MAX_ATTEMPTS && !user.isAccountLocked()) {
                user.setAccountLocked(true);
                log.warn("Account '{}' has been locked after {} failed login attempts.", username, attempts);
            } else {
                log.warn("Failed login attempt #{} for user '{}'.", attempts, username);
            }

            userRepository.save(user);
        });

        // ── Audit Log — FAILED ───────────────────────────────────────────────
        LoginLog entry = new LoginLog();
        entry.setUserId(userOpt.map(User::getId).orElse(null));
        entry.setUsername(username != null ? username : "(unknown)");
        entry.setTimestamp(LocalDateTime.now());
        entry.setStatus(LoginStatus.FAILED);
        entry.setIpAddress(request.getRemoteAddr());
        entry.setFailureReason(exception.getMessage());
        loginLogRepository.save(entry);

        // Redirect back to login form with error flag
        response.sendRedirect(request.getContextPath() + "/login?error=true");
    }
}
