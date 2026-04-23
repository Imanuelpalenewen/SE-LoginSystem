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
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.Optional;

/**
 * Handles post-login success:
 *  1. Validates the selectedRole from the login form against the actual DB role
 *  2. Updates the User's lastLogin timestamp
 *  3. Resets loginAttempts to 0
 *  4. Saves a SUCCESS entry to the login_logs audit table
 *  5. Redirects the user to /dashboard
 *
 * Phase 3+7: Added role validation — if the role selected on the login form
 * doesn't match the actual role in the database, the session is invalidated
 * and the user is sent back to /login?error=role_mismatch.
 */
@Component
@RequiredArgsConstructor
public class LoginSuccessHandler implements AuthenticationSuccessHandler {

    private static final Logger log = LoggerFactory.getLogger(LoginSuccessHandler.class);

    private final UserRepository userRepository;
    private final LoginLogRepository loginLogRepository;

    private final SimpleUrlAuthenticationSuccessHandler delegate =
            new SimpleUrlAuthenticationSuccessHandler("/dashboard");

    @Override
    @Transactional
    public void onAuthenticationSuccess(HttpServletRequest request,
                                        HttpServletResponse response,
                                        Authentication authentication) throws IOException, ServletException {

        String username = authentication.getName();
        Optional<User> userOpt = userRepository.findByUsername(username);

        // ── Role Validation ─────────────────────────────────────────────────
        // If the user explicitly selected a role on the login form, verify it
        // matches the actual role stored in the database. This prevents a USER
        // from accidentally (or deliberately) trying to log in as ADMIN.
        String selectedRole = request.getParameter("selectedRole");
        if (selectedRole != null && !selectedRole.isBlank() && userOpt.isPresent()) {
            String expectedRole = "ROLE_" + selectedRole.toUpperCase();
            String actualRole   = userOpt.get().getRole();

            if (!expectedRole.equals(actualRole)) {
                log.warn("Role mismatch for '{}': selected={}, actual={}", username, selectedRole, actualRole);
                // Clear security context and invalidate session — do NOT grant access
                SecurityContextHolder.clearContext();
                request.getSession(false).invalidate();
                response.sendRedirect(request.getContextPath() + "/login?error=role_mismatch");
                return;
            }
        }

        // ── Update User Metadata ─────────────────────────────────────────────
        userOpt.ifPresent(user -> {
            user.setLastLogin(LocalDateTime.now());
            user.setLoginAttempts(0);
            user.setAccountLocked(false);
            user.setLockoutTime(null);
            userRepository.save(user);
            log.info("User '{}' logged in successfully as {}.", username,
                     user.getRole());
        });

        // ── Audit Log — SUCCESS ──────────────────────────────────────────────
        LoginLog entry = new LoginLog();
        entry.setUserId(userOpt.map(User::getId).orElse(null));
        entry.setUsername(username);
        entry.setTimestamp(LocalDateTime.now());
        entry.setStatus(LoginStatus.SUCCESS);
        entry.setIpAddress(request.getRemoteAddr());
        entry.setFailureReason(null);
        loginLogRepository.save(entry);

        delegate.onAuthenticationSuccess(request, response, authentication);
    }
}
