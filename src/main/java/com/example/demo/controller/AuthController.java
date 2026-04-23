package com.example.demo.controller;

import com.example.demo.exception.UserAlreadyExistsException;
import com.example.demo.dto.RegistrationRequest;
import com.example.demo.model.PasswordResetToken;
import com.example.demo.model.User;
import com.example.demo.repository.LoginLogRepository;
import com.example.demo.repository.PasswordResetTokenRepository;
import com.example.demo.repository.UserRepository;
import com.example.demo.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Controller;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.time.LocalDateTime;
import java.util.Optional;
import java.util.UUID;

/**
 * Web controller for all authentication-related pages.
 *
 * Design Patterns (Pressman Ch. 12 & 13):
 *  - MVC Controller  : handles HTTP requests, delegates business logic to AuthService
 *  - PRG Pattern     : POST /register → Redirect → GET /login (prevents double submit)
 *  - DRY Principle   : isAlreadyAuthenticated() extracts repeated auth check (Phase 1)
 *
 * Phase 7: dashboard() now differentiates ROLE_ADMIN from ROLE_USER.
 *  - ADMIN: receives the full loginLogs list for the audit table
 *  - USER:  receives only their own profile data + tech stack info
 *
 * NOTE: POST /login is NOT handled here — Spring Security's filter chain intercepts it
 *       before it reaches any controller. LoginSuccessHandler handles post-login logic.
 */
@Controller
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final LoginLogRepository loginLogRepository;
    private final UserRepository userRepository;
    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private final PasswordEncoder passwordEncoder;

    @Value("${security.lockout.minutes:5}")
    private long lockoutMinutes;

    @Value("${security.password-reset.token-expiration-minutes:60}")
    private long resetTokenExpirationMinutes;

    // ── Helper ───────────────────────────────────────────────────────────────

    /**
     * Returns true if the current HTTP request has a fully authenticated user.
     * Used to prevent logged-in users from accessing /login and /register.
     *
     * Phase 1: extracted duplicate authentication check into a single private method.
     */
    private boolean isAlreadyAuthenticated() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth != null
                && auth.isAuthenticated()
                && !(auth.getPrincipal() instanceof String principal && principal.equals("anonymousUser"));
    }

    // ── Routes ───────────────────────────────────────────────────────────────

    /**
     * Home page — sends authenticated users to their dashboard,
     * and unauthenticated users directly to the login page.
     *
     * Phase 1 fix: was always redirecting to /register, causing a confusing
     * redirect loop (/ → /register → /dashboard) for already-logged-in users.
     */
    @GetMapping("/")
    public String home() {
        if (isAlreadyAuthenticated()) {
            return "redirect:/dashboard";
        }
        return "redirect:/login";
    }

    /**
     * Login page — shows the login form.
     * Authenticated users are redirected to the dashboard automatically.
     *
     * Exception: if the ?logout parameter is present the user just logged out,
     * so we show them the login page even if the session lingers briefly.
     */
    @GetMapping("/login")
    public String loginPage(@RequestParam(value = "error", required = false) String error,
                            @RequestParam(value = "logout", required = false) String logout,
                            Model model) {

        // Allow the page to render after logout to display the success message
        if (logout == null && isAlreadyAuthenticated()) {
            return "redirect:/dashboard";
        }

        if (error != null) {
            if ("locked".equals(error)) {
                model.addAttribute("error",
                    "Akun Anda dikunci selama " + lockoutMinutes +
                    " menit karena salah memasukkan password sebanyak 5 kali.");
            } else if ("role_mismatch".equals(error)) {
                model.addAttribute("error",
                    "Role mismatch! The selected role does not match this account. Please choose the correct role.");
            } else {
                model.addAttribute("error", "Invalid username or password. Please try again.");
            }
        }
        if (logout != null) {
            model.addAttribute("message", "You have been logged out successfully.");
        }
        return "login";
    }

    @GetMapping("/forgot-password")
    public String forgotPasswordPage(Model model) {
        if (isAlreadyAuthenticated()) {
            return "redirect:/dashboard";
        }
        return "forgot-password";
    }

    @PostMapping("/forgot-password")
    @Transactional
    public String forgotPasswordSubmit(@RequestParam("email") String email,
                                       HttpServletRequest request,
                                       Model model) {
        String normalizedEmail = email != null ? email.trim() : "";
        Optional<User> userOpt = userRepository.findByEmail(normalizedEmail);

        if (userOpt.isPresent()) {
            User user = userOpt.get();
            passwordResetTokenRepository.deleteByUser(user);

            String tokenValue = UUID.randomUUID().toString().replace("-", "");
            PasswordResetToken token = new PasswordResetToken();
            token.setUser(user);
            token.setToken(tokenValue);
            token.setExpiresAt(LocalDateTime.now().plusMinutes(resetTokenExpirationMinutes));
            passwordResetTokenRepository.save(token);

            String appUrl = request.getScheme() + "://" + request.getServerName() + ":" + request.getServerPort();
            String resetLink = appUrl + request.getContextPath() + "/reset-password?token=" + tokenValue;

            // Simulated email delivery for local development.
            System.out.println("[RESET PASSWORD] Email tujuan: " + normalizedEmail);
            System.out.println("[RESET PASSWORD] Link reset: " + resetLink);
        }

        model.addAttribute("message",
                "Jika email terdaftar, link reset password sudah dikirim (simulasi: cek terminal).");
        return "forgot-password";
    }

    @GetMapping("/reset-password")
    public String resetPasswordPage(@RequestParam("token") String token, Model model) {
        Optional<PasswordResetToken> tokenOpt = passwordResetTokenRepository.findByToken(token);
        if (tokenOpt.isEmpty() || tokenOpt.get().isUsed() || tokenOpt.get().isExpired()) {
            model.addAttribute("error", "Token reset password tidak valid atau sudah kedaluwarsa.");
            return "reset-password";
        }

        model.addAttribute("token", token);
        return "reset-password";
    }

    @PostMapping("/reset-password")
    @Transactional
    public String resetPasswordSubmit(@RequestParam("token") String token,
                                      @RequestParam("password") String password,
                                      @RequestParam("confirmPassword") String confirmPassword,
                                      RedirectAttributes redirectAttributes,
                                      Model model) {
        if (password == null || password.length() < 6) {
            model.addAttribute("error", "Password minimal 6 karakter.");
            model.addAttribute("token", token);
            return "reset-password";
        }

        if (!password.equals(confirmPassword)) {
            model.addAttribute("error", "Konfirmasi password tidak cocok.");
            model.addAttribute("token", token);
            return "reset-password";
        }

        Optional<PasswordResetToken> tokenOpt = passwordResetTokenRepository.findByToken(token);
        if (tokenOpt.isEmpty() || tokenOpt.get().isUsed() || tokenOpt.get().isExpired()) {
            model.addAttribute("error", "Token reset password tidak valid atau sudah kedaluwarsa.");
            return "reset-password";
        }

        PasswordResetToken resetToken = tokenOpt.get();
        User user = resetToken.getUser();
        user.setPassword(passwordEncoder.encode(password));
        user.setLoginAttempts(0);
        user.setAccountLocked(false);
        user.setLockoutTime(null);
        userRepository.save(user);

        resetToken.setUsedAt(LocalDateTime.now());
        passwordResetTokenRepository.save(resetToken);

        redirectAttributes.addFlashAttribute("message", "Password berhasil direset. Silakan login.");
        return "redirect:/login";
    }

    /**
     * Register page — shows the registration form.
     * Authenticated users are redirected to the dashboard.
     */
    @GetMapping("/register")
    public String registerPage(Model model) {
        if (isAlreadyAuthenticated()) {
            return "redirect:/dashboard";
        }
        model.addAttribute("registrationRequest", new RegistrationRequest());
        return "register";
    }

    /**
     * Handle registration form submission (PRG pattern).
     * Bean Validation (@Valid) enforces format rules; business rules (duplicate check)
     * are enforced by AuthService and surfaced via UserAlreadyExistsException.
     */
    @PostMapping("/register")
    public String register(@Valid @ModelAttribute RegistrationRequest request,
                           BindingResult bindingResult,
                           RedirectAttributes redirectAttributes,
                           Model model) {

        if (bindingResult.hasErrors()) {
            return "register"; // Re-display form with validation errors
        }

        try {
            authService.register(request);
            redirectAttributes.addFlashAttribute("message", "Account created successfully! Please log in.");
            return "redirect:/login";
        } catch (UserAlreadyExistsException e) {
            model.addAttribute("error", e.getMessage());
            return "register";
        }
    }

    /**
     * Dashboard — the protected home page shown after login.
     * Spring Security ensures only authenticated users reach this endpoint.
     *
     * Phase 7 — Role-Based View:
     *  - All users see their own profile card, account status, and tech stack info
     *  - ROLE_ADMIN additionally receives the full login_logs audit table
     */
    @GetMapping("/dashboard")
    public String dashboard(@AuthenticationPrincipal UserDetails userDetails, Model model) {
        User user = authService.getUserByUsername(userDetails.getUsername());
        model.addAttribute("user", user);

        // ROLE_ADMIN: load full audit log; ROLE_USER: no extra data needed
        boolean isAdmin = userDetails.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));

        if (isAdmin) {
            model.addAttribute("loginLogs", loginLogRepository.findAllByOrderByTimestampDesc());
        }

        return "dashboard";
    }
}
