package com.example.demo.config;

import com.example.demo.service.CustomUserDetailsService;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Spring Security Configuration
 *
 * Design Patterns (Pressman Ch. 12 & 13):
 *  - Strategy Pattern  : SecurityFilterChain is a pluggable security strategy
 *  - Builder Pattern   : HttpSecurity uses fluent DSL (method chaining)
 *  - Dependency Injection: services injected via constructor (loose coupling)
 *
 * Phase 1 : Removed /h2-console/** permit, wired LoginSuccessHandler
 * Phase 3 : Wired LoginFailureHandler — increments loginAttempts, locks accounts,
 *            saves FAILED audit log entries on each bad credential attempt
 *
 * Security features:
 *  - BCrypt password hashing (auto-salted, work-factor configurable)
 *  - CSRF protection enabled globally (Thymeleaf auto-injects tokens)
 *  - Server-side session management with JSESSIONID cookie
 *  - Session fixation protection (default: migrateSession)
 *  - Account lockout after MAX_ATTEMPTS failed logins
 */
@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final CustomUserDetailsService userDetailsService;
    private final LoginSuccessHandler loginSuccessHandler;
    private final LoginFailureHandler loginFailureHandler;

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public DaoAuthenticationProvider authenticationProvider() {
        DaoAuthenticationProvider authProvider = new DaoAuthenticationProvider(userDetailsService);
        authProvider.setPasswordEncoder(passwordEncoder());
        return authProvider;
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration authConfig) throws Exception {
        return authConfig.getAuthenticationManager();
    }

    /**
     * Security Filter Chain — defines the complete HTTP security strategy.
     *
     * Flow: HTTP Request → Security Filter Chain → Authorization Check → Controller
     *       If not authenticated → redirect to /login
     *       If authenticated     → allow access to protected resources
     */
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            // Authorization rules (Pressman Ch. 27 — Security Engineering)
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/", "/login", "/register", "/forgot-password", "/reset-password", "/css/**", "/js/**", "/images/**").permitAll()
                // NOTE: /h2-console removed — H2 is not used in this project (SQLite is used instead)
                .anyRequest().authenticated()
            )
            // Form-based authentication
            .formLogin(form -> form
                .loginPage("/login")
                .successHandler(loginSuccessHandler)   // updates lastLogin + saves SUCCESS audit log
                .failureHandler(loginFailureHandler)   // increments attempts + saves FAILED audit log
                .permitAll()
            )
            // Logout — invalidates session + removes JSESSIONID cookie
            .logout(logout -> logout
                .logoutUrl("/logout")
                .logoutSuccessUrl("/login?logout=true")
                .invalidateHttpSession(true)
                .deleteCookies("JSESSIONID")
                .permitAll()
            )
            // CSRF protection enabled globally (default — no customisation needed)
            .csrf(org.springframework.security.config.Customizer.withDefaults())
            // Clickjacking protection — allow same-origin iframe embeds
            .headers(headers -> headers
                .frameOptions(org.springframework.security.config.annotation.web.configurers.HeadersConfigurer.FrameOptionsConfig::sameOrigin)
            );

        return http.build();
    }
}
