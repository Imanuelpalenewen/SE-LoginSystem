package com.example.demo.model;

import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;
import java.time.LocalDateTime;

/**
 * User Entity — JPA mapped to the "users" table in SQLite.
 *
 * Metadata fields (Pressman Ch. 27 — Security Engineering):
 *  - createdAt    : audit trail — when was the account created
 *  - updatedAt    : audit trail — last profile modification
 *  - lastLogin    : activity tracking — set on every successful login
 *  - loginAttempts: brute-force data — incremented on failed auth
 *  - accountLocked: lockout flag     — set when loginAttempts ≥ threshold
 *  - role         : authorization    — "ROLE_USER" or "ROLE_ADMIN"
 */
@Entity
@Table(name = "users")
@Data
@NoArgsConstructor
@AllArgsConstructor
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(unique = true, nullable = false, length = 50)
    private String username;

    @Column(nullable = false)
    private String password; // Always stored as BCrypt hash

    @Column(unique = true, nullable = false, length = 100)
    private String email;

    // ── Audit Metadata ──────────────────────────────────────────────────────

    @Column(name = "created_at", updatable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at")
    private LocalDateTime updatedAt;

    @Column(name = "last_login")
    private LocalDateTime lastLogin;

    // ── Security Metadata ────────────────────────────────────────────────────

    @Column(name = "login_attempts", nullable = false)
    private int loginAttempts = 0;

    @Column(name = "account_locked", nullable = false)
    private boolean accountLocked = false;

    @Column(name = "lockout_time")
    private LocalDateTime lockoutTime;

    @Column(nullable = false, length = 20)
    private String role = "ROLE_USER";

    // ── JPA Lifecycle Hooks ──────────────────────────────────────────────────

    /**
     * Automatically set createdAt and updatedAt before first persist.
     */
    @PrePersist
    protected void onCreate() {
        LocalDateTime now = LocalDateTime.now();
        this.createdAt = now;
        this.updatedAt = now;
        if (this.role == null || this.role.isBlank()) {
            this.role = "ROLE_USER";
        }
    }

    /**
     * Automatically update updatedAt before every subsequent save.
     */
    @PreUpdate
    protected void onUpdate() {
        this.updatedAt = LocalDateTime.now();
    }

    /**
     * Convenience constructor for registration (without ID or metadata).
     * Metadata fields are initialized to safe defaults above.
     */
    public User(String username, String password, String email) {
        this.username = username;
        this.password = password;
        this.email = email;
    }
}
