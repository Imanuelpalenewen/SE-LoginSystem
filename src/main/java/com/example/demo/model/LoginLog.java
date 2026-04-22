package com.example.demo.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

/**
 * LoginLog Entity — records every authentication attempt (success or failure).
 *
 * Each login event — whether successful or failed — is persisted here so that
 * an administrator can inspect the full audit trail on the admin dashboard.
 *
 * Design decisions (Pressman Ch. 8 & 14):
 *  - userId is stored as a plain Long (not @ManyToOne) so log entries survive
 *    even if the referenced User account is later deleted (audit integrity).
 *  - username is stored as a snapshot at the time of the event for the same reason.
 *  - failureReason is null for SUCCESS entries; contains the exception message
 *    for FAILED entries (e.g. "Bad credentials", "User account is locked").
 *  - ipAddress captures the client remote address for security forensics.
 *
 * Pressman Ch. 27 — Security Engineering: audit trails as a security control.
 */
@Entity
@Table(name = "login_logs")
public class LoginLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** The database ID of the user who attempted to log in. Null if username was not found. */
    @Column(name = "user_id")
    private Long userId;

    /** Snapshot of the username at the time of the event. */
    @Column(nullable = false, length = 50)
    private String username;

    /** When the login attempt occurred. */
    @Column(nullable = false)
    private LocalDateTime timestamp;

    /** SUCCESS or FAILED. */
    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private LoginStatus status;

    /** Client remote address (IPv4 or IPv6). */
    @Column(name = "ip_address", length = 50)
    private String ipAddress;

    /**
     * Human-readable failure reason.
     * Null for SUCCESS entries.
     * Examples: "Bad credentials", "User account is locked"
     */
    @Column(name = "failure_reason", length = 200)
    private String failureReason;

    // ── Getters & Setters ────────────────────────────────────────────────────

    public Long getId()                        { return id; }
    public Long getUserId()                    { return userId; }
    public void setUserId(Long userId)         { this.userId = userId; }
    public String getUsername()                { return username; }
    public void setUsername(String username)   { this.username = username; }
    public LocalDateTime getTimestamp()        { return timestamp; }
    public void setTimestamp(LocalDateTime ts) { this.timestamp = ts; }
    public LoginStatus getStatus()             { return status; }
    public void setStatus(LoginStatus status)  { this.status = status; }
    public String getIpAddress()               { return ipAddress; }
    public void setIpAddress(String ip)        { this.ipAddress = ip; }
    public String getFailureReason()           { return failureReason; }
    public void setFailureReason(String r)     { this.failureReason = r; }
}
