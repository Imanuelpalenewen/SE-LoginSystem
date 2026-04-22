package com.example.demo.model;

/**
 * Represents the outcome of a login attempt.
 *
 * Used by LoginLog to distinguish between successful and failed authentication
 * events so the admin audit log can display them clearly.
 *
 * Pressman Ch. 14 — Clean enumeration of domain concepts.
 */
public enum LoginStatus {
    SUCCESS,
    FAILED
}
