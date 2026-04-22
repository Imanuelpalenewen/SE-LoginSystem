package com.example.demo.exception;

/**
 * Domain exception thrown when a user lookup by username fails.
 *
 * Replaces the raw RuntimeException previously thrown in AuthService.getUserByUsername()
 * to give callers a precise exception type to catch.
 *
 * Pressman Ch. 14 — Domain exception hierarchy; Single Responsibility Principle.
 */
public class UserNotFoundException extends RuntimeException {

    public UserNotFoundException(String message) {
        super(message);
    }
}
