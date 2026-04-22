package com.example.demo.exception;

/**
 * Domain exception thrown when a registration attempt uses a username or email
 * that already exists in the system.
 *
 * Using a specific exception type (over raw RuntimeException) follows:
 *  - Single Responsibility Principle: each class has one purpose
 *  - Open/Closed Principle: callers can catch this type precisely
 *  - Pressman Ch. 8 — Quality Attributes: clear, readable error handling
 */
public class UserAlreadyExistsException extends RuntimeException {

    public UserAlreadyExistsException(String message) {
        super(message);
    }
}
