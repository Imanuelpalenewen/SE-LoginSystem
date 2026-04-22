package com.example.demo.service;

import com.example.demo.exception.UserAlreadyExistsException;
import com.example.demo.exception.UserNotFoundException;
import com.example.demo.dto.RegistrationRequest;
import com.example.demo.model.User;
import com.example.demo.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Authentication Service — handles user registration and lookup.
 *
 * Responsibilities (Single Responsibility Principle — Pressman Ch. 12):
 *  - Validate registration input at the business-rule level
 *  - Hash passwords via injected PasswordEncoder (BCrypt)
 *  - Persist new users via UserRepository
 *
 * Login itself is delegated entirely to Spring Security's filter chain
 * and CustomUserDetailsService — this service does NOT handle login.
 */
@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    /**
     * Register a new user account.
     *
     * @param request validated registration form data
     * @return the persisted User entity
     * @throws UserAlreadyExistsException if username or email is already taken
     */
    @Transactional
    public User register(RegistrationRequest request) {
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new UserAlreadyExistsException("Username '" + request.getUsername() + "' is already taken");
        }

        if (userRepository.existsByEmail(request.getEmail())) {
            throw new UserAlreadyExistsException("Email '" + request.getEmail() + "' is already registered");
        }

        User user = new User();
        user.setUsername(request.getUsername());
        user.setPassword(passwordEncoder.encode(request.getPassword()));
        user.setEmail(request.getEmail());
        // Use the role chosen by the user on the registration form
        String role = (request.getRole() != null && !request.getRole().isBlank())
                ? request.getRole()
                : "ROLE_USER";
        user.setRole(role);

        return userRepository.save(user);
    }

    /**
     * Retrieve a user by username.
     *
     * @param username the username to look up
     * @return the User entity
     * @throws RuntimeException if the user is not found (should not occur after
     *         authentication — Spring Security already verified the user exists)
     */
    public User getUserByUsername(String username) {
        return userRepository.findByUsername(username)
                .orElseThrow(() -> new UserNotFoundException("User not found: " + username));
    }
}
