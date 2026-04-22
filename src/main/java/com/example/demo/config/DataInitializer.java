package com.example.demo.config;

import com.example.demo.model.User;
import com.example.demo.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Data Initializer — seeds demo user accounts on first startup.
 *
 * Phase 2 change: seeds the role field for all demo users.
 * Phase 5 change: uses SLF4J Logger instead of System.out.println.
 *
 * This component only runs when the users table is empty (count == 0),
 * so it is idempotent and safe across restarts.
 */
@Component
@RequiredArgsConstructor
public class DataInitializer implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(DataInitializer.class);

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public void run(String... args) throws Exception {
        if (userRepository.count() > 0) {
            return; // Data already seeded — skip
        }

        createUser("admin",    "admin123",   "admin@example.com",    "ROLE_ADMIN");
        createUser("testuser", "test123",    "test@example.com",     "ROLE_USER");

        log.info("========================================");
        log.info("Demo data initialized successfully.");
        log.info("Demo credentials:");
        log.info("  admin    / admin123   (ROLE_ADMIN)");
        log.info("  testuser / test123    (ROLE_USER)");
        log.info("========================================");
    }

    /**
     * Creates and persists a single demo user with the given credentials and role.
     */
    private void createUser(String username, String rawPassword, String email, String role) {
        User user = new User();
        user.setUsername(username);
        user.setPassword(passwordEncoder.encode(rawPassword));
        user.setEmail(email);
        user.setRole(role);
        userRepository.save(user);
    }
}
