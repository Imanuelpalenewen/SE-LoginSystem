package com.example.demo.service;

import com.example.demo.model.User;
import com.example.demo.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Custom UserDetailsService — bridges the User JPA entity with Spring Security.
 *
 * Called by Spring Security's DaoAuthenticationProvider BEFORE password verification.
 * IMPORTANT: Do NOT update lastLogin here — the password has not been verified yet.
 * lastLogin is updated in LoginSuccessHandler after a fully successful authentication.
 *
 * Phase 2 change: Uses the User's stored role field instead of an empty authority list.
 */
@Service
@RequiredArgsConstructor
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

        @Value("${security.lockout.minutes:5}")
        private long lockoutMinutes;

    /**
     * Load user credentials and authorities for Spring Security to verify.
     *
     * @param username submitted login form username
     * @return UserDetails containing hashed password and granted authorities
     * @throws UsernameNotFoundException if no account with this username exists
     */
        @Override
        @Transactional
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("No account found for username: " + username));

                if (user.isAccountLocked() && user.getLockoutTime() != null) {
                        LocalDateTime unlockAt = user.getLockoutTime().plusMinutes(lockoutMinutes);
                        if (!LocalDateTime.now().isBefore(unlockAt)) {
                                user.setAccountLocked(false);
                                user.setLoginAttempts(0);
                                user.setLockoutTime(null);
                                userRepository.save(user);
                        }
                }

        // Map the stored role string to a Spring Security GrantedAuthority
        SimpleGrantedAuthority authority = new SimpleGrantedAuthority(
                user.getRole() != null ? user.getRole() : "ROLE_USER"
        );

        return org.springframework.security.core.userdetails.User
                .withUsername(user.getUsername())
                .password(user.getPassword())
                .authorities(List.of(authority))
                .accountLocked(user.isAccountLocked())
                .build();
    }
}
