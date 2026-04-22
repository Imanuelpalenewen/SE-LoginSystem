package com.example.demo.dto;

import lombok.Data;
import jakarta.validation.constraints.*;

/**
 * Registration request DTO — includes role selection so users can
 * register as ROLE_USER (regular user) or ROLE_ADMIN (administrator).
 */
@Data
public class RegistrationRequest {

    @NotBlank(message = "Username is required")
    @Size(min = 3, max = 20, message = "Username must be between 3 and 20 characters")
    @Pattern(regexp = "^[a-zA-Z0-9_]+$", message = "Username can only contain letters, numbers, and underscores")
    private String username;

    @NotBlank(message = "Password is required")
    @Size(min = 6, max = 50, message = "Password must be at least 6 characters")
    private String password;

    @NotBlank(message = "Email is required")
    @Email(message = "Invalid email format")
    private String email;

    @NotBlank(message = "Please select a role")
    @Pattern(regexp = "^ROLE_(USER|ADMIN)$", message = "Invalid role selected")
    private String role = "ROLE_USER";
}

