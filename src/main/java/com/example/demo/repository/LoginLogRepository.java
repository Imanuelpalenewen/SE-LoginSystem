package com.example.demo.repository;

import com.example.demo.model.LoginLog;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

/**
 * Repository for LoginLog — provides access to the login_logs table.
 *
 * The admin dashboard calls findAllByOrderByTimestampDesc() to show the most
 * recent events at the top of the audit table.
 *
 * Pressman Ch. 13 — Repository Pattern; Data-Centered Architecture.
 */
@Repository
public interface LoginLogRepository extends JpaRepository<LoginLog, Long> {

    /**
     * Returns all login log entries ordered newest-first.
     * Used exclusively by the admin dashboard view.
     */
    List<LoginLog> findAllByOrderByTimestampDesc();
}
