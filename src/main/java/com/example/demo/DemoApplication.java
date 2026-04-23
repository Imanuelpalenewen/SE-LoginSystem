package com.example.demo;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.env.Environment;
import org.springframework.beans.factory.annotation.Autowired;

@SpringBootApplication
public class DemoApplication {

    @Autowired
    private Environment env;

    public static void main(String[] args) {
        SpringApplication.run(DemoApplication.class, args);
    }

    @EventListener(ApplicationReadyEvent.class)
    public void printStartupMessage() {
        String port = env.getProperty("server.port");
        System.out.println("\n----------------------------------------------------------");
        System.out.println(" APP BERHASIL BERJALAN!");
        System.out.println("Akses di : http://localhost:" + port);
        System.out.println("----------------------------------------------------------\n");
    }
}