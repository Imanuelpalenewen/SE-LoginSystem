@echo off
REM Short run command for the Spring Boot demo app
REM Usage: run  (from inside the demo/ folder)
cd /d "%~dp0"
.\mvnw.cmd spring-boot:run
