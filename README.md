# Fitur Login (Spring Boot Demo)

Proyek ini adalah demonstrasi fitur autentikasi dan manajemen user (Login & Register) menggunakan Spring Boot, Spring Security, dan SQLite sebagai databasenya. 

## Persyaratan Sistem

Sebelum menjalankan aplikasi, pastikan sistem Anda sudah memiliki:
- **Java Development Kit (JDK)** versi 17 atau yang lebih baru.
- Koneksi internet (untuk mengunduh *dependencies* maven jika ini pertama kali).

## Cara Clone dan Menjalankan Proyek 

Ikuti langkah-langkah di bawah ini untuk menjalankan proyek secara lokal di PC Anda:

### 1. Clone Repository
Buka terminal / Command Prompt lalu jalankan perintah ini:
```bash
git clone <URL_REPOSITORY_ANDA>
```
Masuk ke direktori `demo`:
```bash
cd LoginFeature/demo
```

### 2. Cara Menjalankan Aplikasi

Aplikasi ini sudah dilengkapi dengan *maven wrapper* sehingga Anda tidak perlu menginstall Maven secara manual di sistem Anda.

**Untuk pengguna Windows (Paling Mudah):**
Anda bisa langsung melakukan _double klik_ pada file `run.bat` dari File Explorer, atau menjalankannya via Command Prompt / Terminal:
```cmd
.\run.bat
```

**Alternatif Menggunakan Maven Console:**
Jika Anda terbiasa dengan Maven di terminal, Anda bisa langsung menjalankan perintah ini untuk instalasi dan running:
```cmd
.\mvnw.cmd spring-boot:run
```
*(Untuk pengguna Mac/Linux gunakan `./mvnw spring-boot:run`)*

### 3. Mengakses Aplikasi
Setelah proses *build* selesai dan Anda melihat keterangan bahwa aplikasi *Started*, Anda bisa mengakses aplikasi melalui browser:
*   URL Utama: `http://localhost:8082`
*   Halaman Login: `http://localhost:8082/login`

*(Aplikasi secara default menggunakan port `8082`, perhatikan log terminal Anda jika terdapat perubahan setting port).*

---

### Catatan Tambahan (Database)
Aplikasi ini diatur menggunakan database lokal dengan SQLite. Berdasarkan konfigurasi saat ini, folder `data/` akan dibuat secara **otomatis** di _root folder_ `demo` jika tidak ada, dan file `logindb.sqlite` akan berfungsi sebagai penyimpanan *database* utama untuk *User* dan *Log*. File database ini tidak dimasukkan ke dalam version control / GitHub.
