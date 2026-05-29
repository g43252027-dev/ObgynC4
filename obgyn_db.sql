-- ================================================================
--  DATABASE: obgyn_db
--  Versi dengan role admin & user
--  Import ke phpMyAdmin atau jalankan di MySQL CLI:
--    mysql -u root -p < obgyn_db.sql
-- ================================================================

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
SET time_zone = "+07:00";

CREATE DATABASE IF NOT EXISTS `obgyn_db`
  DEFAULT CHARACTER SET utf8mb4
  DEFAULT COLLATE utf8mb4_unicode_ci;

USE `obgyn_db`;

-- ----------------------------------------------------------------
--  DROP tabel lama (urutan penting karena ada foreign key)
-- ----------------------------------------------------------------
DROP TABLE IF EXISTS `login_logs`;
DROP TABLE IF EXISTS `reservasi`;
DROP TABLE IF EXISTS `users`;

-- ----------------------------------------------------------------
--  TABEL: users
-- ----------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `users` (
  `id`              INT(11)      NOT NULL AUTO_INCREMENT,
  `nama`            VARCHAR(150) NOT NULL,
  `email`           VARCHAR(150) NOT NULL,
  `password`        VARCHAR(255) NOT NULL,
  `telepon`         VARCHAR(20)  DEFAULT NULL,
  `alamat`          TEXT         DEFAULT NULL,
  `usia`            VARCHAR(10)  DEFAULT NULL,
  `tanggal_lahir`   DATE         DEFAULT NULL,
  `jenis_kelamin`   VARCHAR(20)  DEFAULT NULL,
  `role`            ENUM('user','admin') NOT NULL DEFAULT 'user',
  `created_at`      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `unique_email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------
--  TABEL: reservasi
-- ----------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `reservasi` (
  `id`         INT(11)      NOT NULL AUTO_INCREMENT,
  `user_id`    INT(11)      NOT NULL,
  `nama`       VARCHAR(150) NOT NULL,
  `tanggal`    DATE         DEFAULT NULL,
  `poli`       VARCHAR(100) DEFAULT NULL,
  `dokter`     VARCHAR(150) DEFAULT NULL,
  `keluhan`    TEXT         DEFAULT NULL,
  `status`     ENUM('pending','konfirmasi','selesai','batal') NOT NULL DEFAULT 'pending',
  `created_at` DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `user_id` (`user_id`),
  CONSTRAINT `fk_reservasi_user`
    FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------
--  TABEL: login_logs
-- ----------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `login_logs` (
  `id`           INT(11)      NOT NULL AUTO_INCREMENT,
  `user_id`      INT(11)      DEFAULT NULL,
  `email`        VARCHAR(150) DEFAULT NULL,
  `nama`         VARCHAR(150) DEFAULT NULL,
  `aksi`         ENUM('login','logout') NOT NULL DEFAULT 'login',
  `ip_address`   VARCHAR(50)  DEFAULT NULL,
  `user_agent`   VARCHAR(255) DEFAULT NULL,
  `waktu`        DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `user_id` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ================================================================
--  AKUN BAWAAN
--  Admin  → email: admin@obgyn.com   | password: password
--  User   → email: user@obgyn.com    | password: password
--
--  Hash dibuat dengan: password_hash('password', PASSWORD_DEFAULT)
--  Ganti password setelah import!
-- ================================================================
INSERT INTO `users`
  (`nama`, `email`, `password`, `telepon`, `alamat`, `usia`, `tanggal_lahir`, `jenis_kelamin`, `role`)
VALUES
  (
    'Administrator',
    'admin@obgyn.com',
    '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi',
    '081234567890',
    'Politeknik Negeri Jember',
    '25',
    '2000-01-01',
    'Laki-laki',
    'admin'
  ),
  (
    'User Demo',
    'user@obgyn.com',
    '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi',
    '089876543210',
    'Jember, Jawa Timur',
    '22',
    '2003-05-15',
    'Perempuan',
    'user'
  );

-- ================================================================
--  CATATAN PENTING
--  Setelah import, login dengan:
--    Admin : admin@obgyn.com  / password
--    User  : user@obgyn.com   / password
--  Segera ubah password lewat fitur edit profil atau langsung di DB.
-- ================================================================