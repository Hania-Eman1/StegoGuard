-- Run this script in MySQL Workbench if you want to create the database manually.
-- The Python application can also create the database and table automatically.

CREATE DATABASE IF NOT EXISTS stegoguard_db
CHARACTER SET utf8mb4
COLLATE utf8mb4_unicode_ci;

USE stegoguard_db;

CREATE TABLE IF NOT EXISTS activity (
    id INT AUTO_INCREMENT PRIMARY KEY,
    action VARCHAR(100) NOT NULL,
    details TEXT NOT NULL,
    timestamp DATETIME NOT NULL
);