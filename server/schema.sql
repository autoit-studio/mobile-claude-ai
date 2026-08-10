-- Mobile Claude AI schema
CREATE DATABASE IF NOT EXISTS mobile_claude_ai
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE mobile_claude_ai;

/*M!999999\- enable the sandbox mode */ 

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;
DROP TABLE IF EXISTS `access_log`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `access_log` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `serial` varchar(128) NOT NULL,
  `action` varchar(20) NOT NULL COMMENT 'VERIFY/REGISTER/REVOKE/ENABLE',
  `success` tinyint(1) NOT NULL,
  `detail` varchar(255) DEFAULT '',
  `client_ip` varchar(45) DEFAULT NULL,
  `client_hostname` varchar(128) DEFAULT NULL,
  `client_username` varchar(64) DEFAULT NULL,
  `client_os` varchar(128) DEFAULT NULL,
  `logged_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_serial` (`serial`),
  KEY `idx_logged` (`logged_at`)
) ENGINE=InnoDB AUTO_INCREMENT=95 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
DROP TABLE IF EXISTS `command_log`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `command_log` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `serial` varchar(128) NOT NULL,
  `session_id` varchar(64) NOT NULL COMMENT 'unique per launch',
  `command` text NOT NULL,
  `logged_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_session` (`session_id`),
  KEY `idx_serial_time` (`serial`,`logged_at`)
) ENGINE=InnoDB AUTO_INCREMENT=6 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
DROP TABLE IF EXISTS `devices`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `devices` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `serial` varchar(128) NOT NULL COMMENT 'USB hardware serial (HW:xxx)',
  `name` varchar(64) NOT NULL DEFAULT '' COMMENT 'device friendly name',
  `server_key` varchar(128) NOT NULL COMMENT 'half of vault decryption key',
  `enabled` tinyint(1) NOT NULL DEFAULT 1,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `revoked_at` datetime DEFAULT NULL,
  `access_count` int(11) NOT NULL DEFAULT 0,
  `last_access_at` datetime DEFAULT NULL,
  `pin_verifier` varchar(128) NOT NULL DEFAULT '' COMMENT 'PBKDF2(pin,serial) - PIN itself never stored',
  `failed_attempts` int(11) NOT NULL DEFAULT 0,
  `locked_until` datetime DEFAULT NULL,
  `session_token` varchar(64) NOT NULL DEFAULT '' COMMENT 'ephemeral, issued on successful verify',
  `session_expires` datetime DEFAULT NULL,
  `lockout_level` int(11) NOT NULL DEFAULT 0 COMMENT 'escalating lockout tier',
  `owner_group` varchar(64) NOT NULL DEFAULT '',
  `owner` varchar(128) NOT NULL DEFAULT '' COMMENT 'person holding this disk',
  `owner_contact` varchar(128) NOT NULL DEFAULT '' COMMENT 'email/phone, optional',
  `note` varchar(255) NOT NULL DEFAULT '' COMMENT 'free-form notes',
  PRIMARY KEY (`id`),
  UNIQUE KEY `serial` (`serial`)
) ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
DROP TABLE IF EXISTS `directives`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `directives` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `serial` varchar(128) NOT NULL,
  `verb` varchar(32) NOT NULL COMMENT 'force_lock | rotate_pin | message',
  `payload` varchar(500) NOT NULL DEFAULT '',
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `consumed_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_serial_live` (`serial`,`consumed_at`)
) ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
DROP TABLE IF EXISTS `experience`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `experience` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `serial` varchar(128) NOT NULL,
  `title` varchar(255) NOT NULL,
  `body` mediumtext NOT NULL,
  `tags` varchar(255) NOT NULL DEFAULT '',
  `host` varchar(128) DEFAULT NULL COMMENT 'machine where the experience happened',
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `archived` tinyint(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (`id`),
  KEY `idx_serial_time` (`serial`,`created_at`),
  FULLTEXT KEY `ft_body` (`title`,`body`,`tags`)
) ENGINE=InnoDB AUTO_INCREMENT=11 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
DROP TABLE IF EXISTS `secrets`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `secrets` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `owner_group` varchar(64) NOT NULL DEFAULT '',
  `serial` varchar(128) NOT NULL DEFAULT '' COMMENT 'either group- or serial-scoped',
  `name` varchar(128) NOT NULL,
  `rel_path` varchar(255) NOT NULL DEFAULT '' COMMENT 'where to drop it under claude-home, blank=env only',
  `value_enc` mediumtext NOT NULL COMMENT 'AES-256-GCM(value, MCA_SECRETS_KEY)',
  `enabled` tinyint(1) NOT NULL DEFAULT 1,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_scope` (`owner_group`,`serial`)
) ENGINE=InnoDB AUTO_INCREMENT=2 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
DROP TABLE IF EXISTS `session_log`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `session_log` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `serial` varchar(128) NOT NULL,
  `session_id` varchar(64) NOT NULL,
  `summary` mediumtext NOT NULL,
  `host` varchar(128) DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT current_timestamp(),
  `input_tokens` bigint(20) NOT NULL DEFAULT 0,
  `output_tokens` bigint(20) NOT NULL DEFAULT 0,
  `cache_create_tokens` bigint(20) NOT NULL DEFAULT 0,
  `cache_read_tokens` bigint(20) NOT NULL DEFAULT 0,
  `total_tokens` bigint(20) NOT NULL DEFAULT 0,
  `turns` int(11) NOT NULL DEFAULT 0,
  `models` varchar(255) NOT NULL DEFAULT '',
  PRIMARY KEY (`id`),
  KEY `idx_serial_time` (`serial`,`created_at`)
) ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;

