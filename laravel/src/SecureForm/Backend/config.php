<?php

/**
 * Configuration for Secure Form (plain PHP — loads secure-form/config.php).
 */
require_once __DIR__ . "/config-loader.php";

if (!defined("SECRET_KEY")) {
    SecureFormConfig::loadFromFile(__DIR__ . "/../config.php");
}
