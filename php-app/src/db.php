<?php
declare(strict_types=1); // if a function is intended to return an int, PHP will throw a TypeError if it returns a string instead. This is a good practice to catch bugs early.

/**
 * Returns a PDO connection to the PostgreSQL database.
 * Credentials come from environment variables set in docker-compose.yml
 * (did not hard-coded in source — a secure  practice).
 */
function get_pdo(): PDO
{
    static $pdo = null;  // static variable to hold the PDO instance
    if ($pdo instanceof PDO) {
        return $pdo; // return the existing PDO instance if it has already been created
    }

    $host = getenv('DB_HOST') ?: 'db';
    $port = getenv('DB_PORT') ?: '5432';
    $name = getenv('DB_NAME') ?: 'secure_app';
    $user = getenv('DB_USER') ?: 'appuser';
    $pass = getenv('DB_PASS') ?: 'apppass';

    $dsn = "pgsql:host=$host;port=$port;dbname=$name";

    $pdo = new PDO($dsn, $user, $pass, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION, // throw exceptions on errors
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, // fetch results as associative arrays
        PDO::ATTR_EMULATE_PREPARES   => false, // real prepared statements, not PHP-emulated ones
    ]);

    return $pdo;
}
