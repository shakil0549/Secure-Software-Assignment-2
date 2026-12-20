<?php
declare(strict_types=1);

if (session_status() === PHP_SESSION_NONE) {
    // Good practice defaults for the session cookie itself.
    session_set_cookie_params([
        'httponly' => true,   // not readable from JS -> mitigates session theft via XSS
        'samesite' => 'Lax',  // mitigates CSRF for the session cookie
        'secure'   => false,  // set to true once served over HTTPS
    ]);
    session_start();
}

function is_logged_in(): bool
{
    return !empty($_SESSION['user_id']);
}

/** Redirects to the login page if the user is not authenticated. Use on every protected page. */
function require_auth(): void
{
    if (!is_logged_in()) {
        header('Location: login_secure.php');
        exit;
    }
}

function current_username(): string
{
    return $_SESSION['username'] ?? '';
}

/** Generates (or reuses) a CSRF token for the current session. */
function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

/** Call at the top of every SECURE form handler that processes a POST request. */
function verify_csrf(): void
{
    $submitted = $_POST['csrf_token'] ?? '';
    if (
        !is_string($submitted)
        || empty($_SESSION['csrf_token'])
        || !hash_equals($_SESSION['csrf_token'], $submitted)
    ) {
        http_response_code(403);
        exit('Invalid or missing CSRF token.');
    }
}

function h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
}

function generate_totp_secret(): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bytes = random_bytes(20);
    $secret = '';
    $buffer = 0;
    $bits = 0;

    for ($i = 0, $length = strlen($bytes); $i < $length; $i++) {
        $buffer = ($buffer << 8) | ord($bytes[$i]);
        $bits += 8;

        while ($bits >= 5) {
            $bits -= 5;
            $secret .= $alphabet[($buffer >> $bits) & 31];
        }
    }

    if ($bits > 0) {
        $secret .= $alphabet[($buffer << (5 - $bits)) & 31];
    }

    return $secret;
}

function totp_secret_bytes(string $secret): ?string
{
    $secret = strtoupper(rtrim($secret, '='));
    if ($secret === '' || !preg_match('/\A[A-Z2-7]+\z/', $secret)) {
        return null;
    }

    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bytes = '';
    $buffer = 0;
    $bits = 0;

    for ($i = 0, $length = strlen($secret); $i < $length; $i++) {
        $value = strpos($alphabet, $secret[$i]);
        if ($value === false) {
            return null;
        }

        $buffer = ($buffer << 5) | $value;
        $bits += 5;

        if ($bits >= 8) {
            $bits -= 8;
            $bytes .= chr(($buffer >> $bits) & 255);
        }
    }

    return $bytes === '' ? null : $bytes;
}

function totp_code_for_step(string $secret, int $step): ?string
{
    $key = totp_secret_bytes($secret);
    if ($key === null || $step < 0) {
        return null;
    }

    $counter = pack('N2', intdiv($step, 4294967296), $step % 4294967296);
    $digest = hash_hmac('sha1', $counter, $key, true);
    $offset = ord($digest[19]) & 15;
    $value = unpack('N', substr($digest, $offset, 4))[1] & 0x7fffffff;

    return str_pad((string) ($value % 1000000), 6, '0', STR_PAD_LEFT);
}

function totp_matching_step(string $secret, string $code, ?int $timestamp = null): ?int
{
    if (!preg_match('/\A[0-9]{6}\z/', $code)) {
        return null;
    }

    $currentStep = intdiv($timestamp ?? time(), 30);
    for ($step = $currentStep - 1; $step <= $currentStep + 1; $step++) {
        $expected = totp_code_for_step($secret, $step);
        if ($expected !== null && hash_equals($expected, $code)) {
            return $step;
        }
    }

    return null;
}

function totp_provisioning_uri(string $username, string $secret): string
{
    $issuer = 'SecureSS-A2';
    $label = rawurlencode($issuer . ':' . $username);

    return 'otpauth://totp/' . $label . '?secret=' . rawurlencode($secret)
        . '&issuer=' . rawurlencode($issuer) . '&algorithm=SHA1&digits=6&period=30';
}
