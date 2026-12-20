<?php
require_once 'auth.php';
require_once 'db.php';

$error = '';
$pending = isset($_SESSION['pending_2fa_user_id'], $_SESSION['pending_2fa_started_at']);
$setupSecret = '';

if ($pending && time() - (int) $_SESSION['pending_2fa_started_at'] > 300) {
    unset(
        $_SESSION['pending_2fa_user_id'],
        $_SESSION['pending_2fa_username'],
        $_SESSION['pending_2fa_started_at'],
        $_SESSION['pending_2fa_setup']
    );
    $pending = false;
    $error = 'Your verification session expired. Please sign in again.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();
    $action = $_POST['action'] ?? '';
    if (!is_string($action)) {
        $action = '';
    }

    if ($action === 'cancel_2fa') {
        unset(
            $_SESSION['pending_2fa_user_id'],
            $_SESSION['pending_2fa_username'],
            $_SESSION['pending_2fa_started_at'],
            $_SESSION['pending_2fa_setup']
        );
        $pending = false;
    } elseif ($action === 'verify_totp') {
        if (!$pending) {
            $error = 'Your verification session expired. Please sign in again.';
        } else {
            $pdo = get_pdo();
            $stmt = $pdo->prepare(
                'SELECT id, username, totp_secret FROM users WHERE id = :id'
            );
            $stmt->execute(['id' => $_SESSION['pending_2fa_user_id']]);
            $user = $stmt->fetch();
            $codeInput = $_POST['totp_code'] ?? '';
            $code = is_string($codeInput) ? trim($codeInput) : '';
            $matchedStep = $user
                ? totp_matching_step($user['totp_secret'], $code)
                : null;

            if ($matchedStep !== null) {
                $stmt = $pdo->prepare(
                    'UPDATE users
                     SET totp_last_used_step = :new_step,
                         totp_failed_attempts = 0,
                         totp_locked_until = NULL
                     WHERE id = :id
                       AND (totp_locked_until IS NULL OR totp_locked_until <= CURRENT_TIMESTAMP)
                       AND (totp_last_used_step IS NULL OR totp_last_used_step < :old_step)'
                );
                $stmt->execute([
                    'new_step' => $matchedStep,
                    'id' => $_SESSION['pending_2fa_user_id'],
                    'old_step' => $matchedStep,
                ]);

                if ($stmt->rowCount() === 1) {
                    session_regenerate_id(true);
                    $_SESSION['user_id'] = $user['id'];
                    $_SESSION['username'] = $user['username'];
                    unset(
                        $_SESSION['pending_2fa_user_id'],
                        $_SESSION['pending_2fa_username'],
                        $_SESSION['pending_2fa_started_at'],
                        $_SESSION['pending_2fa_setup']
                    );
                    header('Location: index.php');
                    exit;
                }
            }

            if ($user) {
                $stmt = $pdo->prepare(
                    'UPDATE users
                     SET totp_failed_attempts = CASE
                             WHEN totp_failed_attempts >= 4 THEN 0
                             ELSE totp_failed_attempts + 1
                         END,
                         totp_locked_until = CASE
                             WHEN totp_failed_attempts >= 4
                                 THEN CURRENT_TIMESTAMP + INTERVAL \'5 minutes\'
                             ELSE totp_locked_until
                         END
                     WHERE id = :id
                       AND (totp_locked_until IS NULL OR totp_locked_until <= CURRENT_TIMESTAMP)'
                );
                $stmt->execute(['id' => $user['id']]);
            }

            $error = 'Invalid verification code.';
        }
    } else {
        $usernameInput = $_POST['username'] ?? '';
        $passwordInput = $_POST['password'] ?? '';
        $username = is_string($usernameInput) ? trim($usernameInput) : '';
        $password = is_string($passwordInput) ? $passwordInput : '';

        $pdo = get_pdo();
        $stmt = $pdo->prepare(
            'SELECT id, username, password_hash, totp_secret, totp_last_used_step
             FROM users WHERE username = :u'
        );
        $stmt->execute(['u' => $username]);
        $user = $stmt->fetch();

        if ($user && password_verify($password, $user['password_hash'])) {
            $setupRequired = empty($user['totp_secret']) || $user['totp_last_used_step'] === null;
            if ($setupRequired) {
                $user['totp_secret'] = generate_totp_secret();
                $stmt = $pdo->prepare('UPDATE users SET totp_secret = :secret WHERE id = :id');
                $stmt->execute(['secret' => $user['totp_secret'], 'id' => $user['id']]);
            }

            session_regenerate_id(true);
            unset($_SESSION['user_id'], $_SESSION['username']);
            $_SESSION['pending_2fa_user_id'] = $user['id'];
            $_SESSION['pending_2fa_username'] = $user['username'];
            $_SESSION['pending_2fa_started_at'] = time();
            if ($setupRequired) {
                $_SESSION['pending_2fa_setup'] = true;
            } else {
                unset($_SESSION['pending_2fa_setup']);
            }
            $pending = true;
        } else {
            $error = 'Invalid username or password.';
        }
    }
}

if ($pending && !empty($_SESSION['pending_2fa_setup'])) {
    $pdo = get_pdo();
    $stmt = $pdo->prepare('SELECT totp_secret FROM users WHERE id = :id');
    $stmt->execute(['id' => $_SESSION['pending_2fa_user_id']]);
    $setupSecret = (string) $stmt->fetchColumn();
}
?>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Login (Secure)</title><link rel="stylesheet" href="css/style.css"></head>
<body>
<nav><a href="index.php">&larr; Home</a></nav>
<span class="badge secure">SECURE</span>
<h1>Login — Part 1.1 (Secure login with two-factor authentication)</h1>

<?php if ($error): ?><div class="flash error"><?= h($error) ?></div><?php endif; ?>

<div class="panel secure">
<?php if ($pending): ?>
<?php if ($setupSecret !== ''): ?>
  <p>Set up an authenticator app for this existing account. Add this key manually:</p>
  <p>Secret: <code><?= h($setupSecret) ?></code></p>
  <p>Account URI: <code><?= h(totp_provisioning_uri($_SESSION['pending_2fa_username'], $setupSecret)) ?></code></p>
<?php endif; ?>
<form method="post">
  <input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>">
  <input type="hidden" name="action" value="verify_totp">
  <label>Authenticator code</label>
  <input type="text" name="totp_code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required autofocus>
  <button type="submit">Verify code</button>
</form>
<form method="post">
  <input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>">
  <input type="hidden" name="action" value="cancel_2fa">
  <button type="submit">Cancel and use a different account</button>
</form>
<?php else: ?>
<form method="post">
  <input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>">
  <input type="hidden" name="action" value="password">
  <label>Username</label>
  <input type="text" name="username" autocomplete="username" required>
  <label>Password</label>
  <input type="password" name="password" autocomplete="current-password" required>
  <button type="submit">Continue</button>
</form>
<?php endif; ?>
</div>

<p><small>Login uses a prepared statement, bcrypt password verification, CSRF protection,
a six-digit TOTP code, and session ID regeneration after both authentication steps.</small></p>

</body>
</html>
