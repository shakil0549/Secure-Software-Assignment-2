<?php
require_once 'auth.php';
require_once 'db.php';

$error = '';
$success = '';
$totpSecret = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf();

    $username = trim($_POST['username'] ?? '');
    $password = $_POST['password'] ?? '';

    if ($username === '' || $password === '') {
        $error = 'Username and password are required.';
    } elseif (strlen($password) < 8) {
        $error = 'Password must be at least 8 characters.';
    } else {
        try {
            $pdo = get_pdo();
            $hash = password_hash($password, PASSWORD_BCRYPT); // used by the secure login
            $totpSecret = generate_totp_secret();
            // password_plain exists ONLY to give the intentionally-vulnerable login
            // something to compare against; see db/init.sql for why.
            $stmt = $pdo->prepare(
                'INSERT INTO users (username, password_hash, password_plain, totp_secret)
                 VALUES (:u, :h, :p, :t)'
            );
            $stmt->execute(['u' => $username, 'h' => $hash, 'p' => $password, 't' => $totpSecret]);
            $success = 'User registered. You can now log in.';
        } catch (PDOException $e) {
            // Don't leak DB internals to the user; log server-side instead.
            error_log($e->getMessage());
            $totpSecret = '';
            $error = 'Could not register user (username may already be taken).';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Register</title><link rel="stylesheet" href="css/style.css"></head>
<body>
<nav><a href="index.php">&larr; Home</a></nav>
<h1>Register</h1>

<?php if ($error): ?><div class="flash error"><?= h($error) ?></div><?php endif; ?>
<?php if ($success): ?>
<div class="flash success">
  <p><?= h($success) ?></p>
  <p>Before logging in securely, add this key to an authenticator app. This secret is shown only once; store it safely.</p>
  <p>Secret: <code><?= h($totpSecret) ?></code></p>
  <p>Account URI: <code><?= h(totp_provisioning_uri($username, $totpSecret)) ?></code></p>
  <a href="login_secure.php">Log in</a>
</div>
<?php endif; ?>

<form method="post">
  <input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>">
  <label>Username</label>
  <input type="text" name="username" required>
  <label>Password (min 8 chars)</label>
  <input type="password" name="password" required minlength="8">
  <button type="submit">Register</button>
</form>
</body>
</html>
