<?php
require_once 'auth.php';
require_once 'db.php';

$error = '';
$debugQuery = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // --- VULNERABLE ---
    // No CSRF token check. 
    // Query built by string concatenation -> classic SQL Injection (CWE-89).
    $username = $_POST['username'] ?? '';
    $password = $_POST['password'] ?? '';

    $pdo = get_pdo();
    $sql = "SELECT * FROM users WHERE username = '$username' AND password_plain = '$password'";
    $debugQuery = $sql;  

    try {
        $stmt = $pdo->query($sql);
        $user = $stmt->fetch();
    } catch (PDOException $e) {
        $user = false;
        $error = 'Query error: ' . $e->getMessage(); // also leaks DB errors (info disclosure)
    }

    if ($user) {
        $_SESSION['user_id'] = $user['id'];
        $_SESSION['username'] = $user['username'];
        header('Location: index.php');
        exit;
    } elseif (!$error) {
        $error = 'Invalid username or password.';
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Login (Vulnerable)</title><link rel="stylesheet" href="css/style.css"></head>
<body>
<nav><a href="index.php">&larr; Home</a></nav>
<span class="badge vulnerable">VULNERABLE</span>
<h1>Login — Part 1.0 (Vulnerable Form)</h1>
<p>SQL Injection in the WHERE clause. Try username: <code>shakil0549' -- </code> (or any existing
username followed by <code>' --</code>) with any (as The password will be bypassed by the above  '--') password.</p>

<?php if ($error): ?><div class="flash error"><?= h($error) ?></div><?php endif; ?>

<div class="panel vulnerable">
<form method="post">
  <label>Username</label>
  <input type="text" name="username">
  <label>Password</label>
  <input type="password" name="password">
  <label><input type="checkbox" name="remember" style="width:auto;display:inline"> Remember me</label>
  <button type="submit">Login</button>
</form>
</div>

<?php if ($debugQuery): ?>
<p><small>Query executed (shown for the understanding of the vulnerability: in real app we should never show this):<br>
<code><?= h($debugQuery) ?></code></small></p>
<?php endif; ?>

</body>
</html>
