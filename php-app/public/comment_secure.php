<?php
require_once 'auth.php';
require_once 'db.php';
require_auth();

$pdo = get_pdo();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    verify_csrf(); // CSRF protection

    $content = trim($_POST['content'] ?? '');
    if ($content !== '') {
        // --- SECURE ---
        // Prepared statement -> no SQL Injection.
        $stmt = $pdo->prepare('INSERT INTO comments (user_id, content, form_type) VALUES (:uid, :content, :type)');
        $stmt->execute(['uid' => $_SESSION['user_id'], 'content' => $content, 'type' => 'secure']);
    }
}

$rows = $pdo->prepare("SELECT content FROM comments WHERE form_type = 'secure' ORDER BY id DESC LIMIT 20");
$rows->execute();
$rows = $rows->fetchAll();
?>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Comment (Secure)</title><link rel="stylesheet" href="css/style.css"></head>
<body>
<nav><a href="index.php">&larr; Home</a></nav>
<span class="badge secure">SECURE</span>
<h1>Part 2.1 — Comment box (Correct Form)</h1>

<div class="panel secure">
<form method="post">
  <input type="hidden" name="csrf_token" value="<?= h(csrf_token()) ?>">
  <textarea name="content" placeholder="Write something..."></textarea>
  <button type="submit">Submit</button>
</form>
</div>

<div class="output-box">
<strong>Output Box</strong>
<?php foreach ($rows as $row): ?>
  <div class="entry">Correct: <?= h($row['content']) /* htmlspecialchars -> no stored XSS */ ?></div>
<?php endforeach; ?>
</div>

<p><small>Good practices applied: parameterized insert, output encoding on display
(<code>htmlspecialchars</code>), CSRF token, requires authentication.</small></p>

</body>
</html>
