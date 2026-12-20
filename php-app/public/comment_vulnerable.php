<?php
require_once 'auth.php';
require_once 'db.php';
require_auth();

$pdo = get_pdo();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // --- VULNERABLE ---
    // No CSRF token. Query built by concatenation -> SQL Injection on insert.
    $content = $_POST['content'] ?? '';
    //the payload is <script>alert('XSS')</script> — and it contains a single quote inside alert('XSS'). When that gets dropped into the query, it becomes:
    //INSERT INTO comments (user_id, content, form_type) VALUES (1, '<script>alert('XSS')</script>', 'vulnerable') Postgres reads the string as ending at the first closing ' — right after alert( — so XSS and )</script> become bare, unquoted SQL tokens, which is a syntax error.
    // and the control goes to catch block which swallows the error, so the insert silently fails. 
    try {
        $pdo->exec($sql);
    } catch (PDOException $e) {
        // swallow — a real vulnerable app often does this too, hiding the problem
    }
}

// --- VULNERABLE ---
// Output is NOT escaped -> Stored XSS (CWE-79). Any <script> a user stored
// will execute in every other user's browser when this page is viewed.
$rows = $pdo->query("SELECT content FROM comments WHERE form_type = 'vulnerable' ORDER BY id DESC LIMIT 20")->fetchAll();
?>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Comment (Vulnerable)</title><link rel="stylesheet" href="css/style.css"></head>
<body>
<nav><a href="index.php">&larr; Home</a></nav>
<span class="badge vulnerable">VULNERABLE</span>
<h1>Part 2.0 — Comment box (Vulnerable Form)</h1>
<p>Try posting: <code>&lt;script&gt;alert('XSS')&lt;/script&gt;</code> — it will run for anyone
viewing this page. SQL Injection is also possible, e.g. <code>x'); DROP TABLE comments; --</code>
</p>

<div class="panel vulnerable">
<form method="post">
  <textarea name="content" placeholder="Write something..."></textarea>
  <button type="submit">Submit</button>
</form>
</div>

<div class="output-box">
<strong>Output Box</strong>
<?php foreach ($rows as $row): ?>
  <div class="entry">Vulnerable: <?= $row['content'] /* NOT escaped on purpose */ ?></div>
<?php endforeach; ?>
</div>

</body>
</html>
