<?php
require_once 'auth.php';
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Secure Software — Assignment #2</title>
<link rel="stylesheet" href="css/style.css">
</head>
<body>
<h1>Assignment #2 — Secure Coding &amp; Vulnerability Detection</h1>
<h2>Muhammad Shakil Masters in Cyber Security University of Coimbra</h2>
<?php if (is_logged_in()): ?>
  <p>Logged in as <strong><?= h(current_username()) ?></strong> — <a href="logout.php">Log out</a></p>
<?php else: ?>
  <p>Not logged in.</p>
<?php endif; ?>

<h2>Part 1.1 — Authentication</h2>
<ul>
  <li><a href="register.php">Register a new user</a></li>
  <li><a href="login_vulnerable.php">Login (VULNERABLE — SQL Injection)</a></li>
  <li><a href="login_secure.php">Login (SECURE)</a></li>
</ul>

<h2>Part 1.2 — Comment box (requires login)</h2>
<ul>
  <li><a href="comment_vulnerable.php">Comment form (VULNERABLE — Stored XSS + SQLi)</a></li>
  <li><a href="comment_secure.php">Comment form (SECURE)</a></li>
</ul>

<h2>Part 1.3 — Advanced book search (requires login)</h2>
<ul>
  <li><a href="search_vulnerable.php">Book search (VULNERABLE — SQL Injection)</a></li>
  <li><a href="search_secure.php">Book search (SECURE)</a></li>
</ul>

</body>
</html>
