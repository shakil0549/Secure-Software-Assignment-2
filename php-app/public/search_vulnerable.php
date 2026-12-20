<?php
require_once 'auth.php';
require_once 'db.php';
require_auth();

$pdo = get_pdo();
$results = [];
$debugQuery = '';
$error = '';

$title    = $_GET['title'] ?? '';
$author   = $_GET['author'] ?? '';
$category = $_GET['category'] ?? 'All';
$priceMin = $_GET['price_min'] ?? '';
$priceMax = $_GET['price_max'] ?? '';
$keyword  = $_GET['keyword'] ?? '';
$match    = $_GET['match'] ?? 'any'; // any | all | exact

if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['submitted'])) {
    // --- VULNERABLE ---
    // Every field is concatenated straight into the SQL string, including the
    // numeric-looking price fields (classic mistake: "it's just a number, it's safe").
    $conditions = [];
    if ($title !== '')    $conditions[] = "title ILIKE '%$title%'";
    if ($author !== '')   $conditions[] = "author ILIKE '%$author%'";
    if ($category !== 'All') $conditions[] = "category = '$category'";
    if ($priceMin !== '') $conditions[] = "price >= $priceMin";   // <-- numeric field, unquoted
    if ($priceMax !== '') $conditions[] = "price <= $priceMax";   // <-- numeric field, unquoted
    if ($keyword !== '') {
        if ($match === 'all') {
            foreach (preg_split('/\s+/', $keyword) as $word) {
                $conditions[] = "(title ILIKE '%$word%' OR description ILIKE '%$word%')";
            }
        } elseif ($match === 'exact') {
            $conditions[] = "(title ILIKE '%$keyword%' OR description ILIKE '%$keyword%')";
        } else { // any
            $conditions[] = "(title ILIKE '%$keyword%' OR description ILIKE '%$keyword%')";
        }
    }

    $where = $conditions ? ('WHERE ' . implode(' AND ', $conditions)) : '';
    $sql = "SELECT * FROM books $where ORDER BY title";
    $debugQuery = $sql;

    try {
        $results = $pdo->query($sql)->fetchAll();
    } catch (PDOException $e) {
        $error = 'Query error: ' . $e->getMessage();
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Search (Vulnerable)</title><link rel="stylesheet" href="css/style.css"></head>
<body>
<nav><a href="index.php">&larr; Home</a></nav>
<span class="badge vulnerable">VULNERABLE</span>
<h1>Part 3.0 — Advanced Search (Vulnerable Form)</h1>
<p>Try Price more than: <code>0 OR 1=1</code> to bypass the filter entirely, or
Price more than: <code>0 UNION SELECT id, username, password_plain, 'leaked', 0, NULL FROM users --</code>
to exfiltrate usernames/passwords through the "unquoted numeric" field (column count must
match the <code>books</code> table: id, title, author, category, price, description).</p>

<?php if ($error): ?><div class="flash error"><?= h($error) ?></div><?php endif; ?>

<div class="panel vulnerable">
<form method="get">
  <input type="hidden" name="submitted" value="1">
  <label>Title</label><input type="text" name="title" value="<?= h($title) ?>">
  <label>Author</label><input type="text" name="author" value="<?= h($author) ?>">
  <label>Category</label>
  <select name="category">
    <?php foreach (['All','Software','Security','Computer Science','Fiction'] as $c): ?>
      <option <?= $category === $c ? 'selected' : '' ?>><?= h($c) ?></option>
    <?php endforeach; ?>
  </select>
  <label>Price more than</label><input type="text" name="price_min" value="<?= h((string)$priceMin) ?>">
  <label>Price less than</label><input type="text" name="price_max" value="<?= h((string)$priceMax) ?>">
  <label>Search for</label><input type="text" name="keyword" value="<?= h($keyword) ?>">
  <label>Match</label>
  <select name="match">
    <option value="any" <?= $match==='any'?'selected':'' ?>>Any word</option>
    <option value="all" <?= $match==='all'?'selected':'' ?>>All words</option>
    <option value="exact" <?= $match==='exact'?'selected':'' ?>>Exact phrase</option>
  </select>
  <button type="submit">Search</button>
</form>
</div>

<?php if ($debugQuery): ?>
<p><small>Query executed (shown for the exploit write-up only):<br><code><?= h($debugQuery) ?></code></small></p>
<?php endif; ?>

<?php if ($results): ?>
<table>
<tr><th>Title</th><th>Author</th><th>Category</th><th>Price</th></tr>
<?php foreach ($results as $b): ?>
<tr><td><?= h($b['title']) ?></td><td><?= h($b['author']) ?></td><td><?= h($b['category']) ?></td><td><?= h((string)$b['price']) ?></td></tr>
<?php endforeach; ?>
</table>
<?php endif; ?>

</body>
</html>
