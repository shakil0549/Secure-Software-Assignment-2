<?php
require_once 'auth.php';
require_once 'db.php';
require_auth();

$pdo = get_pdo();
$results = [];
$error = '';

$title    = trim($_GET['title'] ?? '');
$author   = trim($_GET['author'] ?? '');
$category = $_GET['category'] ?? 'All';
$priceMin = $_GET['price_min'] ?? '';
$priceMax = $_GET['price_max'] ?? '';
$keyword  = trim($_GET['keyword'] ?? '');
$match    = $_GET['match'] ?? 'any';

// --- SECURE ---
// Allow-list categories and match types instead of trusting raw input.
$allowedCategories = ['All', 'Software', 'Security', 'Computer Science', 'Fiction'];
if (!in_array($category, $allowedCategories, true)) {
    $category = 'All';
}
$allowedMatch = ['any', 'all', 'exact'];
if (!in_array($match, $allowedMatch, true)) {
    $match = 'any';
}

// Validate numeric fields are actually numeric before use (defense in depth —
// they are still bound as parameters below, never concatenated).
foreach (['price_min' => $priceMin, 'price_max' => $priceMax] as $label => $val) {
    if ($val !== '' && !is_numeric($val)) {
        $error = "Field \"$label\" must be numeric.";
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['submitted']) && !$error) {
    $conditions = [];
    $params = [];

    if ($title !== '')    { $conditions[] = 'title ILIKE :title'; $params['title'] = "%$title%"; }
    if ($author !== '')   { $conditions[] = 'author ILIKE :author'; $params['author'] = "%$author%"; }
    if ($category !== 'All') { $conditions[] = 'category = :category'; $params['category'] = $category; }
    if ($priceMin !== '') { $conditions[] = 'price >= :price_min'; $params['price_min'] = (float)$priceMin; }
    if ($priceMax !== '') { $conditions[] = 'price <= :price_max'; $params['price_max'] = (float)$priceMax; }

    if ($keyword !== '') {
        if ($match === 'all') {
            $i = 0;
            foreach (preg_split('/\s+/', $keyword) as $word) {
                $i++;
                $conditions[] = "(title ILIKE :kw$i OR description ILIKE :kw$i)";
                $params["kw$i"] = "%$word%";
            }
        } else { // any or exact phrase — both search the phrase as a whole here
            $conditions[] = '(title ILIKE :keyword OR description ILIKE :keyword)';
            $params['keyword'] = "%$keyword%";
        }
    }

    $where = $conditions ? ('WHERE ' . implode(' AND ', $conditions)) : '';
    // --- SECURE ---
    // Fully parameterized: no user input is ever concatenated into the SQL string.
    $stmt = $pdo->prepare("SELECT * FROM books $where ORDER BY title");
    $stmt->execute($params);
    $results = $stmt->fetchAll();
}
?>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Search (Secure)</title><link rel="stylesheet" href="css/style.css"></head>
<body>
<nav><a href="index.php">&larr; Home</a></nav>
<span class="badge secure">SECURE</span>
<h1>Part 3.1 — Advanced Search (Correct Form)</h1>

<?php if ($error): ?><div class="flash error"><?= h($error) ?></div><?php endif; ?>

<div class="panel secure">
<form method="get">
  <input type="hidden" name="submitted" value="1">
  <label>Title</label><input type="text" name="title" value="<?= h($title) ?>">
  <label>Author</label><input type="text" name="author" value="<?= h($author) ?>">
  <label>Category</label>
  <select name="category">
    <?php foreach ($allowedCategories as $c): ?>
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

<?php if ($results): ?>
<table>
<tr><th>Title</th><th>Author</th><th>Category</th><th>Price</th></tr>
<?php foreach ($results as $b): ?>
<tr><td><?= h($b['title']) ?></td><td><?= h($b['author']) ?></td><td><?= h($b['category']) ?></td><td><?= h((string)$b['price']) ?></td></tr>
<?php endforeach; ?>
</table>
<?php endif; ?>

<p><small>Good practices applied: parameterized queries throughout, allow-listed
category/match values, numeric validation on price fields, requires authentication.</small></p>

</body>
</html>
