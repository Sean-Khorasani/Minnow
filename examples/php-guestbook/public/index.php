<?php
/**
 * Guestbook sample app — PHP 8.3 front controller, served through the
 * Minnow's FastCGI route (php-fpm on 127.0.0.1:9001).
 *
 * Exercises: sessions + cookies (Set-Cookie round trip), PRG redirect
 * (302 framing), multipart upload, JSON API, HTTP_* env forwarding.
 */
declare(strict_types=1);

error_reporting(E_ALL);
ini_set('session.use_strict_mode', '1');
session_name('guestbook_sid');
session_start();

const DATA_DIR = __DIR__ . '/../data';
const ENTRIES  = DATA_DIR . '/entries.json';
const AVATARS  = DATA_DIR . '/avatars';

/* ------------------------------------------------------------------ routing */
$uri    = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$route  = preg_replace('#^/guestbook/?#', '', $uri) ?: '';
$route  = '/' . trim((string)$route, '/');

if ($route === '/' || $route === '') {
    render_list();
} elseif ($route === '/sign' && $method === 'POST') {
    do_sign();
} elseif ($route === '/api') {
    render_api();
} elseif ($route === '/upload' && $method === 'POST') {
    do_upload();
} elseif ($route === '/env') {
    render_env();
} elseif ($route === '/avatar' && isset($_GET['file'])) {
    serve_avatar((string)$_GET['file']);
} else {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo "404 — the guestbook knows no such page.\n";
}

/* ------------------------------------------------------------------ storage */
/** @return array<int, array{name:string, message:string, when:string, ip:string, avatar?:string}> */
function load_entries(): array {
    if (!is_file(ENTRIES)) return [];
    $raw = file_get_contents(ENTRIES);
    $j   = json_decode((string)$raw, true);
    return is_array($j) ? $j : [];
}

function save_entries(array $entries): void {
    if (!is_dir(DATA_DIR)) mkdir(DATA_DIR, 0o775, true);
    $tmp = ENTRIES . '.lock';
    $fh  = fopen($tmp, 'c');
    if (!$fh) return;
    flock($fh, LOCK_EX);
    ftruncate($fh, 0);
    fwrite($fh, json_encode($entries, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
    fflush($fh);
    flock($fh, LOCK_UN);
    fclose($fh);
    rename($tmp, ENTRIES);
}

/* ------------------------------------------------------------------ actions */
function do_sign(): never {
    $name    = trim((string)($_POST['name']    ?? ''));
    $message = trim((string)($_POST['message'] ?? ''));
    $name    = mb_substr($name, 0, 60);
    $message = mb_substr($message, 0, 2000);

    if ($name === '' || $message === '') {
        $_SESSION['flash'] = 'Name and message are both required.';
    } else {
        $entries   = load_entries();
        $entry     = [
            'name'    => $name,
            'message' => $message,
            'when'    => date('Y-m-d H:i:s \U(T\C)'),
            'ip'      => $_SERVER['REMOTE_ADDR'] ?? '?',
        ];
        if (!empty($_SESSION['avatar'])) $entry['avatar'] = $_SESSION['avatar'];
        array_unshift($entries, $entry);
        save_entries(array_slice($entries, 0, 500));
        $_SESSION['flash'] = 'Thanks — your entry is on the board.';
    }
    /* Post/redirect/get: the 302 also proves Status-line framing. */
    header('Location: /guestbook/');
    http_response_code(302);
    exit;
}

function do_upload(): never {
    $file = $_FILES['avatar'] ?? null;
    if (!$file || ($file['error'] ?? 4) !== UPLOAD_ERR_OK) {
        $_SESSION['flash'] = 'Upload failed (nothing received or too large).';
        header('Location: /guestbook/'); exit;
    }
    if (($file['size'] ?? 0) > 262144) {
        $_SESSION['flash'] = 'Avatar must be 256 KiB or smaller.';
        header('Location: /guestbook/'); exit;
    }
    $mime = mime_content_type($file['tmp_name']) ?: 'application/octet-stream';
    if (!str_starts_with($mime, 'image/')) {
        $_SESSION['flash'] = 'Avatar must be an image.';
        header('Location: /guestbook/'); exit;
    }
    if (!is_dir(AVATARS)) mkdir(AVATARS, 0o775, true);
    $ext  = match (true) {
        str_contains($mime, 'png')  => 'png',
        str_contains($mime, 'gif')  => 'gif',
        str_contains($mime, 'webp') => 'webp',
        default                     => 'jpg',
    };
    $name = bin2hex(random_bytes(8)) . '.' . $ext;
    if (!move_uploaded_file($file['tmp_name'], AVATARS . '/' . $name)) {
        $_SESSION['flash'] = 'Could not store the avatar.';
        header('Location: /guestbook/'); exit;
    }
    $_SESSION['avatar'] = $name;
    $_SESSION['flash']  = 'Avatar attached — it will show on your next entry.';
    header('Location: /guestbook/');
    exit;
}

function serve_avatar(string $file): never {
    $file = basename($file);
    $path = AVATARS . '/' . $file;
    if (!is_file($path)) { http_response_code(404); exit; }
    $mime = mime_content_type($path) ?: 'application/octet-stream';
    header('Content-Type: ' . $mime);
    header('Content-Length: ' . filesize($path));
    header('Cache-Control: public, max-age=86400');
    readfile($path);
    exit;
}

function render_api(): never {
    $entries = load_entries();
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode([
        'app'     => 'php-guestbook',
        'runtime' => PHP_VERSION,
        'sapi'    => PHP_SAPI,
        'count'   => count($entries),
        'entries' => array_slice($entries, 0, 50),
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    exit;
}

function render_env(): never {
    $keys = ['REQUEST_METHOD','REQUEST_URI','QUERY_STRING','SCRIPT_NAME',
             'SCRIPT_FILENAME','SERVER_PORT','SERVER_SOFTWARE','REMOTE_ADDR',
             'HTTP_COOKIE','HTTP_USER_AGENT','HTTP_HOST','HTTP_ACCEPT',
             'HTTP_X_TEST_HEADER','CONTENT_TYPE','CONTENT_LENGTH'];
    $out = [];
    foreach ($keys as $k) $out[$k] = $_SERVER[$k] ?? null;
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($out, JSON_PRETTY_PRINT);
    exit;
}
/* ------------------------------------------------------------------ view */
function e(string $s): string { return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); }

function render_list(): never {
    $entries = load_entries();
    $flash   = $_SESSION['flash'] ?? '';
    unset($_SESSION['flash']);
    $has_avatar = !empty($_SESSION['avatar']);
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    ?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Guestbook · PHP <?= e(PHP_VERSION) ?> · <?= e(PHP_SAPI) ?></title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh; font: 15px/1.55 system-ui, sans-serif;
    color: #e6e9f2;
    background: radial-gradient(1200px 600px at 15% -10%, #1b2447 0%, #0b0e1a 55%) #0b0e1a;
  }
  .wrap { max-width: 760px; margin: 0 auto; padding: 40px 20px 80px; }
  h1 { font-size: 26px; letter-spacing: -0.02em; margin: 0 0 4px; }
  .sub { color: #8b93b0; margin-bottom: 28px; font-size: 13px; }
  .sub code { color: #a5b4fc; }
  .card {
    background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.09);
    border-radius: 16px; padding: 18px; margin-bottom: 18px;
    backdrop-filter: blur(8px);
  }
  label { display: block; font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; color: #8b93b0; margin: 12px 0 6px; }
  input[type=text], textarea {
    width: 100%; padding: 10px 12px; border-radius: 10px; font: inherit;
    background: rgba(0,0,0,0.35); color: inherit;
    border: 1px solid rgba(255,255,255,0.12); outline: none;
  }
  input[type=text]:focus, textarea:focus { border-color: #6366f1; }
  textarea { min-height: 96px; resize: vertical; }
  button {
    margin-top: 14px; padding: 10px 22px; border: 0; border-radius: 10px;
    font: inherit; font-weight: 600; cursor: pointer; color: #fff;
    background: linear-gradient(135deg, #6366f1, #8b5cf6);
  }
  button:hover { filter: brightness(1.15); }
  .flash {
    border: 1px solid rgba(52,211,153,0.4); background: rgba(52,211,153,0.08);
    color: #6ee7b7; padding: 10px 14px; border-radius: 12px; margin-bottom: 18px;
  }
  .entry { display: flex; gap: 12px; padding: 14px 0; border-bottom: 1px solid rgba(255,255,255,0.07); }
  .entry:last-child { border-bottom: 0; }
  .avatar { width: 40px; height: 40px; border-radius: 50%; object-fit: cover; flex: none; }
  .who { font-weight: 600; }
  .when { color: #8b93b0; font-size: 12px; margin-left: 8px; }
  .msg { white-space: pre-wrap; margin-top: 2px; }
  .meta { color: #6b7391; font-size: 12px; margin-top: 18px; }
  .meta a { color: #a5b4fc; }
  .row { display: flex; gap: 12px; align-items: end; flex-wrap: wrap; }
  .row > div { flex: 1; min-width: 200px; }
  .file-btn {
    display: inline-block; margin-top: 14px; padding: 9px 18px; border-radius: 10px;
    border: 1px dashed rgba(255,255,255,0.25); color: #a5b4fc; cursor: pointer; font-size: 13px;
  }
  input[type=file] { display: none; }
</style>
</head>
<body>
<div class="wrap">
  <h1>📖 Guestbook</h1>
  <div class="sub">
    PHP <?= e(PHP_VERSION) ?> running as <code><?= e(PHP_SAPI) ?></code>,
    fronted by <code>Minnow</code> over FastCGI ·
    <?= count($entries) ?> entry<?= count($entries) === 1 ? '' : 'ies' ?>
  </div>

  <?php if ($flash): ?><div class="flash"><?= e($flash) ?></div><?php endif; ?>

  <div class="card">
    <form method="post" action="/guestbook/sign">
      <div class="row">
        <div>
          <label for="name">Name</label>
          <input id="name" type="text" name="name" maxlength="60" required
                 value="<?= e($_SESSION['last_name'] ?? '') ?>" autocomplete="name">
        </div>
      </div>
      <label for="message">Message</label>
      <textarea id="message" name="message" maxlength="2000" required
                placeholder="Leave a trace…"></textarea>
      <?php if ($has_avatar): ?>
        <div class="meta">Avatar attached: <code><?= e($_SESSION['avatar']) ?></code></div>
      <?php endif; ?>
      <button type="submit">Sign the guestbook</button>
    </form>
    <form method="post" action="/guestbook/upload" enctype="multipart/form-data" style="display:inline">
      <label class="file-btn" for="avatar-file">
        <?= $has_avatar ? 'Change avatar…' : 'Attach an avatar (optional)' ?>
      </label>
      <input id="avatar-file" type="file" name="avatar" accept="image/*"
             onchange="this.form.submit()">
    </form>
  </div>

  <div class="card">
    <?php if (!$entries): ?>
      <div class="meta">No entries yet — be the first.</div>
    <?php else: ?>
      <?php foreach ($entries as $en): ?>
        <div class="entry">
          <?php if (!empty($en['avatar'])): ?>
            <img class="avatar" src="/guestbook/avatar?file=<?= urlencode($en['avatar']) ?>" alt="">
          <?php else: ?>
            <div class="avatar" style="background:linear-gradient(135deg,#312e81,#5b21b6)"></div>
          <?php endif; ?>
          <div>
            <span class="who"><?= e($en['name']) ?></span>
            <span class="when"><?= e($en['when']) ?> · <?= e($en['ip'] ?? '') ?></span>
            <div class="msg"><?= e($en['message']) ?></div>
          </div>
        </div>
      <?php endforeach; ?>
    <?php endif; ?>
  </div>

  <div class="meta">
    <a href="/guestbook/api">JSON API</a> · <a href="/guestbook/env">server env</a>
  </div>
</div>
</body>
</html>
    <?php
    exit;
}
