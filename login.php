<?php
header("Access-Control-Allow-Origin: *");
header("Content-Type: application/json");
require "../conn.php";

session_start();

$data = json_decode(file_get_contents("php://input"), true);

$email    = $data['email'] ?? null;
$password = $data['password'] ?? null;

if (!$email || !$password) {
    echo json_encode(["status" => "error", "message" => "Email and password required"]);
    exit;
}

try {
    $stmt = $pdo->prepare("SELECT id, name, email, password, role, oauth_provider, oauth_id, created_at FROM users WHERE email = ?");
    $stmt->execute([$email]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if ($user && password_verify($password, $user['password'])) {
        // create session
        $_SESSION['user_id'] = $user['id'];
        $_SESSION['role']    = $user['role'];

        // Optionally, set cookie for mobile
        setcookie("session_id", session_id(), time() + (86400 * 7), "/"); // 7 days

        // remove password before sending
        unset($user['password']);

        echo json_encode([
            "status" => "success",
            "message" => "Login successful",
            "user" => array_merge($user, ["session_id" => session_id()])
        ]);
    } else {
        echo json_encode(["status" => "error", "message" => "Invalid credentials"]);
    }
} catch (PDOException $e) {
    echo json_encode(["status" => "error", "message" => "DB error: " . $e->getMessage()]);
}