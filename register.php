<?php
header("Access-Control-Allow-Origin: *");
header("Content-Type: application/json");
header("X-Frame-Options: DENY");
header("X-Content-Type-Options: nosniff");
header("Referrer-Policy: strict-origin-when-cross-origin");
header("Permissions-Policy: geolocation=(), microphone=(), camera=()");
header("Cache-Control: no-store, no-cache, must-revalidate");
header("Pragma: no-cache");

require "../conn.php";

// Anti-bot: Rate limit by IP (still on this ...)
$ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
$stmt = $pdo->prepare("SELECT COUNT(*) FROM otp_attempts WHERE ip = ? AND created_at > NOW() - INTERVAL 5 MINUTE");
$stmt->execute([$ip]);
$attempts = $stmt->fetchColumn();

if ($attempts >= 5) {
    echo json_encode(["status" => "error", "message" => "Too many attempts. Try again later."]);
    exit;
}

$action = $_GET['action'] ?? 'send-otp';

if ($action === 'send-otp') {
    handleSendOTP();
} elseif ($action === 'final') {
    handleFinalRegistration();
} else {
    echo json_encode(["status" => "error", "message" => "Invalid action"]);
    exit;
}

function handleSendOTP() {
    global $pdo;

    $data = json_decode(file_get_contents("php://input"), true);
    $name     = $data['name'] ?? null;
    $email    = $data['email'] ?? null;
    $password = $data['password'] ?? null;
    $type     = $data['type'] ?? "customer"; 

    if (!$name || !$email || !$password) {
        echo json_encode(["status" => "error", "message" => "All fields are required"]);
        exit;
    }

    // Basic email format check
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        echo json_encode(["status" => "error", "message" => "Invalid email format"]);
        exit;
    }

    // Check if email exists
    // $check = $pdo->prepare("SELECT id FROM users WHERE email = ?");
 //   $check->execute([$email]);
  //  if ($check->fetch()) {
   //     echo json_encode(["status" => "error", "message" => "Email already exists"]);
  //      exit;
 //   }

    // Generate OTP
    $otp = rand(100000, 999999);
    $expiresAt = date('Y-m-d H:i:s', strtotime('+10 minutes'));
    $token = bin2hex(random_bytes(16)); 
    $stmt = $pdo->prepare("
        INSERT INTO pending_registrations (token, name, email, password, type, otp, expires_at, ip)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON DUPLICATE KEY UPDATE otp = VALUES(otp), expires_at = VALUES(expires_at)
    ");
    $hashedPassword = password_hash($password, PASSWORD_BCRYPT);
    $stmt->execute([$token, $name, $email, $hashedPassword, $type, $otp, $expiresAt, $_SERVER['REMOTE_ADDR']]);

    // Log attempt for rate limiting
    $pdo->prepare("INSERT INTO otp_attempts (ip, email) VALUES (?, ?)")->execute([$_SERVER['REMOTE_ADDR'], $email]);

    // Send via Resend
    $resendApiKey = 're_BuCiXjok_4WXJctvhR2VXeLUboBkaGfWC';
    $postData = [
        'from' => 'jek-farms <ap@proforms.top>',
        'to' => [$email],
        'subject' => 'Your Verification Code',
        'html' => "
            <div style='font-family: Arial, sans-serif; max-width: 600px; margin: auto; padding: 20px; background: #fff8f0; border-radius: 10px;'>
                <div style='background: #ff7a00; padding: 20px; text-align: center; border-radius: 10px 10px 0 0; color: white;'>
                    <h2>🔒 Verify Your Email</h2>
                </div>
                <div style='padding: 30px; text-align: center;'>
                    <p style='font-size: 18px;'>Your verification code is:</p>
                    <h1 style='font-size: 48px; letter-spacing: 8px; color: #ff7a00; margin: 20px 0;'>{$otp}</h1>
                    <p style='color: #555;'>Valid for 10 minutes. Do not share this code.</p>
                </div>
                <div style='background: #ffece0; padding: 15px; border-radius: 0 0 10px 10px; font-size: 14px; color: #ff5c00;'>
                    If you didn’t request this, please ignore this email.
                </div>
            </div>"
    ];

    $ch = curl_init();
    curl_setopt($ch, CURLOPT_URL, 'https://api.resend.com/emails');
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_POST, true);
    curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($postData));
    curl_setopt($ch, CURLOPT_HTTPHEADER, [
        'Authorization: Bearer ' . $resendApiKey,
        'Content-Type: application/json'
    ]);

    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($httpCode !== 200) {
        echo json_encode([
            "status" => "error",
            "message" => "Failed to send OTP. Please try again."
        ]);
        exit;
    }

    echo json_encode([
        "status" => "otp_sent",
        "message" => "OTP sent to your email. Please verify to complete registration.",
        "token" => $token // Frontend must include this in final step
    ]);
}

function handleFinalRegistration() {
    global $pdo;

    $data = json_decode(file_get_contents("php://input"), true);
    $otp    = $data['otp'] ?? null;
    $token  = $data['token'] ?? null;
    
    if (!$token || !$otp) {
        echo json_encode(["status" => "error", "message" => "Token and OTP are required"]);
        exit;
    }

    // Fetch pending registration
    $stmt = $pdo->prepare("
        SELECT * FROM pending_registrations 
        WHERE token = ? AND otp = ? AND expires_at > NOW()
    ");
    $stmt->execute([$token, $otp]);
    $pending = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$pending) {
        // Log failed attempt
        $pdo->prepare("INSERT INTO otp_attempts (ip, email) VALUES (?, ?)")
            ->execute([$_SERVER['REMOTE_ADDR'], 'unknown']);

        echo json_encode(["status" => "error", "message" => "Invalid or expired OTP"]);
        exit;
    }

    // Insert into main users table
    $stmt = $pdo->prepare("INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)");
    $stmt->execute([$pending['name'], $pending['email'], $pending['password'], $pending['type']]);
    $userId = $pdo->lastInsertId();

    // Cleanup
    $pdo->prepare("DELETE FROM pending_registrations WHERE token = ?")->execute([$token]);

    echo json_encode([
        "status" => "success",
        "message" => "Registration completed successfully!",
        "user" => [
            "id" => $userId,
            "name" => $pending['name'],
            "email" => $pending['email'],
            "type" => $pending['type']
        ]
    ]);
}