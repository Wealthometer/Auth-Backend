<?php
include_once '../config/database.php';

$database = new Database();
$db = $database->getConnection();

$data = json_decode(file_get_contents("php://input"));

if (!empty($data->user_id) && !empty($data->old_password) && !empty($data->new_password)) {
    
    try {
        // Verify old password
        $query = "SELECT password FROM users WHERE id = :user_id";
        $stmt = $db->prepare($query);
        $stmt->bindParam(":user_id", $data->user_id);
        $stmt->execute();
        
        if ($stmt->rowCount() > 0) {
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            
            if (password_verify($data->old_password, $row['password'])) {
                // Update password
                $new_password_hash = password_hash($data->new_password, PASSWORD_DEFAULT);
                
                $update_query = "UPDATE users 
                               SET password = :password,
                                   updated_at = NOW()
                               WHERE id = :user_id";
                
                $update_stmt = $db->prepare($update_query);
                $update_stmt->bindParam(":password", $new_password_hash);
                $update_stmt->bindParam(":user_id", $data->user_id);
                
                if ($update_stmt->execute()) {
                    http_response_code(200);
                    echo json_encode(array("status" => "success", "message" => "Password changed successfully."));
                } else {
                    http_response_code(503);
                    echo json_encode(array("status" => "error", "message" => "Unable to change password."));
                }
            } else {
                http_response_code(401);
                echo json_encode(array("status" => "error", "message" => "Old password is incorrect."));
            }
        } else {
            http_response_code(404);
            echo json_encode(array("status" => "error", "message" => "User not found."));
        }
        
    } catch (Exception $e) {
        http_response_code(503);
        echo json_encode(array("status" => "error", "message" => "DB error: " . $e->getMessage()));
    }
    
} else {
    http_response_code(400);
    echo json_encode(array("status" => "error", "message" => "All password fields are required."));
}
?>
