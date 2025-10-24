<?php
require_once 'db_config.php';

$message = "";
$message_type = "";

// Handle Registration
if (isset($_POST['register'])) {
    $user = trim($_POST['username']);
    $pass = $_POST['password'];
    $email = isset($_POST['email']) ? trim($_POST['email']) : '';

    if (empty($user) || empty($pass)) {
        $message = "Please fill in all fields!";
        $message_type = "error";
    } elseif (strlen($user) < 3) {
        $message = "Username must be at least 3 characters!";
        $message_type = "error";
    } elseif (strlen($pass) < 6) {
        $message = "Password must be at least 6 characters!";
        $message_type = "error";
    } else {
        // Check if username exists
        $check_sql = "SELECT id FROM users WHERE username = ?";
        $check_stmt = $conn->prepare($check_sql);
        $check_stmt->bind_param("s", $user);
        $check_stmt->execute();
        $check_result = $check_stmt->get_result();

        if ($check_result->num_rows > 0) {
            $message = "Username already exists!";
            $message_type = "error";
        } else {
            // Hash password and insert user
            $hashed_password = password_hash($pass, PASSWORD_DEFAULT);
            $insert_sql = "INSERT INTO users (username, password, email) VALUES (?, ?, ?)";
            $insert_stmt = $conn->prepare($insert_sql);
            $insert_stmt->bind_param("sss", $user, $hashed_password, $email);
            
            if ($insert_stmt->execute()) {
                $message = "Registration successful! You can now log in.";
                $message_type = "success";
                
                // Clear form
                $_POST['username'] = '';
                $_POST['email'] = '';
            } else {
                $message = "Registration failed: " . $conn->error;
                $message_type = "error";
            }
            $insert_stmt->close();
        }
        $check_stmt->close();
    }
}

// Handle Login
if (isset($_POST['login'])) {
    $user = trim($_POST['username']);
    $pass = $_POST['password'];

    if (empty($user) || empty($pass)) {
        $message = "Please fill in all fields!";
        $message_type = "error";
    } else {
        $sql = "SELECT id, username, password FROM users WHERE username = ?";
        $stmt = $conn->prepare($sql);
        $stmt->bind_param("s", $user);
        $stmt->execute();
        $result = $stmt->get_result();

        if ($result->num_rows === 1) {
            $user_data = $result->fetch_assoc();
            
            // Verify password
            if (password_verify($pass, $user_data['password'])) {
                $message = "Welcome back, " . htmlspecialchars($user) . "!";
                $message_type = "success";
                
                // Start session
                session_start();
                $_SESSION['user_id'] = $user_data['id'];
                $_SESSION['username'] = $user_data['username'];
                $_SESSION['logged_in'] = true;
                
                // Redirect to dashboard after 2 seconds
                header("refresh:2;url=dashboard.php");
            } else {
                $message = "Invalid username or password!";
                $message_type = "error";
            }
        } else {
            $message = "Invalid username or password!";
            $message_type = "error";
        }
        $stmt->close();
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Login & Register</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; font-family: 'Poppins', sans-serif; }
        body {
            background: linear-gradient(135deg, #74ABE2, #5563DE);
            height: 100vh; display: flex; justify-content: center; align-items: center;
        }
        .container {
            width: 400px; padding: 35px;
            background: rgba(255, 255, 255, 0.15);
            backdrop-filter: blur(12px);
            border-radius: 20px;
            box-shadow: 0 8px 32px rgba(0,0,0,0.3);
            color: white; text-align: center;
        }
        h2 { margin-bottom: 10px; font-size: 26px; }
        p { margin-bottom: 25px; opacity: 0.9; }
        form { display: flex; flex-direction: column; align-items: center; }
        input {
            width: 100%; padding: 12px;
            margin: 8px 0; border: none; border-radius: 10px;
            background: rgba(255, 255, 255, 0.3);
            color: white; font-size: 14px; outline: none;
        }
        input::placeholder { color: #e2e2e2; }
        button {
            width: 100%; margin-top: 15px;
            padding: 12px; background: #00C9A7; color: white;
            border: none; border-radius: 10px; font-weight: 600;
            cursor: pointer; transition: 0.3s ease;
        }
        button:hover { background: #00B295; transform: scale(1.03); }
        .toggle-btn { margin-top: 20px; font-size: 14px; }
        .toggle-btn a { color: #00C9A7; text-decoration: none; font-weight: 500; }
        .toggle-btn a:hover { text-decoration: underline; }
        .message {
            margin-top: 20px; padding: 10px; border-radius: 8px; font-size: 14px; font-weight: 500;
        }
        .message.success { background: rgba(0, 201, 167, 0.2); color: #bafff0; }
        .message.error { background: rgba(255, 0, 0, 0.2); color: #ffdfdf; }
        .hidden { display: none; }
    </style>
</head>
<body>
    <div class="container">
        <h2>Welcome 👋</h2>
        <p>Login or create a new account</p>

        <!-- LOGIN FORM -->
        <form id="loginForm" method="POST">
            <input type="text" name="username" placeholder="Username" required 
                   value="<?= isset($_POST['username']) ? htmlspecialchars($_POST['username']) : '' ?>">
            <input type="password" name="password" placeholder="Password" required>
            <button type="submit" name="login">Login</button>
            <div class="toggle-btn">Don't have an account? <a href="#" onclick="showRegister()">Register</a></div>
        </form>

        <!-- REGISTER FORM -->
        <form id="registerForm" method="POST" class="hidden">
            <input type="text" name="username" placeholder="Username" required 
                   value="<?= isset($_POST['username']) ? htmlspecialchars($_POST['username']) : '' ?>">
            <input type="email" name="email" placeholder="Email (optional)" 
                   value="<?= isset($_POST['email']) ? htmlspecialchars($_POST['email']) : '' ?>">
            <input type="password" name="password" placeholder="Password" required>
            <button type="submit" name="register">Register</button>
            <div class="toggle-btn">Already have an account? <a href="#" onclick="showLogin()">Login</a></div>
        </form>

        <?php if (!empty($message)): ?>
            <div class="message <?= $message_type ?>"><?= htmlspecialchars($message) ?></div>
        <?php endif; ?>
    </div>

    <script>
        function showRegister() {
            document.getElementById('loginForm').classList.add('hidden');
            document.getElementById('registerForm').classList.remove('hidden');
            clearMessage();
        }
        
        function showLogin() {
            document.getElementById('registerForm').classList.add('hidden');
            document.getElementById('loginForm').classList.remove('hidden');
            clearMessage();
        }
        
        function clearMessage() {
            const messageDiv = document.querySelector('.message');
            if (messageDiv) {
                messageDiv.style.display = 'none';
            }
        }
    </script>
</body>
</html>