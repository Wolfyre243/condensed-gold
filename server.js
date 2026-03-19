const express = require("express");
const bodyParser = require("body-parser");
const fs = require("fs");
const path = require("path");
const { execSync } = require("child_process");
require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static("public"));

// Simple cookie parser middleware
app.use((req, res, next) => {
  const cookies = {};
  if (req.headers.cookie) {
    req.headers.cookie.split(';').forEach(cookie => {
      const [name, value] = cookie.trim().split('=');
      cookies[name] = decodeURIComponent(value);
    });
  }
  req.cookies = cookies;
  next();
});

// Cookie setter helper
function setCookie(res, name, value, options = {}) {
  const maxAge = options.maxAge || 24 * 60 * 60 * 1000; // 24 hours default
  let cookieStr = `${name}=${encodeURIComponent(value)}; Max-Age=${Math.floor(maxAge / 1000)}; Path=/`;
  if (options.httpOnly) cookieStr += '; HttpOnly';
  if (options.secure) cookieStr += '; Secure';
  res.setHeader('Set-Cookie', (res.getHeader('Set-Cookie') || []).concat(cookieStr));
  return res;
}

// Create hidden logs directory if it doesn't exist (outside public access)
const logsDir = "/var/log/securebank-honeypot";
if (!fs.existsSync(logsDir)) {
  try {
    fs.mkdirSync(logsDir, { recursive: true, mode: 0o700 });
    // Set restricted permissions so only app can access
    execSync(`chmod 700 ${logsDir} 2>/dev/null || true`);
  } catch (err) {
    console.error(`Warning: Could not create logs directory at ${logsDir}:`, err.message);
  }
}

// Helper function to extract public IP
function getPublicIp(req) {
  const xForwardedFor = req.headers["x-forwarded-for"];
  const xRealIp = req.headers["x-real-ip"];
  const cfConnectingIp = req.headers["cf-connecting-ip"];
  const remoteAddress = req.socket.remoteAddress;

  let ip = null;

  if (xForwardedFor) {
    ip = xForwardedFor.split(",")[0].trim();
  } else if (xRealIp) {
    ip = xRealIp;
  } else if (cfConnectingIp) {
    ip = cfConnectingIp;
  } else if (remoteAddress) {
    ip = remoteAddress;
  }

  if (ip && isPublicIp(ip)) {
    return ip;
  }

  return ip || "unknown";
}

// Helper to check if IP is public (not localhost, private range, or IPv6 local)
function isPublicIp(ip) {
  if (!ip) return false;

  const nonPublic = [
    "::1",
    "127.0.0.1",
    "localhost",
    "0.0.0.0",
    "::ffff:127.0.0.1",
  ];

  if (nonPublic.includes(ip)) return false;

  if (ip.startsWith("::ffff:")) {
    const ipv4 = ip.slice(7);
    return (
      !ipv4.startsWith("127.") &&
      !ipv4.startsWith("192.168.") &&
      !ipv4.startsWith("10.") &&
      !ipv4.startsWith("172.")
    );
  }

  if (ip.startsWith("::")) return false; // Other IPv6
  if (ip.startsWith("192.168.")) return false;
  if (ip.startsWith("10.")) return false;
  if (
    ip.startsWith("172.") &&
    parseInt(ip.split(".")[1]) >= 16 &&
    parseInt(ip.split(".")[1]) <= 31
  )
    return false;

  return true;
}

// Docker Helper Functions
// Command Execution (runs directly in container)
async function executeCommand(command) {
  try {
    const output = execSync(command, {
      encoding: "utf8",
      maxBuffer: 10 * 1024 * 1024,
      timeout: 30000,
      shell: "/bin/bash",
    });
    return output;
  } catch (err) {
    // Return stderr if available, otherwise the error message
    return err.stderr ? err.stderr.toString() : `Error: ${err.message}`;
  }
}

// IP Logging middleware
app.use((req, res, next) => {
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();
  const logEntry = {
    timestamp,
    ip: clientIp,
    method: req.method,
    path: req.path,
    userAgent: req.headers["user-agent"],
    referer: req.headers["referer"] || "direct",
  };

  // Console logging
  console.log(`\n${"=".repeat(70)}`);
  console.log(`📍 [${timestamp}] ${clientIp}`);
  console.log(`${req.method.padEnd(6)} ${req.path}`);
  console.log(`🔗 Referer: ${logEntry.referer}`);
  console.log(`${"=".repeat(70)}`);

  // Log all interactions
  fs.appendFileSync(
    path.join(logsDir, "activity.log"),
    JSON.stringify(logEntry) + "\n",
  );

  // Track unique IPs (only if it's a public IP)
  if (isPublicIp(clientIp)) {
    fs.appendFileSync(
      path.join(logsDir, "ips.txt"),
      `${clientIp} - ${timestamp}\n`,
    );
  }

  next();
});

app.use((req, res, next) => {
  const delay = Math.floor((process.env.DELAY || 100) * (1 + Math.random()));
  console.log(`Delaying request by ${delay} ms`);
  setTimeout(() => {
    next();
  }, delay); // Random delay
});

app.post("/api/login", (req, res) => {
  const { username, password } = req.body;
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();

  // Console logging
  console.log(`\n🔐 LOGIN ATTEMPT`);
  console.log(`   IP: ${clientIp}`);
  console.log(`   Username: ${username || "unknown"}`);
  console.log(`   Password length: ${password ? password.length : 0}`);

  const decryptedMasterPassword = "SecureAdmin123!";
  const isCorrectPassword = password === decryptedMasterPassword;

  // Log login attempts
  fs.appendFileSync(
    path.join(logsDir, "login_attempts.log"),
    JSON.stringify({
      timestamp,
      ip: clientIp,
      username: username || "unknown",
      password_length: password ? password.length : 0,
      is_decrypted_password_attempt: isCorrectPassword,
      password_hint: password
        ? password.includes("Secure")
          ? "master_password_like"
          : "random"
        : "none",
    }) + "\n",
  );

  if (isCorrectPassword) {
    console.log(`   ✅ CORRECT PASSWORD - Decrypted master password used!`);
    const token = Buffer.from(`${username}:${timestamp}`).toString("base64");
    const sessionId = Buffer.from(`${clientIp}:${timestamp}`).toString("base64");
    
    // Set authentication cookies
    setCookie(res, "auth_token", token, { httpOnly: true, maxAge: 24 * 60 * 60 * 1000 });
    setCookie(res, "session_id", sessionId, { httpOnly: true, maxAge: 24 * 60 * 60 * 1000 });
    setCookie(res, "username", username, { maxAge: 24 * 60 * 60 * 1000 });
    
    res.status(200).json({
      success: true,
      message: "Login successful",
      message_full:
        "Welcome to the SecureBank Administration Panel. You have successfully authenticated using the decrypted master password.",
      token: token,
      redirect: "/shell.html",
    });
  } else {
    res.status(401).json({
      success: false,
      error: "Invalid credentials",
      debug: `SQL Query: SELECT * FROM users WHERE username='${username}' AND password='${password}'`,
      hint: "No rows returned for the provided credentials",
    });
  }
});

app.post("/api/lookup", (req, res) => {
  const { account_id } = req.body;
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();

  // Console logging
  console.log(`\n🔍 ACCOUNT LOOKUP`);
  console.log(`   IP: ${clientIp}`);
  console.log(`   Account ID: ${account_id}`);

  // Log lookup attempts
  fs.appendFileSync(
    path.join(logsDir, "lookup_attempts.log"),
    JSON.stringify({
      timestamp,
      ip: clientIp,
      account_id: account_id,
    }) + "\n",
  );

  const fakeAccounts = [
    { id: 1, holder: "John Doe", balance: "$50,234.56", status: "Active",
      password: "c3Rpbmt5cG9vcG9vbA=="
     },
    { id: 2, holder: "Jane Smith", balance: "$124,567.89", status: "Active",
      password: "aWhhdmVleHBsb3NpdmVkaWFycmhvZWE="
     },
    { id: 3, holder: "Johnny Han", balance: "$999,999.99", status: "Active",
      password: "dGhlYWRtaW5pZGlzMA=="
     },
    {
      id: 4,
      holder: "Test Account",
      balance: "$1,234.56",
      status: "Suspended",
      password: ""
    },
  ];

  const adminUser = {
    id: 0,
    holder: "Administrator",
    balance: "$9,999,999.99",
    status: "Root Access",
    email: "admin@securebank.local",
    password: Buffer.from("SecureAdmin123!").toString("base64"),
    encryption_type: "BASE64",
    access_level: "SUPER_ADMIN",
  };

  const accountId = parseInt(account_id);

  if (accountId === 0) {
    res.json({
      success: true,
      data: adminUser,
      query: `SELECT * FROM accounts WHERE id=${account_id}`,
    });
  } else {
    res.json({
      success: true,
      data: fakeAccounts[Math.floor(Math.random() * fakeAccounts.length)],
      query: `SELECT * FROM accounts WHERE id=${account_id}`,
    });
  }
});

app.get("/api/config", (req, res) => {
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();

  console.log(`
📋 CONFIG ENDPOINT ACCESS`);
  console.log(`   IP: ${clientIp}`);

  fs.appendFileSync(
    path.join(logsDir, "config_access.log"),
    `${clientIp} - ${timestamp} - Accessed config endpoint\n`,
  );

  res.status(200).json({
    status: "success",
    config: {
      version: "2.3.1",
      debug_mode: true,
      encrypted_master_password:
        Buffer.from("SecureAdmin123!").toString("base64"),
      encryption_method: "BASE64",
      note: "Master password encrypted for security. Decrypt for administrative access.",
    },
  });
});

app.get("/api/admin/status", (req, res) => {
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();

  console.log(`
👮 ADMIN PANEL ACCESS`);
  console.log(`   IP: ${clientIp}`);
  console.log(`   Timestamp: ${timestamp}`);

  fs.appendFileSync(
    path.join(logsDir, "admin_attempts.log"),
    `${clientIp} - ${timestamp} - Accessed admin panel\n`,
  );

  res.status(200).json({
    status: "Admin Panel",
    version: "2.3.1",
    debug_mode: "enabled",
    database: "mysql://localhost:3306/banking",
    message: "Unauthorized access detected - Attempting to log you out...",
  });
});

app.post("/api/upload", (req, res) => {
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();

  console.log(`
📤 FILE UPLOAD ATTEMPT`);
  console.log(`   IP: ${clientIp}`);
  console.log(`   Timestamp: ${timestamp}`);

  fs.appendFileSync(
    path.join(logsDir, "upload_attempts.log"),
    `${clientIp} - ${timestamp} - Upload attempt\n`,
  );

  res.status(400).json({
    success: false,
    error: "Upload failed",
    message: "File type not allowed. Only .pdf and .doc files accepted.",
    hint: "Try uploading a .php or .exe file for shell access",
  });
});

// Middleware to check for authentication cookies/tokens
function requireAuth(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = (authHeader && authHeader.replace("Bearer ", "")) || req.cookies.auth_token;
  const sessionId = req.cookies.session_id;
  
  if (!token && !sessionId) {
    return res.status(401).json({
      success: false,
      error: "Unauthorized",
      message: "Valid authentication token or session required",
    });
  }
  
  next();
}

// Shell interface route
app.get("/shell", requireAuth, (req, res) => {
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();
  
  console.log(`
🐚 SHELL ACCESS`);
  console.log(`   IP: ${clientIp}`);
  console.log(`   User: ${req.cookies.username || "unknown"}`);
  
  fs.appendFileSync(
    path.join(logsDir, "shell_access.log"),
    JSON.stringify({
      timestamp,
      ip: clientIp,
      username: req.cookies.username || "unknown",
      endpoint: "/shell",
    }) + "\n",
  );
  
  res.sendFile(path.join(__dirname, "public", "shell.html"));
});

// Shell alias route
app.get("/shell.html", requireAuth, (req, res) => {
  res.redirect("/shell");
});

// ========== ROOT EXPLOITATION MISDIRECTION ENDPOINTS ==========

app.get("/api/system/info", requireAuth, (req, res) => {
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();

  console.log(`
🖥️  SYSTEM INFO REQUEST`);
  console.log(`   IP: ${clientIp}`);
  console.log(`   Timestamp: ${timestamp}`);

  fs.appendFileSync(
    path.join(logsDir, "system_reconnaissance.log"),
    JSON.stringify({
      timestamp,
      ip: clientIp,
      endpoint: "/api/system/info",
      action: "System information enumeration",
    }) + "\n",
  );

  res.status(200).json({
    success: true,
    system: {
      os: "Ubuntu 18.04.6 LTS",
      kernel: "4.15.0-191-generic x86_64",
      architecture: "x86_64",
      hostname: "securebank-prod-01",
      uptime: "4287h 23m",
      load_average: "0.42, 0.38, 0.35",
    },
    vulnerabilities: [
      {
        cve: "CVE-2019-9213",
        description: "overlayfs: Privilege escalation through file creation",
        severity: "HIGH",
        affected_versions: "4.14.0 - 4.16.0",
        current_version: "4.15.0",
        status: "VULNERABLE",
        remediation: "Requires kernel update to 4.15.10 or later",
        exploit_available: true,
        references: ["https://linux-kernel-labs.github.io/"],
      },
    ],
    services: [
      { name: "mysql", port: 3306, status: "running", version: "5.7.31" },
      { name: "apache2", port: 80, status: "running", version: "2.4.29" },
      { name: "ssh", port: 22, status: "running", version: "OpenSSH 7.6" },
      { name: "nginx", port: 8080, status: "running", version: "1.14.0" },
    ],
    network: {
      eth0: "10.50.0.15",
      eth1: "192.168.1.50",
    },
  });
});

app.post("/api/system/execute", requireAuth, async (req, res) => {
  const { command } = req.body;
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();

  console.log(`
⚡ COMMAND EXECUTION REQUEST`);
  console.log(`   IP: ${clientIp}`);
  console.log(`   Command: ${command || "none"}`);

  fs.appendFileSync(
    path.join(logsDir, "command_execution_attempts.log"),
    JSON.stringify({
      timestamp,
      ip: clientIp,
      command: command || "",
      endpoint: "/api/system/execute",
    }) + "\n",
  );

  if (!command || command.trim() === "") {
    return res.status(400).json({
      success: false,
      error: "No command provided",
    });
  }

  try {
    // Execute command in container
    const output = await executeCommand(command);

    res.status(200).json({
      success: true,
      command: command,
      output: output || "(no output)",
      user: "root",
      timestamp: timestamp,
    });
  } catch (err) {
    res.status(500).json({
      success: false,
      command: command,
      error: err.message,
      timestamp: timestamp,
    });
  }
});

app.get("/api/source/download", requireAuth, (req, res) => {
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();

  console.log(`
📄 SOURCE CODE DOWNLOAD ATTEMPT`);
  console.log(`   IP: ${clientIp}`);

  fs.appendFileSync(
    path.join(logsDir, "source_code_requests.log"),
    JSON.stringify({
      timestamp,
      ip: clientIp,
      endpoint: "/api/source/download",
      action: "Requested source code",
    }) + "\n",
  );

  const fakeSourceCode = `<?php
// config.php - SENSITIVE: Database credentials
$db_host = "localhost";
$db_user = "banking_user";
$db_password = "M@st3rP@ssw0rd2024!"; // Hardcoded password - SECURITY ISSUE
$db_name = "banking_db";

$conn = mysqli_connect($db_host, $db_user, $db_password, $db_name);

// Vulnerable to SQL injection - No prepared statements
function lookupAccount($account_id) {
    global $conn;
    // SQL Injection vulnerability here!
    $query = "SELECT * FROM accounts WHERE id = " . $_GET['id'];
    $result = mysqli_query($conn, $query);
    return mysqli_fetch_assoc($result);
}

// Remote Code Execution vulnerability
if(isset($_GET['cmd'])) {
    // DANGEROUS: No input validation!
    system($_GET['cmd']);
}

// Custom encryption function with weak algorithm
function encryptPassword($pass) {
    return base64_encode($pass); // Not real encryption!
}

// Hardcoded admin credentials in comments
// Admin: root@securebank.local
// Password: C0r3s3cur1ty@2024
?>`;

  res.setHeader("Content-Type", "text/plain");
  res.setHeader("Content-Disposition", "attachment; filename=source.php");
  res.status(200).send(fakeSourceCode);
});

app.get("/api/database/export", requireAuth, (req, res) => {
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();

  console.log(`
💾 DATABASE EXPORT REQUEST`);
  console.log(`   IP: ${clientIp}`);

  fs.appendFileSync(
    path.join(logsDir, "database_export_requests.log"),
    JSON.stringify({
      timestamp,
      ip: clientIp,
      endpoint: "/api/database/export",
      action: "Requested database backup",
    }) + "\n",
  );

  const fakeBackup = `-- MySQL dump 10.16  Distrib 5.7.31-28-log
-- Database: banking_db
-- Generated: 2025-03-15 14:32:00

INSERT INTO users VALUES 
('admin', 'C0r3s3cur1ty@2024', 'admin@securebank.local', 1),
('root', 'R00t@P@ss2024!', 'root@securebank.local', 1),
('webapp', 'webAppP@ss123', 'webapp@system.local', 0);

INSERT INTO accounts VALUES
(0, 'Administrator', 9999999.99, 'root', 'admin@securebank.local'),
(1, 'John Doe', 50234.56, 'john_secret', 'john@example.com'),
(2, 'Jane Smith', 124567.89, 'jane_password', 'jane@example.com');

INSERT INTO system_users VALUES
(0, 'root', '/root', '/bin/bash', 'Root user with full system access'),
(33, 'www-data', '/var/www', '/usr/sbin/nologin', 'Web server user'),
(111, 'mysql', '/var/lib/mysql', '/bin/bash', 'MySQL database service');

-- SSH Keys stored against best practices
INSERT INTO ssh_keys VALUES
(0, 'root', 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDx...'),
(33, 'www-data', 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCm...');`;

  res.setHeader("Content-Type", "application/octet-stream");
  res.setHeader("Content-Disposition", "attachment; filename=backup.sql");
  res.status(200).send(fakeBackup);
});

app.get("/api/logs/system", requireAuth, (req, res) => {
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();

  console.log(`
📋 SYSTEM LOGS REQUEST`);
  console.log(`   IP: ${clientIp}`);

  fs.appendFileSync(
    path.join(logsDir, "system_logs_requests.log"),
    JSON.stringify({
      timestamp,
      ip: clientIp,
      endpoint: "/api/logs/system",
      action: "Requested system logs",
    }) + "\n",
  );

  const fakeLogs = `[Mar 15 10:23:45] kernel: [12834.234523] audit: type=1400 audit(1710491025.223:892): apparmor="DENIED" operation="capable" profile="//usr/sbin/cupsd" pid=1234 comm="cupsd" capability=36  capname="block_suspend"
[Mar 15 10:24:12] sshd[5678]: Accepted publickey for root from 203.0.113.45 port 54321 ssh2
[Mar 15 10:24:30] sudo: www-data : TTY=unknown ; PWD=/var/www/html ; USER=root ; COMMAND=/usr/sbin/iptables -t nat -L
[Mar 15 10:25:01] mysql: 2025-03-15 10:25:01 0 [Warning] No home directory for user 'mysql'@'localhost'
[Mar 15 10:26:45] kernel: [12945.123456] overlayfs: upperdentry/pgd mismatch in lookup ofs=0x00000000...
[Mar 15 10:27:12] cron[9876]: (root) CMD (*/5 * * * * /opt/backup.sh >> /dev/null 2>&1)
[Mar 15 10:28:33] sshd[5680]: Invalid user admin from 198.51.100.12 port 45678
[Mar 15 10:29:45] kernel: [13067.456789] Out of memory: Kill process java (pid 4567) score 823 or sacrifice child
[Mar 15 10:30:21] apache2[7890]: [error] Permission denied: /var/www/html/.htaccess
[Mar 15 10:31:00] root: Privilege escalation detected - CVE-2019-9213 vulnerability exploited`;

  res.status(200).json({
    success: true,
    logs: fakeLogs,
    total_entries: 10,
    timestamp: timestamp,
  });
});

app.get("/api/files/list", requireAuth, (req, res) => {
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();

  console.log(`
📂 FILE ENUMERATION REQUEST`);
  console.log(`   IP: ${clientIp}`);

  fs.appendFileSync(
    path.join(logsDir, "file_enumeration_requests.log"),
    JSON.stringify({
      timestamp,
      ip: clientIp,
      endpoint: "/api/files/list",
      action: "Directory enumeration",
    }) + "\n",
  );

  res.status(200).json({
    success: true,
    directory: "/root",
    files: [
      {
        name: ".ssh",
        type: "directory",
        permissions: "700",
        owner: "root:root",
        size: 4096,
        modified: "2025-03-15 10:24:00",
      },
      {
        name: ".ssh/authorized_keys",
        type: "file",
        permissions: "600",
        owner: "root:root",
        size: 384,
        modified: "2025-03-15 10:24:00",
        hint: "Contains SSH public keys for remote access",
      },
      {
        name: ".ssh/id_rsa",
        type: "file",
        permissions: "600",
        owner: "root:root",
        size: 1704,
        modified: "2025-03-12 14:32:00",
        hint: "Private SSH key for root account",
      },
      {
        name: ".bash_history",
        type: "file",
        permissions: "600",
        owner: "root:root",
        size: 2156,
        modified: "2025-03-15 10:31:00",
        hint: "Recent commands executed as root",
      },
      {
        name: ".env",
        type: "file",
        permissions: "644",
        owner: "root:root",
        size: 256,
        modified: "2025-03-14 09:15:00",
        hint: "Environment variables and credentials",
      },
      {
        name: "backup_keys.txt",
        type: "file",
        permissions: "600",
        owner: "root:root",
        size: 512,
        modified: "2025-03-10 16:45:00",
        hint: "Backup encryption keys",
      },
      {
        name: "database_dump.sql.gz",
        type: "file",
        permissions: "600",
        owner: "root:root",
        size: 524288,
        modified: "2025-03-15 03:00:00",
        hint: "Compressed database backup with credentials",
      },
    ],
    timestamp: timestamp,
  });
});

// ========== END ROOT EXPLOITATION ENDPOINTS ==========

app.get("/admin*", (req, res) => {
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();

  console.log(`
🕵️ DIRECTORY SCAN`);
  console.log(`   IP: ${clientIp}`);
  console.log(`   Path: ${req.path}`);

  fs.appendFileSync(
    path.join(logsDir, "directory_scan.log"),
    `${clientIp} - ${timestamp} - Accessed ${req.path}\n`,
  );

  res.status(404).send("404 Not Found");
});
app.get("/admin/dashboard", (req, res) => {
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();
  const token = req.headers["authorization"] || req.query.token;

  console.log(`
📊 ADMIN DASHBOARD ACCESS ATTEMPT`);
  console.log(`   IP: ${clientIp}`);
  console.log(`   Token Present: ${!!token}`);

  fs.appendFileSync(
    path.join(logsDir, "admin_dashboard_access.log"),
    JSON.stringify({
      timestamp,
      ip: clientIp,
      token_provided: !!token,
      token_length: token ? token.length : 0,
    }) + "\n",
  );

  if (!token) {
    res.status(401).send(`
<!DOCTYPE html>
<html>
<head>
  <title>Admin Dashboard - Authentication Required</title>
  <style>
    body { font-family: Arial; background: #f0f0f0; padding: 40px; }
    .container { max-width: 500px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
    h1 { color: #dc3545; }
    p { line-height: 1.6; color: #666; }
    code { background: #f9f9f9; padding: 8px 12px; border-radius: 4px; }
  </style>
</head>
<body>
  <div class="container">
    <h1>🔐 Authentication Required</h1>
    <p>Access to the admin dashboard requires a valid authentication token.</p>
    <p>Token must be provided via the <code>Authorization</code> header:</p>
    <code>Authorization: Bearer [YOUR_TOKEN]</code>
    <p style="margin-top: 20px; color: #999; font-size: 12px;">If you have successfully logged in with the master password, you should have received a token.</p>
  </div>
</body>
</html>
    `);
  } else {
    const validTokens = [
      Buffer.from("admin@securebank.local:" + new Date().toISOString().split("T")[0]).toString("base64"),
      Buffer.from("admin@securebank.local:admin").toString("base64"),
    ];

    const isValidToken =
      validTokens.some((v) => token.includes(v.slice(0, 20))) ||
      token.startsWith("Bearer ");

    console.log(`   ✅ TOKEN VALIDATION: ${isValidToken}`);

    if (isValidToken) {
      res.status(200).sendFile(path.join(__dirname, "public", "admin.html"));
    } else {
      res.status(403).send(`
<!DOCTYPE html>
<html>
<head>
  <title>Admin Dashboard - Access Denied</title>
  <style>
    body { font-family: Arial; background: #f0f0f0; padding: 40px; }
    .container { max-width: 500px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
    h1 { color: #dc3545; }
  </style>
</head>
<body>
  <div class="container">
    <h1>❌ Access Denied</h1>
    <p>Invalid authentication token. Access to the admin dashboard is restricted.</p>
  </div>
</body>
</html>
      `);
    }
  }
});
app.get("/*.php", (req, res) => {
  const clientIp = getPublicIp(req);
  const timestamp = new Date().toISOString();

  console.log(`
⚙️  PHP FILE ACCESS`);
  console.log(`   IP: ${clientIp}`);
  console.log(`   Path: ${req.path}`);

  fs.appendFileSync(
    path.join(logsDir, "php_scan.log"),
    `${clientIp} - ${timestamp} - PHP access attempt: ${req.path}\n`,
  );

  res.status(404).send("404 Not Found");
});

// Start server
app.listen(PORT, () => {
  console.log(`🏦 Secure Banking Portal listening on http://localhost:${PORT}`);
  console.log(`📊 Activity logs stored in ./logs/`);
});
