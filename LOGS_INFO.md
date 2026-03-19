# Hidden Logs Information

## Location

All honeypot activity logs are stored in a hidden system directory:

**Inside Container:** `/var/log/securebank-honeypot/`
**On Host Machine:** `./.honeypot-logs/`

This directory is:
- **Hidden from attackers** - Not accessible via web interface or file enumeration
- **Permission-restricted** - Only readable/writable by the application
- **Mounted as a volume** - Logs persist on host for post-competition analysis

## Accessing Logs After Competition

```bash
# View all logs
ls -la ./.honeypot-logs/

# View specific logs
cat .honeypot-logs/command_execution_attempts.log
cat .honeypot-logs/login_attempts.log
cat .honeypot-logs/activity.log
```

## Log Files Created

- **activity.log** - All HTTP requests with timestamp, IP, method, path
- **ips.txt** - Unique attacker IPs and timestamps
- **login_attempts.log** - Failed/successful login attempts with IP and password hints
- **command_execution_attempts.log** - All commands executed with IP and timestamp
- **admin_dashboard_access.log** - Admin panel access attempts
- **shell_access.log** - System shell interface access
- **system_reconnaissance.log** - `/api/system/info` endpoint accesses
- **source_code_requests.log** - Source code download attempts
- **database_export_requests.log** - Database export requests
- **system_logs_requests.log** - Fake system logs access
- **file_enumeration_requests.log** - File listing/enumeration attempts
- **directory_scan.log** - Directory scanning attempts
- **config_access.log** - Configuration endpoint access
- **admin_attempts.log** - Admin panel detection attempts
- **upload_attempts.log** - File upload attempts
- **php_scan.log** - PHP file access attempts

## Analysis Tips

### Find attacker IPs
```bash
grep "^" .honeypot-logs/ips.txt | sort | uniq
```

### Most executed commands
```bash
grep "command" .honeypot-logs/command_execution_attempts.log | sort | uniq -c | sort -rn
```

### Login attempt patterns
```bash
cat .honeypot-logs/login_attempts.log | jq '.password_length, .password_hint' | sort | uniq -c
```

### Timeline of events
```bash
cat .honeypot-logs/activity.log | jq -r '[.timestamp, .ip, .method, .path] | @csv' | sort
```

## Security Notes

- Logs directory is created with `chmod 700` (read/write/execute for owner only)
- Attackers cannot access logs via web interface
- Logs are only visible to container/host administrators
- Used for post-competition forensics and analysis
