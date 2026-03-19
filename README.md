# SecureBank Portal - Honeypot for CTF Competitions

A sophisticated banking portal for secure banking processes.

## Features

- Clean, professional banking website interface
- Real command execution in secure Docker container
- Interactive web shell for command execution
- Account lookup with fake admin user exposure
- Encrypted password system with hints
- Multiple fake exploitation rabbit holes
- Public IP logging for attacker tracking
- Comprehensive activity logging
- Cookie-based authentication system

## Project Pages

- **Home** (`/`) - Welcome page with service overview
- **Login** (`/login.html`) - Master password authentication
- **Account Lookup** (`/lookup.html`) - Query account information (reveals admin account)
- **About** (`/about.html`) - Company information and technical hints
- **Shell** (`/shell`) - Interactive command execution interface (requires auth)

## Authentication

- **Master Password**: `SecureAdmin123!` (displayed as base64 in `/api/config`)
- **Method**: Bearer token authentication
- **Session Duration**: 24 hours
- **Cookie Names**: `auth_token`, `session_id`, `username`