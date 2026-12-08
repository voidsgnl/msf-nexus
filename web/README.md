# Metasploit Nexus

A unified security operations and penetration testing workbench.

## Run Locally

**Prerequisites:**  Node.js

1. Install dependencies:
   `npm install`
2. Ensure msfrpcd is running at `https://127.0.0.1:55553/api/`, or set `MSF_RPC_URL` in `.env.local` to its HTTPS API URL. Node.js must trust the RPC server's TLS certificate.
3. Run the app:
   `npm run dev`

Sign in with the username and password configured for Metasploit RPC. Credentials are sent server-side to `auth.login` and are not stored by the app.
