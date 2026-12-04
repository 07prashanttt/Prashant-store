# PRASHANT STORE

A self-hosted application marketplace with first-run admin setup, secure owner login, APK uploads, public browsing and downloads.

## Requirements
- Node.js 20+
- Persistent disk for `data/` and `uploads/` (or configure Cloudflare R2)
- HTTPS in production

## Run locally
1. Install Node.js 20 or newer.
2. Copy `.env.example` to `.env`.
3. Set `SESSION_SECRET` to a random secret of at least 32 characters.
4. Run `npm install`.
5. Run `npm start`.
6. Open `http://localhost:3000`.

## First admin setup
Open the site and choose **Admin Login**. On the first run, the setup screen asks you to create the admin email and password. The first account is the store owner. Passwords are hashed with bcrypt and never stored as plain text. Use a unique password of at least 12 characters. Keep your `.env` private.

After the first admin exists, public visitors cannot create admin accounts. The owner can change the password from the dashboard.

## Uploading
Log in, select **Upload application**, fill in the details, and choose an APK file. Icons and screenshots are optional. The configured upload maximum is 1 GB per request; increase it carefully if your hosting provider supports larger requests.

## Storage
By default, files are stored in `uploads/` and metadata in `data/store.sqlite`. This is suitable for local testing or a persistent VPS. Do not use ephemeral serverless hosting with local disk for production uploads.

For Cloudflare R2, create a bucket and API token, then set:
- `R2_ACCOUNT_ID`
- `R2_ACCESS_KEY_ID`
- `R2_SECRET_ACCESS_KEY`
- `R2_BUCKET`
- `R2_PUBLIC_BASE_URL` (a public custom domain/base URL for the bucket)

When R2 credentials are configured, uploads are sent to R2. Configure the R2 public base URL to allow public APK downloads and image display. For private buckets, implement signed URL delivery before deployment; do not expose bucket credentials.

## Deploying
Deploy this Node.js app to a host that supports persistent storage and long-running Express servers (for example, a VPS or suitable Node hosting). Add environment variables in the host dashboard. Point your domain to the host and enable HTTPS. Back up `data/` regularly if using SQLite/local storage.

GitHub stores the source code only. It is not the APK file host and GitHub Pages cannot run this backend.

## Important production checklist
- Set a strong random `SESSION_SECRET`.
- Enable HTTPS and set `NODE_ENV=production`.
- Use persistent database storage and backups.
- Configure R2 public URL or add signed-download support for private R2.
- Add malware scanning for uploaded APKs before public distribution.
- Review all APKs for distribution rights and copyright compliance.
- Set appropriate hosting request/body limits and storage quotas.
- The first-run setup endpoint is automatically disabled after the first admin is created. If you ever need to reset the owner account, do so through a secure server-side database operation, not a public route.

## Project structure
- `server.js` - Express backend, authentication, database, uploads and downloads
- `public/` - responsive storefront and admin UI
- `data/` - SQLite database and sessions (created at runtime)
- `uploads/` - local uploaded files (created at runtime)
