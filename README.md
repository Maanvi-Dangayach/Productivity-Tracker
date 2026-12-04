# Work IQ

Work IQ is a single-page productivity tracker served by a Node.js/Express backend. Accounts use bcrypt password hashing and server-side sessions; each user's tasks, focus totals, daily goal, and session log are stored in SQLite.

## Run locally

1. Install Node.js 20 or newer.
2. Open a terminal in this folder and install dependencies:

   ```sh
   npm install
   ```

3. Start the server:

   ```sh
   npm start
   ```

4. Open [http://localhost:3000](http://localhost:3000). Do not open `part3.html` directly, because the page needs the API served by Node.

The SQLite database is created as `work-iq.sqlite` the first time the server starts. It is local data and is excluded from Git.

## Production note

Set a long, random `SESSION_SECRET` environment variable and `NODE_ENV=production` when deploying behind HTTPS. Use HTTPS in production; the session cookie is marked secure in production mode. The Tailwind, Chart.js, Lucide, and font assets are still loaded from external CDNs.
