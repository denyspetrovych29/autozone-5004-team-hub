# Store 5004 Team Hub

Team website for AutoZone store 5004: planogram finder, daily reminders,
weekly news, challenges, WITT achievements, Employee of the Month,
manager scoreboard and team chat.

- Red shirt = team member, grey shirt = manager (needs the manager code).
- Only managers can add/edit planograms, post news/reminders/challenges,
  choose Employee of the Month, and remove people. Enforced on the server.
- Node.js standard library only. Run: `node server.js`
- Env: `PORT`, `MANAGER_CODE` (required for grey-shirt signup),
  `UPSTASH_REDIS_REST_URL` + `UPSTASH_REDIS_REST_TOKEN` for persistent
  storage (falls back to local data.json without them).
