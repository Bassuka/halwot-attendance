# Halwot Emmanuel United Church – Teenage Attendance (Netlify version)

Weekly Sunday attendance for the teenage group. Hosted on Netlify, code on GitHub, data stored in
Netlify Blobs (built in, free, shared by every device that opens the site).

## What's in this folder

```
public/index.html                 the website
netlify/functions/api.mjs         the backend (login, students, schedule, attendance, search, CSV)
netlify.toml                      Netlify settings
package.json                      tells Netlify to install @netlify/blobs
```

## Put it on GitHub

1. Create a **private** repository on github.com (e.g. `halwot-attendance`).
2. Upload everything in this folder, keeping the same folder structure.
   - Easiest: on the new repo page click **uploading an existing file**, drag the whole folder contents in, **Commit changes**.
   - Or with git:
     ```
     git init
     git add .
     git commit -m "Attendance app"
     git branch -M main
     git remote add origin https://github.com/YOUR-NAME/halwot-attendance.git
     git push -u origin main
     ```

## Deploy on Netlify

1. Log in at netlify.com → **Add new project → Import an existing project → GitHub**.
2. Choose the repository. Netlify reads `netlify.toml`, so leave the build settings as they are → **Deploy**.
3. Open the site address Netlify gives you (you can rename it under *Project configuration → Change project name*).
4. **Do this immediately:** the first person to open the site creates the admin password. Do it yourself before sharing the link.

Every `git push` to GitHub redeploys automatically. Your attendance data is **not** touched by redeploys.

## Using it

- **Admin** (password): add/edit/delete teens, create the Sunday schedule, undo ticks, export CSV, set the helper PIN.
- **Helper** (PIN): can only tick attendance and search. Admin sets the PIN under *Admin → Passwords*.
- Timestamps use the Africa/Addis_Ababa time zone (change `TZ` at the top of `api.mjs` if needed).

## Privacy notes

- The whole app is behind a login because it holds minors' names and phone numbers. Keep the GitHub repo private, and use a strong admin password.
- Share the helper PIN only with trusted helpers, and change it from time to time.
- Export a CSV backup regularly (*Admin → Export CSV*).
