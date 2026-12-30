# School Tracker v2.9 (Warm Editorial UI + Admin Fixes)

Modular Flask + SQLite backend with **zero JSON blob storage**, **strict CSP** (`default-src 'self'; script-src 'self'`), **zero `innerHTML`**, and **zero `localStorage` data caching**.

## What's new in v2.9
- **Warm editorial school-desk UI (`public/css/app.css`):** Replaced the dark-navy / generic-blue look with a calm linen canvas (`#f8f6f2`), light stone sidebar (`#f1eee8`), deep spruce-green accent (`#1e4d3f`), crisp hairline borders, serif headings, `tabular-nums`, refined attendance status pills, and responsive mobile/tablet layout. Zero external CDNs or fonts.
- **Fixed all silent Admin failures (`public/js/app.js`):**
  - Added `try/catch` + visible inline error boxes + toast notifications on **Create Class**, **Add Student**, **Create User**, **Assign Classes**, **Disable/Enable**, and **Create Daily Backup**.
  - Added a clear password requirement hint right under the Password field (`10+ chars, uppercase, lowercase, and a digit — e.g. Teacher2026`).
  - Added **class assignment checkboxes** when creating a teacher and an **Assign Classes** modal directly in the Users table (`PUT /api/users/<id>/classes`).
  - **Add Student** now displays a clear guided prompt when no classes exist yet instead of hiding silently.
- **Version:** `/api/health` reports `"2.9"`.

## Quick Start
```bash
pip install -r requirements.txt
python3 server.py
```
Then open **`http://localhost:5055`**.

## Verification
```bash
python3 tests/run_all.py
```
