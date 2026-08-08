Downloads folder — Android APK builds served by the backend at /downloads/

1. Build your real APK and name it exactly: strikeup-v1.2.0.apk
   (or use any filename and update the URL in the admin panel / backend/data/links.json)
2. Drop it into this folder, replacing the placeholder.
3. The file is served with Content-Type application/vnd.android.package-archive
   and Content-Disposition: attachment, so browsers download it directly.

The current file is a placeholder ZIP (valid archive, not installable)
so that the download flow works end-to-end until the real build is ready.
