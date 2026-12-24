# Celebration · জোছনা

A Bengali and English invitation studio with birthday surprises, wedding invitations, two letters and two event invitations. All illustrations, styling, and font data are embedded in public/index.html.

## Using the site

Open / to explore or download an unlocked HTML card. Public drafts stay on the device.
Sign in at /studio to save an invitation to PocketBase and copy the guest link. Send the guest link only. Anyone with that link can view and reply, subject to the optional question. Keep the owner link and encrypted book backup private. Archive suspends access, Restore reopens it, and Revoke permanently retires the link. Previously downloaded copies remain available.

## Hosting

Use the Dockerfile with one replica behind a trusted HTTPS proxy. Expose port 4285 only on its internal network. Preserve Host and set X-Forwarded-Proto to https. Use GET /healthz for liveness and the release marker. Mount a durable volume at /state writable by user 10001. Back up that volume and the separate PocketBase database. Each deployment resets owner sessions.

Set these environment variables at runtime only. Never publish environment files or put secrets into build arguments.

- JOCHONA_ORIGIN is the exact HTTPS site origin without a trailing slash.
- JOCHONA_PB_URL is the HTTPS database origin.
- JOCHONA_PB_EMAIL and JOCHONA_PB_PASSWORD are the restricted service identity for the existing jochona_v2_services, jochona_v2_cards and jochona_v2_replies setup.
- JOCHONA_OWNER_HASH is a salted verifier. Generate it offline with python password.py /private/path/owner.hash and enter the file contents into your secret manager. Keep the password separate.

Use the provider's signed GitHub push hook on the production branch. Keep pull request previews and fork deployments disabled. Only trusted maintainers should have push access. Verify a deployment by comparing the commit in the dashboard with the repository and checking /healthz.

## Checks

Use Python 3.12, install requirements.txt and run python test_release.py. This test uses synthetic credentials, in-memory SQLite and mock HTTP requests. It does not contact a live database. Separately check HTTPS, the proxy and a guest link in a fresh browser after deployment.

The embedded Noto Serif Bengali font is distributed under the SIL Open Font License in OFL.txt.
