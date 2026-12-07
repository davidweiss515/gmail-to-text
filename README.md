# Gmail to Text (Cloudflare version)

Texts new Gmail to your phone through Telnyx, and lets you run Gmail by text or voice note.
Cloudflare rebuilds and updates the live program by itself whenever `src/index.js` changes here.

Settings are in Cloudflare: Worker `gmail-to-text` > Settings > Variables and Secrets
(GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, SESSION_SECRET, TELNYX_API_KEY, TELNYX_NUMBER,
TELNYX_PUBLIC_KEY, GEMINI_API_KEY). The Telnyx messaging profile's webhook URL is
`https://<your worker address>/telnyx`.
