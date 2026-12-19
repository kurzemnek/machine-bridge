# Private widget pilot, 0.6.1-dev

`script.js` is the actual AMD widget. Its settings panel uses only
`self.$authorizedAjax` to request an installation code from the fixed HTTPS
pairing endpoint. Currency is selected explicitly; hosted processing is shown
as unavailable. The code lives only in memory and the current panel DOM; it is
cleared on expiry, currency/mode changes, and destruction. `onSave` returns true
without issuing a request or persisting a code.

Expected response: `code` (32–256 URL-safe characters), `expires_in` (integer,
1–3600 seconds), `subdomain`, `currency`, `mode: self_hosted`. Error bodies are
not rendered or logged. Expiry display is local; the server remains responsible
for enforcing the lifetime and single-use operation.

`preview.html` and `preview-adapter.js` are a local demonstration boundary.
They simulate the native shell and service responses. They are not part of
`widget.zip`, do not exercise amoCRM signing, and must not be reported as a live
widget acceptance. Serve the widget directory over a local HTTP server to view
the preview. Scenario and language selectors are outside the shipped widget.

Build with `python3 tools/build_widget.py --output NEW_DIRECTORY/widget.zip`.
The builder requires a real preview capture at `images/tour.png`, validates a
fixed allowlist, refuses an existing target, and produces a deterministic ZIP.
Five logos derive from the existing product mark. The same pilot tour image is
referenced for both localizations; separately localized tour assets and native
amoCRM tests remain necessary before a multilingual marketplace submission.

This package is a private technical pilot. Archive validation and local browser
tests do not establish amoCRM upload/install compatibility, successful live
`$authorizedAjax`, public moderation, or a released hosted service. An API-only
integration is not necessarily the documented External type; a documented
External-to-widget conversion preserving its integration ID is not established.

The widget determines its light/dark palette from computed ancestor backgrounds,
not the operating system preference. It owns an opaque surface and explicit
foreground/control/state colors. Theme changes are observed only on ancestor
attributes; the observer is disconnected when the widget is destroyed. Native
amoCRM controls and surrounding content are not restyled.
